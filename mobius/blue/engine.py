"""Mobius Blue: the detection and response pipeline (CNC 411).

    raw vendor logs
        -> normalise to one schema                               M05
        -> group by entity into 5-minute behaviour windows
        -> correlation rules  +  ML score with exact explanation M06-01..03
        -> uncertain? escalate instead of guessing               E02
        -> triage brief: ATT&CK retrieval + GRC asset criticality M06-04
        -> SOAR: guardrails -> tier/confidence decision -> driver M07
        -> incident with MTTD / MTTC / MTTR published to GRC      API-04

Everything is driven by EVENT time (the timestamp inside the log), never by
arrival time, so late, duplicated or out-of-order logs give the same result.
"""
from __future__ import annotations

import json
import socket
import threading
import time
import urllib.error
import urllib.request
from collections import Counter
from datetime import datetime, timedelta, timezone

from ..config import PKG
from ..core.ids import new_id, now_utc, parse_utc, seconds_between, to_utc
from ..core.textindex import TextIndex
from ..lab import logsim
from ..red.allowlist import TargetNotAllowed, resolve_allowed
from . import ml, rules
from .features import FEATURES, ml_view, window_features
from .normalize import Normalizer
from .soar import Soar

DEDUPE_SEC = 900
SEVERITY = {1: "critical", 2: "high", 3: "medium", 4: "low"}
LINUX_ADMINS = {"it.admin01", "root"}
EXPECTED_FANOUT = {"backup01", "siem01"}


class BlueEngine:
    def __init__(self, app) -> None:
        self.app, self.store, self.settings = app, app.store, app.settings
        self.peers = app.peers["blue"]
        self.normalizer = Normalizer()
        self.assets: list[dict] = []
        self.asset_source = {"source": "none", "stale": False, "loaded_at": 0.0}
        self.lock = threading.RLock()
        self.sources: dict[str, dict] = {}
        self.soar = Soar(self)
        kb = json.loads((PKG / "blue" / "attack_kb.json").read_text(encoding="utf-8"))["techniques"]
        self.kb = {t["id"]: t for t in kb}
        self.index = TextIndex()
        for t in kb:
            self.index.add(t["id"], f"{t['name']}. {t['tactic']}. {t['summary']} {t['detect']}", t)
        doc = self.store.get("blue_model", "current")
        if doc and doc.get("version") == ml.MODEL_VERSION and "benign_hi" in doc:
            self.detector = ml.Detector.from_doc(doc)
        else:
            self.detector = None
        self._syslog = None

    # ------------------------------------------------------------- assets
    def refresh_assets(self, force: bool = False) -> dict:
        """Pull asset criticality from GRC over API-01. Falls back to the last good copy if GRC is down."""
        if not force and self.assets and time.time() - self.asset_source["loaded_at"] < 30:
            return self.asset_source
        got = self.peers.asset_profiles()
        self.assets = got["assets"]
        self.normalizer.load_assets(self.assets)
        self.asset_source = {"source": got["source"], "stale": bool(got.get("stale")), "loaded_at": time.time(),
                             "reason": got.get("reason")}
        return self.asset_source

    def asset_by_host(self, hostname: str) -> dict | None:
        return self.normalizer.by_host.get(hostname)

    def asset_by_id(self, asset_id: str) -> dict | None:
        return next((a for a in self.assets if a["asset_id"] == asset_id), None)

    # --------------------------------------------------------------- model
    def ensure_model(self) -> ml.Detector:
        if self.detector is None:
            self.train()
        return self.detector

    def train(self) -> dict:
        threshold = self.store.setting("detect_threshold", self.settings.detect_threshold)
        self.detector, metrics = ml.train_and_evaluate(threshold, self.settings.drift_z_limit)
        self.store.put("blue_model", "current", self.detector.to_doc())
        return metrics

    def evaluation(self) -> dict:
        det = self.ensure_model()
        threshold = self.store.setting("detect_threshold", self.settings.detect_threshold)
        at = min(det.meta["sweep"], key=lambda row: abs(row["threshold"] - threshold))
        return {**det.meta, "active_threshold": threshold, "at_active_threshold": at, "model_version": ml.MODEL_VERSION,
                "features": [{"name": n, "meaning": FEATURES[n][0], "log_scaled": FEATURES[n][1]} for n in FEATURES]}

    # -------------------------------------------------------------- ingest
    def ingest_raw(self, batches: list[dict], via: str = "api") -> dict:
        """Parse, store and analyse raw log lines. `batches` = [{"source_type": ..., "lines": [...]}]."""
        self.refresh_assets()
        events, unparsed = [], 0
        for batch in batches:
            source_type = batch.get("source_type")
            for line in batch.get("lines", []):
                event = self.normalizer.parse(source_type, str(line))
                if event is None:
                    unparsed += 1
                    continue
                events.append(event)
                info = self.sources.setdefault(event["vendor"], {"vendor": event["vendor"], "events": 0, "last_seen_utc": None, "via": set()})
                info["events"] += 1
                info["last_seen_utc"] = now_utc()
                info["via"].add(via)
        stored = self.store.add_events(events)
        touched: dict[str, str] = {}
        for e in events:
            if e["timestamp_utc"] > touched.get(e["entity"], ""):
                touched[e["entity"]] = e["timestamp_utc"]
        incidents = self.detect(touched) if stored else []
        return {"received": sum(len(b.get("lines", [])) for b in batches), "parsed": len(events), "stored": stored,
                "duplicates_ignored": len(events) - stored, "unparsed": unparsed, "incidents": [i["incident_id"] for i in incidents]}

    # -------------------------------------------------------------- detect
    def detect(self, touched: dict[str, str]) -> list[dict]:
        det = self.ensure_model()
        threshold = self.store.setting("detect_threshold", self.settings.detect_threshold)
        disabled = set(self.store.setting("disabled_rules", []))
        ctx_base = {"protected_ips": set(self.soar.protected()["ips"]), "linux_admins": LINUX_ADMINS, "expected_fanout": EXPECTED_FANOUT,
                    "authorised_scanners": set(self.store.setting("authorised_scanners", ["10.20.40.99", "198.51.100.77"]))}
        changed = []
        with self.lock:
            for entity, last_ts in touched.items():
                if entity in ctx_base["authorised_scanners"]:
                    continue                                  # our own scanner and patch validator are expected to probe
                floor = to_utc(parse_utc(last_ts) - timedelta(seconds=ml.WINDOW_SEC))
                closed = self.store.get("blue_watermark", entity)       # evidence of a resolved incident is not reused
                if closed and closed["after_utc"] > floor:
                    floor = closed["after_utc"]
                window = self.store.events(since_utc=floor, until_utc=last_ts, entity=entity, limit=3000)
                if not window:
                    continue
                feats = window_features([ml_view(e) for e in window])          # DEP-02: the model only ever sees ml_view
                exp = det.explain(feats)
                unc = det.uncertainty(exp, self.settings.drift_z_limit, threshold)
                hits = rules.evaluate(window, {**ctx_base, "entity": entity}, disabled)
                p = exp["probability"]
                if hits:
                    # one incident per matched signature, so two attacks from one host are not merged into one
                    for hit in hits:
                        source = "hybrid" if p >= threshold else "rule"
                        confidence = 1 - (1 - hit.confidence) * (1 - p) if p >= threshold else hit.confidence
                        incident = self._raise(entity, window, feats, exp, unc, [hit], source, round(confidence, 4), hit.technique, False)
                        if incident:
                            changed.append(incident)
                    continue
                elif p >= threshold and not unc["uncertain"]:
                    source, confidence, technique, uncertain = "ml", p, det.suspected_technique(exp), False
                elif unc["uncertain"] and (p >= ml.UNCERTAIN_BAND[0] or unc["unfamiliar"] or unc["out_of_distribution"]):
                    source, confidence, technique, uncertain = "ml", p, det.suspected_technique(exp) or ml.FEATURE_TECHNIQUE.get(exp["novel_feature"]), True
                else:
                    continue
                incident = self._raise(entity, window, feats, exp, unc, hits, source, round(confidence, 4),
                                       technique or "T1071.001", uncertain)
                if incident:
                    changed.append(incident)
        return changed

    # ---------------------------------------------------- incident building
    def _raise(self, entity, window, feats, exp, unc, hits, source, confidence, technique, uncertain) -> dict | None:
        now = now_utc()
        tagged = [e for e in window if e["labels"].get("exercise_run_id")]
        run_id = Counter(e["labels"]["exercise_run_id"] for e in tagged).most_common(1)[0][0] if tagged else None
        asset_id = self._victim(entity, window)
        existing = next((i for i in self.store.list("blue_incident", entity=entity)
                         if i["technique"] == technique and i["status"] != "resolved" and i["asset_id"] == asset_id
                         and i["exercise_run_id"] == run_id
                         and seconds_between(i["timeline"]["detected_utc"], now) < DEDUPE_SEC), None)
        evidence_ids = [e for h in hits for e in h.event_ids] or [e["event_id"] for e in window if e["category"] != "system"][-40:]
        evidence_ids = list(dict.fromkeys(evidence_ids))[:60] or [window[-1]["event_id"]]
        if existing:
            upgraded = existing["xai"].get("uncertain") and not uncertain
            if not upgraded and set(evidence_ids) <= set(existing["xai"]["evidence_event_ids"]):
                return None
            existing["xai"]["evidence_event_ids"] = list(dict.fromkeys(existing["xai"]["evidence_event_ids"] + evidence_ids))[:80]
            rose = round(max(existing["confidence"], confidence), 2) > round(existing["confidence"], 2)
            existing["confidence"] = max(existing["confidence"], confidence)
            existing["event_count"] = len(window)
            existing["correlation"]["tagged_events"] = max(existing["correlation"]["tagged_events"], len(tagged))
            existing["correlation"]["stages"] = sorted(set(existing["correlation"]["stages"])
                                                       | ({e["labels"].get("attack_stage") for e in tagged} - {None}))
            if not upgraded:                                  # more evidence, same state: keep it locally, do not re-publish
                if rose:
                    existing["triage"] = self._triage(existing, window)
                self.store.put("blue_incident", existing["incident_id"], existing)
                return None
            if upgraded:                                      # a rule now confirms what the model was unsure about
                keep = existing["xai"]["evidence_event_ids"]
                existing["xai"].update(self._xai(entity, window, feats, exp, unc, hits, source, technique, False))
                existing["xai"]["evidence_event_ids"] = keep
                existing["detection_source"] = source
                existing["title"] = existing["title"].replace(" (low confidence, needs review)", "")
                existing["severity"] = SEVERITY.get(existing["asset_tier"], "low")
                existing["triage"] = self._triage(existing, window)   # the brief must match the confirmed state
                self._respond(existing, "system")
            self._save(existing)
            return existing

        asset = self.asset_by_id(asset_id) or {}
        users = Counter(e["user"] for e in window if e.get("user") and e["category"] in ("privilege", "kerberos", "process", "persistence"))
        kb = self.kb.get(technique, {})
        start = min(e["timestamp_utc"] for e in window if e["event_id"] in set(evidence_ids)) if evidence_ids else window[0]["timestamp_utc"]
        start = min(start, now)
        port = next((e["details"].get("port") for e in window if e["category"] == "arp"), None)
        incident = {
            "incident_id": new_id(), "exercise_run_id": run_id, "asset_id": asset_id, "asset_hostname": asset.get("hostname"),
            "asset_tier": asset.get("criticality_tier", 4), "entity": entity, "user": users.most_common(1)[0][0] if users else None,
            "switch_port": port,
            "title": f"{kb.get('name', technique)} from {entity}" + (" (low confidence, needs review)" if uncertain else ""),
            "technique": technique, "technique_name": kb.get("name", technique), "tactic": kb.get("tactic", ""),
            "severity": "low" if uncertain else SEVERITY.get(asset.get("criticality_tier", 4), "low"),
            "confidence": confidence, "detection_source": source, "event_count": len(window),
            "xai": self._xai(entity, window, feats, exp, unc, hits, source, technique, uncertain),
            "timeline": {"attack_start_utc": start, "detected_utc": now, "contained_utc": None, "recovered_utc": None},
            "kpi": {"mttd_sec": max(0.0, seconds_between(start, now)), "mttc_sec": None, "mttr_sec": None},
            "containment": {"status": "none", "actions": [], "virtual_patch": None},
            "related_finding_ids": [], "status": "open", "sequence": 0, "updated_utc": now,
            "correlation": {"tagged_events": len(tagged), "stages": sorted({e["labels"].get("attack_stage") for e in tagged} - {None}),
                            "note": "run ID read from ground-truth labels AFTER detection, for scoring only"},
        }
        incident["xai"]["evidence_event_ids"] = evidence_ids
        incident["triage"] = self._triage(incident, window)
        self.app.trace(run_id, "alert", incident["title"], asset_id=asset_id, ref=incident["incident_id"], actor="mobius-blue",
                       detail={"technique": technique, "confidence": confidence, "source": source, "uncertain": uncertain,
                               "mttd_sec": incident["kpi"]["mttd_sec"]})
        self._respond(incident, "system")
        self._save(incident)
        return incident

    def _victim(self, entity: str, window: list[dict]) -> str:
        """Which asset is affected: the acting host if it is ours, otherwise the asset most of the events are about."""
        own = self.asset_by_host(entity)
        if own:
            return own["asset_id"]
        counts = Counter(e["host_id"] for e in window if e.get("host_id"))
        if counts:
            return counts.most_common(1)[0][0]
        return (self.asset_by_host("fw-edge01") or self.assets[0])["asset_id"]

    def _xai(self, entity, window, feats, exp, unc, hits, source, technique, uncertain) -> dict:
        """M06-03: every detection carries contributing features, the log evidence and plain-language reasoning."""
        top = [f for f in exp["features"] if f["contribution"] > 0][:3]
        facts = {"entity": entity, "probability": exp["probability"], "technique": technique,
                 "rules": [{"id": h.rule_id, "because": h.because} for h in hits],
                 "top_features": [{"meaning": f["meaning"], "value": f["value"], "typical": f["typical"]} for f in top],
                 "uncertain_reasons": unc["reasons"] if uncertain else []}

        def local(f: dict) -> str:
            parts = []
            if f["rules"]:
                parts.append("Rule match: " + " | ".join(f"{r['id']}: {r['because']}" for r in f["rules"]) + ".")
            if f["top_features"]:
                feats_text = "; ".join(f"{x['meaning']} = {x['value']:g} (typical {x['typical']:g})" for x in f["top_features"])
                parts.append(f"The behaviour model scores this window {f['probability']:.2f} out of 1. What pushed the score up: {feats_text}.")
            else:
                parts.append(f"The behaviour model scores this window {f['probability']:.2f} out of 1.")
            if f["uncertain_reasons"]:
                parts.append("The detector is NOT confident: " + "; ".join(f["uncertain_reasons"]) + ". Sent to a human; no automatic action.")
            return " ".join(parts)

        reasoning = self.app.ai.narrate("blue.explain", facts, local)
        summary = (hits[0].because if hits else
                   (f"Unusual behaviour: {top[0]['meaning']} = {top[0]['value']:g}, typical is {top[0]['typical']:g}" if top
                    else "Behaviour outside the range seen in training"))
        return {"summary": summary[:300], "reasoning": reasoning.text,
                "features": [{k: f[k] for k in ("name", "meaning", "value", "typical", "contribution", "direction")} for f in exp["features"]]
                            or [{"name": "none", "meaning": "no behavioural signal", "value": 0.0, "typical": 0.0, "contribution": 0.0, "direction": "neutral"}],
                "evidence_event_ids": [], "rule_ids": [h.rule_id for h in hits],
                "rules": [{"rule_id": h.rule_id, "title": h.title, "because": h.because} for h in hits],
                "probability": exp["probability"], "base_value": exp["base_value"], "logit": exp["logit"],
                "method": "exact linear SHAP: weight x (value - training mean), contributions sum to the score",
                "uncertain": uncertain, "uncertain_reasons": unc["reasons"] if uncertain else [], "generated_by": reasoning.provider}

    def _triage(self, incident: dict, window: list[dict]) -> dict:
        """M06-04: retrieve ATT&CK context and GRC asset context, then write the analyst brief."""
        query = " ".join([incident["xai"]["summary"]] + [f["meaning"] for f in incident["xai"]["features"][:4] if f["contribution"] > 0]
                         + [r["title"] for r in incident["xai"]["rules"]])
        retrieved = self.index.search(query, k=3)
        asset = self.asset_by_id(incident["asset_id"]) or {}
        kb = self.kb.get(incident["technique"], {})
        facts = {"title": incident["title"], "technique": incident["technique"], "technique_name": incident["technique_name"],
                 "tactic": incident["tactic"], "what_it_is": kb.get("summary", ""), "asset": asset.get("display_name"),
                 "tier": asset.get("criticality_tier"), "owner": asset.get("business_owner"), "service": asset.get("business_service"),
                 "mtd_minutes": asset.get("mtd_minutes"), "standards": asset.get("applicable_standards", []),
                 "confidence": incident["confidence"], "events": len(window), "recover": kb.get("recover", ""),
                 "uncertain": incident["xai"]["uncertain"]}

        def local(f: dict) -> str:
            lead = "NEEDS HUMAN REVIEW. " if f["uncertain"] else ""
            return (f"{lead}{f['technique_name']} ({f['technique']}, {f['tactic']}) involving {f['asset']}, a Tier {f['tier']} asset "
                    f"owned by {f['owner']} that supports '{f['service']}'. Confidence {f['confidence']:.0%} from {f['events']} event(s). "
                    f"{f['what_it_is']} Business context: maximum tolerable downtime {f['mtd_minutes']} minutes; in scope of "
                    f"{', '.join(f['standards']) or 'no listed standard'}. Next: {f['recover']}")

        brief = self.app.ai.narrate("blue.triage_brief", facts, local, run_id=incident["exercise_run_id"])
        return {"brief": brief.text, "generated_by": brief.provider,
                "retrieved": [{"technique": r["id"], "name": r["meta"]["name"], "score": r["score"], "matched_terms": r["matched_terms"]}
                              for r in retrieved],
                "retrieval_agrees": bool(retrieved) and retrieved[0]["id"] == incident["technique"],
                "asset_context": {k: asset.get(k) for k in ("hostname", "display_name", "criticality_tier", "business_owner",
                                                            "business_service", "mtd_minutes", "rpo_minutes", "applicable_standards")},
                "asset_context_source": self.asset_source["source"]}

    # ------------------------------------------------------------- response
    def _respond(self, incident: dict, actor: str) -> None:
        """Plan containment, pass every action through the guard, run what is allowed to run automatically."""
        incident["containment"]["actions"] = [a for a in incident["containment"]["actions"] if a["status"] == "executed"]
        done = {(a["intent"], a["target"]) for a in incident["containment"]["actions"]}
        for action in self.soar.playbook(incident):
            if (action["intent"], action["target"]) in done:
                continue
            verdict = self.soar.decide(action, incident)
            action["decision"], action["decision_reason"] = verdict["decision"], verdict["reason"]
            if verdict["decision"] == "auto":
                self.soar.execute(action, "mobius-soar", automatic=True)
            elif verdict["decision"] == "blocked":
                action["status"] = "blocked_by_guardrail"
            elif verdict["decision"] == "escalate":
                action["status"] = "escalated"
            else:
                action["status"] = "pending_approval"
            incident["containment"]["actions"].append(action)
            self.app.trace(incident["exercise_run_id"], "soar", f"{action['intent']} {action['target']}: {action['status']}",
                           asset_id=incident["asset_id"], ref=incident["incident_id"], actor="mobius-soar",
                           detail={"decision": verdict["decision"], "reason": verdict["reason"], "driver": action["driver"]})
        self._roll_up(incident)

    def _roll_up(self, incident: dict) -> None:
        actions = incident["containment"]["actions"]
        states = {a["status"] for a in actions}
        now = now_utc()
        if "executed" in states and "pending_approval" not in states:
            status = "auto_contained" if all(a.get("automatic") for a in actions if a["status"] == "executed") else "contained"
            if not incident["timeline"]["contained_utc"]:
                incident["timeline"]["contained_utc"] = now
                incident["kpi"]["mttc_sec"] = max(0.0, seconds_between(incident["timeline"]["detected_utc"], now))
            if incident["status"] == "open":
                incident["status"] = "contained"
        elif "pending_approval" in states:
            status = "pending_approval"
        elif "escalated" in states:
            status = "escalated_uncertain"
        elif states == {"blocked_by_guardrail"}:
            status = "blocked_by_guardrail"
        elif "denied" in states:
            status = "denied"
        elif "failed" in states:
            status = "failed"
        else:
            status = "escalated_uncertain" if incident["xai"].get("uncertain") else "none"
        incident["containment"]["status"] = status

    def approve(self, incident_id: str, actor: str, approve: bool, note: str = "") -> dict | None:
        """M07-02: the human decision on containment that touches a critical asset."""
        with self.lock:
            incident = self.store.get("blue_incident", incident_id)
            if not incident:
                return None
            for action in incident["containment"]["actions"]:
                if action["status"] not in ("pending_approval", "escalated"):
                    continue
                if approve:
                    self.soar.execute(action, actor, automatic=False)
                    action["approved_by"], action["approval_note"] = actor, note
                else:
                    action["status"], action["denied_by"], action["approval_note"] = "denied", actor, note
                self.app.trace(incident["exercise_run_id"], "soar",
                               f"{'approved' if approve else 'denied'} by {actor}: {action['intent']} {action['target']} -> {action['status']}",
                               asset_id=incident["asset_id"], ref=incident_id, actor=actor, detail={"note": note})
            self._roll_up(incident)
            self._save(incident)
            return incident

    def resolve(self, incident_id: str, actor: str, note: str = "", release: bool = False) -> dict | None:
        with self.lock:
            incident = self.store.get("blue_incident", incident_id)
            if not incident:
                return None
            if release:
                for action in list(incident["containment"]["actions"]):
                    undone = self.soar.undo(action, actor)
                    if undone:
                        action["status"] = "rolled_back"
                        incident["containment"]["actions"].append(undone | {"decision": "manual", "decision_reason": "recovery"})
            now = now_utc()
            incident["timeline"]["recovered_utc"] = now
            incident["kpi"]["mttr_sec"] = max(0.0, seconds_between(incident["timeline"]["detected_utc"], now))
            incident["status"], incident["resolution_note"], incident["resolved_by"] = "resolved", note, actor
            self.store.put("blue_watermark", incident["entity"], {"entity": incident["entity"], "after_utc": now})
            self._save(incident)
            return incident

    # -------------------------------------------------------------- publish
    def _save(self, incident: dict) -> None:
        incident["sequence"] += 1
        incident["updated_utc"] = now_utc()
        if not incident["xai"]["evidence_event_ids"]:
            window_ids = [e["event_id"] for e in self.store.events(entity=incident["entity"], limit=40, newest_first=True)]
            incident["xai"]["evidence_event_ids"] = window_ids or ["none"]
        incident["delivery"] = self.peers.publish_incident(self.api_view(incident))            # API-04
        self.store.put("blue_incident", incident["incident_id"], incident)
        self.app.trace(incident["exercise_run_id"], "incident",
                       f"Incident update #{incident['sequence']}: {incident['status']} / {incident['containment']['status']}",
                       asset_id=incident["asset_id"], ref=incident["incident_id"], actor="mobius-blue",
                       detail={"kpi": incident["kpi"], "delivered_to_grc": incident["delivery"].get("delivered", False),
                               "queued": incident["delivery"].get("queued", False)})

    @staticmethod
    def api_view(incident: dict) -> dict:
        """The exact shape frozen in incident.schema.json (API-04)."""
        strip = lambda a: {k: v for k, v in a.items() if k not in ("calls", "result")}
        return {
            "incident_id": incident["incident_id"], "exercise_run_id": incident["exercise_run_id"], "asset_id": incident["asset_id"],
            "title": incident["title"], "technique": incident["technique"], "technique_name": incident["technique_name"],
            "tactic": incident["tactic"], "severity": incident["severity"], "confidence": incident["confidence"],
            "detection_source": incident["detection_source"],
            "xai": {"summary": incident["xai"]["summary"], "reasoning": incident["xai"]["reasoning"],
                    "features": [{"name": f["name"], "value": f["value"], "contribution": f["contribution"], "meaning": f["meaning"]}
                                 for f in incident["xai"]["features"]],
                    "evidence_event_ids": incident["xai"]["evidence_event_ids"], "rule_ids": incident["xai"]["rule_ids"],
                    "uncertain": incident["xai"]["uncertain"]},
            "timeline": incident["timeline"], "kpi": incident["kpi"],
            "containment": {"status": incident["containment"]["status"],
                            "actions": [strip(a) for a in incident["containment"]["actions"]],
                            "virtual_patch": incident["containment"].get("virtual_patch")},
            "related_finding_ids": incident["related_finding_ids"], "status": incident["status"],
            "sequence": incident["sequence"], "updated_utc": incident["updated_utc"],
        }

    # ------------------------------------------------- virtual patch (M07-04)
    PATCH = {
        "xss": (r"[<>\"'`]|\bon\w+\s*=|javascript:", "reject markup and quote characters in this parameter"),
        "llm_insecure_output": (r"[<>]|\bon\w+\s*=", "reject markup in prompts sent to the rendering page"),
        "sqli": (r"'|--|/\*|;|\b(union|select|sleep|benchmark)\b", "reject SQL metacharacters and keywords in this parameter"),
        "ssrf": (r"(127\.|localhost|\b10\.|169\.254|192\.168|internal|%25|@)", "reject private, loopback and re-encoded destinations"),
        "open_redirect": (r"^\s*(https?:)?//|^\s*%|\\", "allow only relative paths"),
        "info_leak_debug": (r".", "deny all access to the debug endpoint"),
        "debug_endpoint_exposed": (r".", "deny all access to the management endpoint"),
    }

    def patch_plan(self, finding: dict) -> dict:
        cls = finding["vuln_class"]
        key = next((k for k in self.PATCH if cls.startswith(k)), None)
        if not key or not finding["endpoint"].get("path"):
            return {"patchable": False, "reason": "this is a logic, identity or design flaw. A network filter cannot tell a "
                                                  "malicious request from a valid one, so it needs a code fix; monitoring is the "
                                                  "compensating control."}
        pattern, intent = self.PATCH[key]
        path = finding["endpoint"]["path"].replace("{id}", r"\d+")
        param = finding["endpoint"].get("param") or "*"
        if key in ("info_leak_debug", "debug_endpoint_exposed"):
            param = "*"
        return {"patchable": True, "signature": {"id": f"VP-{finding['finding_id'][:8]}", "path": f"^{path}$", "param": param, "pattern": pattern},
                "intent": intent}

    def _probe(self, url: str) -> dict:
        try:
            resolve_allowed(url)                                  # the replay obeys the same allowlist as Red
        except TargetNotAllowed as exc:
            return {"status": 0, "rule": "", "error": str(exc)}
        req = urllib.request.Request(url, headers={"X-Lab-Source-IP": "198.51.100.77", "User-Agent": "MobiusBlue-PatchValidator/1.0"})
        try:
            with urllib.request.urlopen(req, timeout=6) as resp:
                return {"status": resp.status, "rule": resp.headers.get("X-WAF-Rule", "")}
        except urllib.error.HTTPError as exc:
            return {"status": exc.code, "rule": exc.headers.get("X-WAF-Rule", "")}
        except (urllib.error.URLError, OSError) as exc:
            return {"status": 0, "rule": "", "error": str(exc)}

    def virtual_patch(self, finding: dict, actor: str) -> dict:
        """Deploy a WAF rule for a verified Red finding, then replay Red's own PoC to prove it is mitigated."""
        plan = self.patch_plan(finding)
        record = {"patch_id": None, "finding_id": finding["finding_id"], "finding_title": finding["title"],
                  "vuln_class": finding["vuln_class"], "asset_id": finding["asset_id"], "run_id": finding["exercise_run_id"],
                  "created_utc": now_utc(), "by": actor, **plan}
        if not plan["patchable"]:
            record["status"] = "not_patchable"
            self.store.put("virtual_patch", finding["finding_id"], record)
            return record
        sig = plan["signature"]
        poc_url = next((s.get("url") for s in finding["poc"]["steps"] if s.get("url")), None)
        replayable = bool(poc_url) and finding["endpoint"].get("method", "GET") == "GET"
        before = self._probe(poc_url) if replayable else None
        asset = self.asset_by_id(finding["asset_id"])
        action = self.soar.action("virtual_patch", sig["id"], plan["intent"], asset, {"signature": sig})
        self.soar.execute(action, actor, automatic=False)
        after = self._probe(poc_url) if replayable else None
        benign = self._probe(finding["endpoint"]["url"].split("?")[0]) if finding["endpoint"].get("url") and sig["pattern"] != "." else None
        mitigated = bool(after) and after["status"] == 403 and after["rule"].startswith("VP-")
        covered_by = after["rule"] if mitigated and after["rule"] != sig["id"] else None      # an earlier patch already stops it
        record.update({
            "patch_id": sig["id"], "driver": action["driver"], "commands": action["commands"], "deployed": action["status"] == "executed",
            "poc_url": poc_url, "replayed": replayable, "before": before, "after": after, "benign_check": benign,
            "mitigated": mitigated if replayable else None, "already_covered_by": covered_by,
            "availability_preserved": (benign["status"] not in (403, 0)) if benign else None,
            "status": ("validated" if mitigated else "deployed_unverified" if not replayable else "failed_validation"),
            "validated_utc": now_utc() if mitigated else None,
        })
        self.store.put("virtual_patch", finding["finding_id"], record)
        self.app.trace(finding["exercise_run_id"], "soar", f"Virtual patch {sig['id']} for '{finding['title']}': {record['status']}",
                       asset_id=finding["asset_id"], ref=finding["finding_id"], actor=actor,
                       detail={"before": before, "after": after, "mitigated": record["mitigated"]})
        return record

    def patch_run(self, run_id: str, actor: str, limit: int = 40) -> dict:
        """Virtual-patch every finding of an exercise and report which PoCs are now blocked."""
        findings = [f for f in self.peers.findings(run_id) if f["domain"] != "chain"][:limit]
        results = [self.virtual_patch(f, actor) for f in findings]
        validated = [r for r in results if r["status"] == "validated"]
        summary = {"run_id": run_id, "findings": len(findings), "validated": len(validated),
                   "deployed_unverified": sum(r["status"] == "deployed_unverified" for r in results),
                   "not_patchable": sum(r["status"] == "not_patchable" for r in results),
                   "failed_validation": sum(r["status"] == "failed_validation" for r in results), "patches": results}
        with self.lock:                                           # attach to this run's web incident and mark recovery
            for incident in self.store.list("blue_incident", exercise_run_id=run_id):
                if incident["technique"] != "T1190":
                    continue
                incident["related_finding_ids"] = [f["finding_id"] for f in findings if f["asset_id"] == incident["asset_id"]]
                mine = [r for r in results if r["asset_id"] == incident["asset_id"]]
                incident["containment"]["virtual_patch"] = {
                    "validated": sum(r["status"] == "validated" for r in mine),
                    "not_patchable": sum(r["status"] == "not_patchable" for r in mine), "total": len(mine),
                    "validated_finding_ids": [r["finding_id"] for r in mine if r["status"] == "validated"],
                    "unpatchable_finding_ids": [r["finding_id"] for r in mine if r["status"] == "not_patchable"]}
                if any(r["status"] == "validated" for r in mine) and not incident["timeline"]["recovered_utc"] \
                        and incident["timeline"]["contained_utc"]:
                    now = now_utc()
                    incident["timeline"]["recovered_utc"] = now
                    incident["kpi"]["mttr_sec"] = max(0.0, seconds_between(incident["timeline"]["detected_utc"], now))
                    incident["status"] = "resolved"
                self._save(incident)
        return summary

    # ----------------------------------------------------------- simulation
    def simulate(self, scenario: str, variant: str = "classic", run_id: str | None = None, transport: str = "api",
                 spoof_source: str | None = None) -> dict:
        """Emit one attack scenario as raw vendor logs, ending now, through a real collector."""
        seed = int(time.time() * 1000) % 10 ** 9
        probe = logsim.LogSim(seed)
        t_probe = datetime(2026, 1, 1, tzinfo=timezone.utc)
        getattr(probe, scenario)(t_probe, variant)
        span = (max(ts for ts, _, _ in probe.out) - t_probe).total_seconds()
        sim = logsim.LogSim(seed, run_id=run_id)
        entity = getattr(sim, scenario)(datetime.now(timezone.utc) - timedelta(seconds=span + 1), variant)
        lines = sim.lines()
        if spoof_source:                                       # used to test the self-DoS guardrail
            lines = [(src, line.replace(str(entity), spoof_source)) for src, line in lines]
            entity = spoof_source
        batches: dict[str, list[str]] = {}
        for src, line in lines:
            batches.setdefault(src, []).append(line)
        if transport == "syslog" and self._syslog:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            for src, items in batches.items():
                for line in items:
                    sock.sendto(line.encode(), ("127.0.0.1", self.settings.syslog_port))
                    time.sleep(0.001)
            sock.close()
            deadline = time.time() + 6
            while time.time() < deadline and self._syslog["pending"]:
                time.sleep(0.05)
            time.sleep(0.5)
            result = {"received": len(lines), "via": "udp syslog"}
        else:
            result = self.ingest_raw([{"source_type": s, "lines": items} for s, items in batches.items()], via="api")
            result["via"] = "http api"
        info = logsim.SCENARIOS[scenario]
        self.app.trace(run_id, "telemetry", f"{info['title']} ({variant}) telemetry: {len(lines)} log line(s) from "
                       f"{', '.join(sorted(batches))}", actor="lab-simulator", detail={"span_sec": round(span), "entity": str(entity)})
        return {"scenario": scenario, "variant": variant, "technique": info["technique"], "entity": str(entity),
                "lines": len(lines), "span_sec": round(span), "sources": sorted(batches), **result}

    def simulate_background(self, windows: int = 12) -> dict:
        sim = logsim.LogSim(int(time.time()) % 10 ** 9)
        now = datetime.now(timezone.utc)
        for i in range(windows):
            getattr(sim, sim.rng.choice(logsim.BENIGN))(now - timedelta(seconds=58))
        batches: dict[str, list[str]] = {}
        for src, line in sim.lines():
            batches.setdefault(src, []).append(line)
        return self.ingest_raw([{"source_type": s, "lines": items} for s, items in batches.items()], via="api") | {"windows": windows}

    # ------------------------------------------------------- syslog listener
    def start_syslog(self) -> bool:
        """A real UDP syslog collector (M05-01). Lines are buffered briefly, then analysed as one batch."""
        if self._syslog:
            return True
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.bind((self.settings.bind if self.settings.bind != "0.0.0.0" else "0.0.0.0", self.settings.syslog_port))
            sock.settimeout(0.25)
        except OSError:
            return False
        state = {"sock": sock, "pending": 0, "received": 0, "running": True}
        self._syslog = state

        def loop() -> None:
            buffer: list[str] = []
            while state["running"]:
                try:
                    data, _ = sock.recvfrom(65535)
                    buffer.append(data.decode("utf-8", "replace"))
                    state["pending"], state["received"] = len(buffer), state["received"] + 1
                    if len(buffer) < 800:
                        continue
                except socket.timeout:
                    pass
                except OSError:
                    break
                if buffer:
                    batch, buffer = buffer, []
                    try:
                        self.ingest_raw([{"source_type": None, "lines": batch}], via="syslog")
                    except Exception:
                        pass
                    state["pending"] = 0

        threading.Thread(target=loop, name="blue-syslog", daemon=True).start()
        return True

    def stop_syslog(self) -> None:
        if self._syslog:
            self._syslog["running"] = False
            self._syslog["sock"].close()
            self._syslog = None

    def reset(self) -> dict:
        """Clear telemetry, incidents and device state so a demo can start from a clean slate."""
        with self.lock:
            self.store.clear_events()
            for kind in ("blue_incident", "virtual_patch", "blue_watermark"):
                self.store.delete(kind)
            self.sources.clear()
            self.soar._auto_times.clear()
        try:
            req = urllib.request.Request(self.settings.lab_url("devices") + "/reset", data=b"{}", method="POST", headers={
                "Content-Type": "application/json", "Authorization": f"Bearer {self.soar_key()}"})
            urllib.request.urlopen(req, timeout=4).read()
            devices = "reset"
        except (urllib.error.URLError, OSError):
            devices = "unreachable"
        return {"events": 0, "incidents": 0, "devices": devices}

    def soar_key(self) -> str:
        from ..lab.devices import device_key
        return device_key(self.settings.secret)

    # ---------------------------------------------------------------- reads
    def incidents(self, run_id: str | None = None) -> list[dict]:
        found = self.store.list("blue_incident", exercise_run_id=run_id) if run_id else self.store.list("blue_incident")
        return sorted(found, key=lambda i: i["timeline"]["detected_utc"], reverse=True)

    def incident(self, incident_id: str) -> dict | None:
        incident = self.store.get("blue_incident", incident_id)
        if incident:
            incident["evidence"] = self.store.events(ids=incident["xai"]["evidence_event_ids"][:25])
        return incident

    def kpis(self, run_id: str | None = None) -> dict:
        items = self.incidents(run_id)
        mean = lambda key: (round(sum(i["kpi"][key] for i in items if i["kpi"][key] is not None)
                                  / max(1, sum(1 for i in items if i["kpi"][key] is not None)), 2)
                            if any(i["kpi"][key] is not None for i in items) else None)
        return {"incidents": len(items), "mttd_sec": mean("mttd_sec"), "mttc_sec": mean("mttc_sec"), "mttr_sec": mean("mttr_sec"),
                "by_status": dict(Counter(i["containment"]["status"] for i in items)),
                "by_source": dict(Counter(i["detection_source"] for i in items)),
                "definitions": {"mttd_sec": "detection time minus first malicious event",
                                "mttc_sec": "containment time minus detection time",
                                "mttr_sec": "recovery (validated fix or resolution) minus detection time"}}

    def health(self) -> dict:
        self.refresh_assets()
        return {"events_stored": self.store.event_count(),
                "sources": [{**s, "via": sorted(s["via"])} for s in self.sources.values()],
                "parser_stats": self.normalizer.stats, "asset_profiles": {k: v for k, v in self.asset_source.items() if k != "loaded_at"},
                "syslog_listener": {"port": self.settings.syslog_port, "running": bool(self._syslog),
                                    "datagrams": self._syslog["received"] if self._syslog else 0},
                "model": {"version": ml.MODEL_VERSION, "trained": self.detector is not None},
                "outbox_queued": len(self.store.outbox_list("queued"))}

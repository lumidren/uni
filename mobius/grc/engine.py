"""Mobius GRC: governance, risk and resilience (CNC 419).

This engine owns the organisation's view of the world:

    regulations -> controls -> policies -> evidence -> risks -> decisions

and it is the receiving end of the two webhooks that make risk LIVE:

    on_finding(finding)    a verified Red exploit raises likelihood, so inherent
                           risk goes up and the control it bypassed is flagged
                           as drifting                               (M10-03)
    on_incident(incident)  Blue's containment and validated patches raise
                           control effectiveness, so residual risk comes down,
                           with a before/after delta                 (M10-04)

Human-in-the-loop is structural: a risk acceptance, a policy exception or a
legal-conflict decision has no effect until a CISO signs it (M11-03).
"""
from __future__ import annotations

import hashlib
import threading

from ..core.ids import new_id, now_utc, seconds_between
from ..core.textindex import TextIndex
from . import controls as lib
from . import governance, ingest, mapping, resilience, risk as isrm, treatment
from .knowledge import CLAUSES, FRAMEWORKS, OBJECTIVES, objective_name

PENDING = "PENDING_CISO_APPROVAL"
BACKUP_INTERVALS = {"db01": 15, "pay-portal": 15, "mobile-api": 30}
OBJECTIVE_FOR_T1190 = ["APPSEC.INPUT_VALIDATION", "APPSEC.OUTPUT_ENCODING", "ACCESS.AUTHORIZATION", "ACCESS.SESSION_MANAGEMENT",
                       "APPSEC.SECURE_CONFIGURATION", "NETWORK.EGRESS_CONTROL", "APPSEC.BUSINESS_LOGIC", "AI.PROMPT_INJECTION_DEFENCE",
                       "CRYPTO.KEY_MANAGEMENT"]


def risk_id(asset_id: str, objective: str) -> str:
    return "RSK-" + hashlib.sha256(f"{asset_id}|{objective}".encode()).hexdigest()[:8].upper()


class GrcEngine:
    def __init__(self, app) -> None:
        self.app, self.store = app, app.store
        self.lock = threading.RLock()
        self.index = TextIndex()
        self._clauses: dict[str, dict] = {}
        for clause in CLAUSES + self.store.list("clause"):
            self._add_clause(clause)
        self._seed()

    # ============================================================ knowledge base
    def _add_clause(self, clause: dict) -> None:
        self._clauses[clause["clause_id"]] = clause
        text = f"{clause['framework']} {clause['ref']} {clause['title']}. {clause['text']} " + \
               " ".join(OBJECTIVES[o][0] for o in clause["objectives"])
        self.index.add(clause["clause_id"], text, {"framework": clause["framework"]})

    def _seed(self) -> None:
        if self.store.setting("grc_seeded"):
            return
        for control in lib.CONTROLS:
            self.store.put("control", control["control_id"], dict(control))
        for asset in self.app.assets():
            asset["backup_interval_minutes"] = BACKUP_INTERVALS.get(asset["hostname"], asset["rpo_minutes"])
            self.store.put("asset", asset["asset_id"], asset)
        self.store.set_setting("isrm_method", "iso27005")
        self._build_register()
        self.store.set_setting("grc_seeded", True)
        self._snapshot("baseline risk register created")

    def frameworks(self) -> list[dict]:
        out = []
        uploaded = {d["framework"]: d for d in self.store.list("regdoc")}
        for key in list(FRAMEWORKS) + [k for k in uploaded if k not in FRAMEWORKS]:
            meta = FRAMEWORKS.get(key) or {"name": uploaded[key]["name"], "kind": "Uploaded document", "area": "Unseen regulation"}
            out.append({"key": key, **meta, "clauses": sum(1 for c in self._clauses.values() if c["framework"] == key),
                        "source": "uploaded" if key in uploaded else "preloaded", "uploaded": uploaded.get(key)})
        return out

    def clauses(self, framework: str | None = None) -> list[dict]:
        return [c for c in self._clauses.values() if not framework or c["framework"] == framework]

    def controls(self) -> list[dict]:
        return self.store.list("control")

    def ask(self, question: str, k: int = 4) -> dict:
        """Retrieval-augmented answer: retrieve clauses, then write an answer that cites only those clauses."""
        hits = self.index.search(question, k=k)
        facts = {"question": question, "clauses": [{"cite": mapping.label(self._clauses[h["id"]]), "title": self._clauses[h["id"]]["title"],
                                                    "text": self._clauses[h["id"]]["text"]} for h in hits]}

        def local(f: dict) -> str:
            if not f["clauses"]:
                return "No clause in the knowledge base matches this question. Upload the relevant regulation or rephrase."
            return "Based on the retrieved clauses: " + " ".join(f"[{c['cite']}] {c['text']}" for c in f["clauses"])

        answer = self.app.ai.narrate("grc.rag_answer", facts, local, audience="compliance officer")
        citations = [{"clause_id": h["id"], "label": mapping.label(self._clauses[h["id"]]), "title": self._clauses[h["id"]]["title"],
                      "score": h["score"], "matched_terms": h["matched_terms"], "page": self._clauses[h["id"]].get("page"),
                      "source": self._clauses[h["id"]]["source"]} for h in hits]
        valid = all(c["clause_id"] in self._clauses for c in citations)
        self.store.put("rag_log", new_id(), {"question": question, "citations": [c["clause_id"] for c in citations], "valid": valid,
                                             "ts_utc": now_utc(), "provider": answer.provider})
        return {"question": question, "answer": answer.text, "citations": citations, "citations_valid": valid, "generated_by": answer.provider}

    def ingest_document(self, filename: str, data: bytes, actor: str) -> dict:
        """M08-02: read, structure, classify and index an unseen regulation, then report its immediate impact."""
        pages, kind = ingest.read_document(filename, data)
        stem = "".join(ch for ch in filename.rsplit(".", 1)[0].upper() if ch.isalnum())[:10] or "DOC"
        key = f"UPL-{stem}"
        with self.lock:
            for old in [c for c in self._clauses.values() if c["framework"] == key]:       # re-upload replaces the old version
                self.index.remove(old["clause_id"])
                self._clauses.pop(old["clause_id"])
                self.store.delete("clause", old["clause_id"])
            built = ingest.build_clauses(key, pages)
            if not built:
                raise ValueError("no clauses could be recognised. The parser looks for headings such as 'Article 4', 'Section 2.1' or '5.3 Title'.")
            title = next((line.strip() for line in pages[0].splitlines() if len(line.strip()) > 8), filename)[:120]
            for clause in built:
                self.store.put("clause", clause["clause_id"], clause)
                self._add_clause(clause)
            doc = {"framework": key, "name": title, "filename": filename, "kind": kind, "pages": len(pages), "clauses": len(built),
                   "uploaded_by": actor, "uploaded_utc": now_utc(), "sha256": hashlib.sha256(data).hexdigest()}
            self.store.put("regdoc", key, doc)
        gaps = mapping.gap_report(built, self.controls(), self.drift())
        new_conflicts = [c for c in self.conflicts() if key in (c["left"]["clause_id"].split(":")[0], c["right"]["clause_id"].split(":")[0])]
        related = {}
        for fw in FRAMEWORKS:
            result = mapping.map_frameworks(built, self.clauses(fw))
            if result["mappings"]:
                related[fw] = result["counts"]
        return {"document": doc, "clauses": built, "mapped_to": related,
                "gaps": [r for r in gaps["rows"] if r["status"] != "compliant"], "coverage": gaps["by_framework"].get(key),
                "conflicts": new_conflicts,
                "unclassified": [c["clause_id"] for c in built if not c["objectives"]]}

    # ================================================================== mapping
    def map(self, a: str, b: str) -> dict:
        return mapping.map_frameworks(self.clauses(a), self.clauses(b), self.index)

    def matrix(self) -> dict:
        keys = [f["key"] for f in self.frameworks() if f["clauses"]]
        cells = {a: {b: (mapping.map_frameworks(self.clauses(a), self.clauses(b))["counts"] if a != b else None) for b in keys} for a in keys}
        return {"frameworks": keys, "cells": cells}

    def conflicts(self) -> list[dict]:
        found = mapping.find_conflicts(list(self._clauses.values()))
        decided = {d["conflict_id"]: d for d in self.store.list("conflict_decision")}
        for c in found:
            if c["conflict_id"] in decided:
                c["status"], c["decision"] = decided[c["conflict_id"]]["status"], decided[c["conflict_id"]]
        return found

    def drift(self) -> dict:
        """Objective -> verified findings that show its control failing, minus those covered by a validated virtual patch."""
        patched = set(self.store.setting("patched_finding_ids", []))
        out: dict = {}
        for f in self.store.list("finding"):
            if f["domain"] == "chain":
                continue
            row = out.setdefault(f["control_objective"], {"open": 0, "mitigated": 0, "titles": [], "assets": set(), "finding_ids": []})
            if f["finding_id"] in patched:
                row["mitigated"] += 1
            else:
                row["open"] += 1
                row["titles"].append(f["title"])
                row["finding_ids"].append(f["finding_id"])
            row["assets"].add(f["asset_hostname"])
        for row in out.values():
            row["assets"] = sorted(row["assets"])
        return out

    def gaps(self, framework: str | None = None) -> dict:
        return mapping.gap_report(self.clauses(framework), self.controls(), self.drift())

    def policy(self, objective: str) -> dict:
        clauses = [c for c in self._clauses.values() if objective in c["objectives"]]
        built = governance.build_policy_set(objective, clauses, self.controls())
        self.store.put("policy_set", objective, built)
        return built

    def traceability(self, objective: str) -> dict:
        """M09-04: clause -> control -> policy/SOP -> live evidence -> risk, for one control objective."""
        clauses = [c for c in self._clauses.values() if objective in c["objectives"]]
        controls = [c for c in self.controls() if objective in c["objectives"]]
        policy = self.store.get("policy_set", objective) or self.policy(objective)
        findings = [f for f in self.store.list("finding") if f["control_objective"] == objective]
        risks = [r for r in self.store.list("risk") if r["objective"] == objective]
        incident_ids = {i for r in risks for i in r["incident_ids"]}
        incidents = [i for i in self.store.list("incident") if i["incident_id"] in incident_ids]
        nodes, edges = [], []
        add = lambda nid, kind, text, **extra: nodes.append({"id": nid, "kind": kind, "label": text, **extra})
        for c in clauses:
            add(c["clause_id"], "clause", mapping.label(c), title=c["title"], source=c["source"])
            for k in controls:
                edges.append({"from": c["clause_id"], "to": k["control_id"], "label": "implemented by"})
        for k in controls:
            add(k["control_id"], "control", f"{k['control_id']} {k['name']}", status=k["status"])
            edges.append({"from": k["control_id"], "to": policy["policy"]["id"], "label": "governed by"})
        for tier in ("policy", "standard", "sop"):
            add(policy[tier]["id"], tier, policy[tier]["title"])
        edges += [{"from": policy["policy"]["id"], "to": policy["standard"]["id"], "label": "detailed in"},
                  {"from": policy["standard"]["id"], "to": policy["sop"]["id"], "label": "carried out by"}]
        for f in findings:
            add(f["finding_id"], "finding", f["title"], asset=f["asset_hostname"], severity=f["severity"])
            edges.append({"from": policy["sop"]["id"], "to": f["finding_id"], "label": "contradicted by Red evidence"})
        for i in incidents:
            add(i["incident_id"], "incident", i["title"], status=i["containment"]["status"])
            edges.append({"from": policy["sop"]["id"], "to": i["incident_id"], "label": "exercised by Blue evidence"})
        for r in risks:
            add(r["risk_id"], "risk", f"{r['risk_id']} {r['title']}", level=r["residual"]["level"], asset=r["hostname"])
            for f in findings:
                if f["finding_id"] in r["finding_ids"]:
                    edges.append({"from": f["finding_id"], "to": r["risk_id"], "label": "elevates"})
            for i in incidents:
                if i["incident_id"] in r["incident_ids"]:
                    edges.append({"from": i["incident_id"], "to": r["risk_id"], "label": "reduces"})
        return {"objective": objective, "objective_name": objective_name(objective), "nodes": nodes, "edges": edges,
                "counts": {"clauses": len(clauses), "controls": len(controls), "findings": len(findings), "incidents": len(incidents), "risks": len(risks)}}

    # ============================================================ risk register
    def method(self) -> str:
        return self.store.setting("isrm_method", "iso27005")

    def _dependents(self) -> dict:
        counts: dict = {}
        for a in self.app.assets():
            for dep in a.get("depends_on", []):
                counts[dep] = counts.get(dep, 0) + 1
        return counts

    def _build_register(self) -> None:
        for asset in self.app.assets():
            for title, objective, stride in isrm.THREATS.get(asset["asset_type"], []):
                exposed = asset["asset_type"] in isrm.EXPOSED_TYPES
                risk = {"risk_id": risk_id(asset["asset_id"], objective), "asset_id": asset["asset_id"], "hostname": asset["hostname"],
                        "title": title, "objective": objective, "stride": stride, "owner": asset["business_owner"],
                        "baseline_likelihood": 3 if exposed else 2, "likelihood": 3 if exposed else 2,
                        "impact": isrm.TIER_IMPACT[asset["criticality_tier"]], "vulnerability": 1,
                        "finding_ids": [], "incident_ids": [], "blue_effects": {}, "patch_effect": 0.0, "safeguards": [],
                        "treatment": {"strategy": None, "status": "none"}, "status": "open", "history": []}
                self._recalc(risk, "baseline", save=True)

    def _recalc(self, risk: dict, reason: str, save: bool = True) -> dict:
        asset = self.app.asset(risk["asset_id"])
        inputs = {"likelihood": risk["likelihood"], "impact": risk["impact"], "vulnerability": risk["vulnerability"],
                  "asset_value": isrm.TIER_VALUE[asset["criticality_tier"]],
                  "impact_areas": isrm.impact_areas(asset, self._dependents().get(asset["asset_id"], 0))}
        inherent = isrm.score(inputs, self.method())
        patched = set(self.store.setting("patched_finding_ids", []))
        bypassed = any(f not in patched for f in risk["finding_ids"])
        effects, parts = [], []
        for control in self.controls():
            if risk["objective"] not in control["objectives"]:
                continue
            designed = {"implemented": 0.5, "partial": 0.25, "planned": 0.0}[control["status"]]
            credited = designed * 0.2 if bypassed else designed       # a control with a proven bypass keeps 20% of its credit
            if credited:
                effects.append(credited)
                parts.append({"source": control["control_id"], "name": control["name"], "effect": round(credited, 3),
                              "note": "credited at 20%: verified findings show it being bypassed" if bypassed else f"status {control['status']}"})
        for incident_id, effect in risk["blue_effects"].items():
            if effect:
                effects.append(effect)
                parts.append({"source": "Blue response", "name": f"incident {incident_id[:8]}", "effect": effect, "note": "detection and containment outcome"})
        if risk["patch_effect"]:
            effects.append(risk["patch_effect"])
            parts.append({"source": "Virtual patch", "name": "validated by PoC replay", "effect": risk["patch_effect"], "note": "compensating control"})
        catalogue = {s["safeguard_id"]: s for s in lib.SAFEGUARDS}
        for sid in risk["safeguards"]:
            effect = catalogue[sid]["effects"].get(risk["objective"], 0.0)
            if effect:
                effects.append(effect)
                parts.append({"source": sid, "name": catalogue[sid]["name"], "effect": effect, "note": "implemented safeguard"})
        effectiveness = isrm.combine(effects)
        residual_norm = round(inherent["normalised"] * (1 - effectiveness), 1)
        risk.update(inputs=inputs, inherent=inherent, control_effectiveness=effectiveness, effectiveness_parts=parts,
                    residual={"normalised": residual_norm, "level": isrm.level_of(residual_norm),
                              "formula": "residual = inherent x (1 - combined control effectiveness); combined = 1 - product(1 - each effect)"},
                    money=isrm.money(asset, risk["likelihood"], risk["impact"], effectiveness), updated_utc=now_utc())
        risk["history"] = (risk["history"] + [{"ts_utc": risk["updated_utc"], "reason": reason, "likelihood": risk["likelihood"],
                                               "inherent": inherent["normalised"], "residual": residual_norm,
                                               "effectiveness": effectiveness}])[-60:]
        if save:
            self.store.put("risk", risk["risk_id"], risk)
        return risk

    def register(self) -> list[dict]:
        return sorted(self.store.list("risk"), key=lambda r: (-r["residual"]["normalised"], -r["inherent"]["normalised"]))

    def set_method(self, method: str) -> dict:
        if method not in isrm.METHODS:
            raise ValueError(f"unknown methodology; choose one of {sorted(isrm.METHODS)}")
        with self.lock:
            self.store.set_setting("isrm_method", method)
            for risk in self.store.list("risk"):
                self._recalc(risk, f"methodology changed to {isrm.METHODS[method][0]}")
        self._snapshot(f"methodology: {isrm.METHODS[method][0]}")
        return self.posture()

    def compare_methods(self, rid: str) -> dict:
        risk = self.store.get("risk", rid)
        return {"risk_id": rid, "title": risk["title"], "inputs": risk["inputs"],
                "methods": [isrm.score(risk["inputs"], m) for m in isrm.METHODS]}

    def posture(self) -> dict:
        risks = self.store.list("risk")
        levels = lambda key: {lvl: sum(1 for r in risks if r[key]["level"] == lvl) for lvl in ("Critical", "High", "Medium", "Low")}
        mean = lambda key: round(sum(r[key]["normalised"] for r in risks) / len(risks), 1) if risks else 0.0
        return {"method": self.method(), "method_name": isrm.METHODS[self.method()][0], "risks": len(risks),
                "inherent_by_level": levels("inherent"), "residual_by_level": levels("residual"),
                "mean_inherent": mean("inherent"), "mean_residual": mean("residual"),
                "ale_usd": sum(r["money"]["ale_usd"] for r in risks), "residual_ale_usd": sum(r["money"]["residual_ale_usd"] for r in risks),
                "elevated_by_red": sum(1 for r in risks if r["finding_ids"]), "reduced_by_blue": sum(1 for r in risks if r["blue_effects"] or r["patch_effect"]),
                "pending_signoffs": len([s for s in self.store.list("signoff") if s["state"] == PENDING])}

    def _snapshot(self, reason: str, run_id: str | None = None) -> None:
        p = self.posture()
        self.store.put("posture", new_id(), {"ts_utc": now_utc(), "reason": reason, "run_id": run_id, "mean_inherent": p["mean_inherent"],
                                             "mean_residual": p["mean_residual"], "ale_usd": p["ale_usd"],
                                             "residual_ale_usd": p["residual_ale_usd"], "critical_or_high": p["residual_by_level"]["Critical"] + p["residual_by_level"]["High"]})

    def posture_history(self) -> list[dict]:
        return sorted(self.store.list("posture"), key=lambda s: s["ts_utc"])

    def _risk_for(self, asset: dict, objective: str, title: str | None = None) -> dict:
        rid = risk_id(asset["asset_id"], objective)
        risk = self.store.get("risk", rid)
        if risk:
            return risk
        risk = {"risk_id": rid, "asset_id": asset["asset_id"], "hostname": asset["hostname"],
                "title": title or f"Weakness in {objective_name(objective).lower()} on {asset['hostname']}", "objective": objective,
                "stride": [], "owner": asset["business_owner"], "baseline_likelihood": 2, "likelihood": 2,
                "impact": isrm.TIER_IMPACT[asset["criticality_tier"]], "vulnerability": 1, "finding_ids": [], "incident_ids": [],
                "blue_effects": {}, "patch_effect": 0.0, "safeguards": [], "treatment": {"strategy": None, "status": "none"},
                "status": "open", "history": []}
        return self._recalc(risk, "created from live evidence")

    # ---------------------------------------------------- M10-03: Red webhook
    def on_finding(self, finding: dict) -> dict:
        with self.lock:
            asset = self.app.asset(finding["asset_id"])
            objective = finding["control_objective"] if finding.get("control_objective") in OBJECTIVES else "APPSEC.SECURE_CONFIGURATION"
            risk = self._risk_for(asset, objective)
            before = {"likelihood": risk["likelihood"], "inherent": risk["inherent"]["normalised"], "level": risk["inherent"]["level"],
                      "residual": risk["residual"]["normalised"]}
            score = finding["cvss"]["base_score"]
            proven = 5 if score >= 9 or finding["domain"] == "chain" else 5 if score >= 7 else 4      # a working exploit is at least "likely"
            risk["likelihood"] = max(risk["likelihood"], proven)
            risk["vulnerability"] = 3
            risk["stride"] = sorted(set(risk["stride"]) | set(finding["stride"]))
            if finding["finding_id"] not in risk["finding_ids"]:
                risk["finding_ids"].append(finding["finding_id"])
            risk["status"] = "elevated"
            self._recalc(risk, f"Red finding verified: {finding['title']}")
            drifting = [c["control_id"] for c in self.controls() if objective in c["objectives"]]
            effect = {"risk_id": risk["risk_id"], "risk_title": risk["title"], "likelihood": [before["likelihood"], risk["likelihood"]],
                      "inherent": [before["inherent"], risk["inherent"]["normalised"]], "level": [before["level"], risk["inherent"]["level"]],
                      "residual": [before["residual"], risk["residual"]["normalised"]], "compliance_drift_controls": drifting}
            self.app.trace(finding["exercise_run_id"], "risk",
                           f"Inherent risk {risk['risk_id']} {before['inherent']:g} -> {risk['inherent']['normalised']:g} ({risk['inherent']['level']})",
                           asset_id=asset["asset_id"], ref=risk["risk_id"], actor="mobius-grc",
                           detail={"cause": finding["title"], "likelihood": effect["likelihood"], "drift_controls": drifting})
            self._snapshot(f"Red: {finding['title']}", finding["exercise_run_id"])
            return {"risk_update": effect}

    # --------------------------------------------------- M10-04: Blue webhook
    def on_incident(self, incident: dict) -> dict:
        with self.lock:
            asset = self.app.asset(incident["asset_id"])
            run_findings = {f["finding_id"]: f for f in self.store.list("finding")
                            if incident.get("exercise_run_id") and f["exercise_run_id"] == incident["exercise_run_id"] and f["asset_id"] == asset["asset_id"]}
            patch = incident["containment"].get("virtual_patch") or {}
            validated = set(patch.get("validated_finding_ids", []))
            if validated:
                self.store.set_setting("patched_finding_ids", sorted(set(self.store.setting("patched_finding_ids", [])) | validated))
            targets = [r for r in self.store.list("risk") if r["asset_id"] == asset["asset_id"] and set(r["finding_ids"]) & set(run_findings)]
            if not targets:
                objective = isrm.TECHNIQUE_OBJECTIVE.get(incident["technique"], "APPSEC.INPUT_VALIDATION" if incident["technique"] == "T1190" else "LOGGING.MONITORING")
                risk = self._risk_for(asset, objective)
                if not incident["xai"].get("uncertain"):
                    risk["likelihood"] = max(risk["likelihood"], 4)              # the threat was observed in this environment
                    risk["vulnerability"] = max(risk["vulnerability"], 2)
                targets = [risk]
            sla = self.app.company["sla_targets_minutes"][str(asset["criticality_tier"])]
            status, kpi = incident["containment"]["status"], incident["kpi"]
            if status in ("auto_contained", "contained"):
                effect = 0.35 if (kpi.get("mttc_sec") or 0) <= sla["mttc"] * 60 else 0.2
                effect += 0.1 if incident["status"] == "resolved" else 0.0
            else:
                effect = {"pending_approval": 0.05, "escalated_uncertain": 0.05, "blocked_by_guardrail": 0.05}.get(status, 0.0)
            deltas = []
            for risk in targets:
                before = risk["residual"]["normalised"]
                if incident["incident_id"] not in risk["incident_ids"]:
                    risk["incident_ids"].append(incident["incident_id"])
                risk["blue_effects"][incident["incident_id"]] = round(effect, 3)
                mine = [f for f in risk["finding_ids"] if f in run_findings]
                if mine and validated:
                    risk["patch_effect"] = round(0.6 * len([f for f in mine if f in validated]) / len(mine), 3)
                self._recalc(risk, f"Blue incident #{incident['sequence']}: {status}")
                deltas.append({"risk_id": risk["risk_id"], "risk_title": risk["title"], "residual_before": before,
                               "residual_after": risk["residual"]["normalised"], "level_after": risk["residual"]["level"],
                               "control_effectiveness": risk["control_effectiveness"]})
                if before != risk["residual"]["normalised"]:
                    self.app.trace(incident.get("exercise_run_id"), "risk",
                                   f"Residual risk {risk['risk_id']} {before:g} -> {risk['residual']['normalised']:g} ({risk['residual']['level']})",
                                   asset_id=asset["asset_id"], ref=risk["risk_id"], actor="mobius-grc",
                                   detail={"cause": f"containment {status}", "effectiveness": risk["control_effectiveness"]})
            self._snapshot(f"Blue: {incident['title']} ({status})", incident.get("exercise_run_id"))
            aar = None
            if incident["status"] == "resolved" and not self.store.exists("aar", incident["incident_id"]):
                aar = self.aar(incident["incident_id"])["title"]
            return {"risk_updates": deltas, "aar_generated": aar}

    # ================================================================ treatment
    def ale_rows(self) -> list[dict]:
        return [{"risk_id": r["risk_id"], "title": r["title"], "hostname": r["hostname"], "objective": r["objective"],
                 "ale_usd": r["money"]["residual_ale_usd"]} for r in self.store.list("risk") if r["money"]["residual_ale_usd"] > 0]

    def optimise(self, budget: float) -> dict:
        result = treatment.optimise(self.ale_rows(), lib.SAFEGUARDS, budget)
        self.store.put("optimiser_run", "latest", result | {"ts_utc": now_utc()})
        return result

    def treat(self, rid: str, strategy: str, body: dict, actor: str) -> dict:
        """M11-01: record one of the four treatment strategies for a risk."""
        with self.lock:
            risk = self.store.get("risk", rid)
            if not risk:
                raise KeyError(rid)
            if strategy == "mitigate":
                chosen = [s for s in body.get("safeguard_ids", []) if any(x["safeguard_id"] == s for x in lib.SAFEGUARDS)]
                if not chosen:
                    raise ValueError("choose at least one safeguard to mitigate with")
                implemented = bool(body.get("implemented"))
                risk["treatment"] = {"strategy": "mitigate", "status": "implemented" if implemented else "planned", "safeguard_ids": chosen,
                                     "by": actor, "at_utc": now_utc()}
                risk["safeguards"] = sorted(set(risk["safeguards"]) | set(chosen)) if implemented else risk["safeguards"]
                risk["status"] = "treated" if implemented else risk["status"]
            elif strategy == "transfer":
                option = next((o for o in lib.TRANSFER_OPTIONS if o["option_id"] == body.get("option_id")), None)
                if not option:
                    raise ValueError("choose a transfer option")
                effect = treatment.transfer_effect(risk["money"]["residual_ale_usd"], risk["money"]["sle_usd"], option)
                risk["treatment"] = {"strategy": "transfer", "status": "implemented", **effect, "by": actor, "at_utc": now_utc()}
                risk["status"] = "treated"
            elif strategy == "avoid":
                if len(str(body.get("change", ""))) < 10:
                    raise ValueError("describe the activity that will be stopped or removed")
                risk["treatment"] = {"strategy": "avoid", "status": "implemented", "change": body["change"], "by": actor, "at_utc": now_utc()}
                risk["likelihood"], risk["status"] = 1, "treated"
            elif strategy == "accept":
                if len(str(body.get("justification", ""))) < 20:
                    raise ValueError("a business justification of at least 20 characters is required to request acceptance")
                signoff = self.request_signoff("risk_acceptance", rid, f"Accept {rid}: {risk['title']} on {risk['hostname']}", actor,
                                               {"justification": body["justification"], "expires": body.get("expires"),
                                                "residual": risk["residual"], "residual_ale_usd": risk["money"]["residual_ale_usd"]})
                risk["treatment"] = {"strategy": "accept", "status": PENDING, "signoff_id": signoff["signoff_id"], "by": actor, "at_utc": now_utc()}
            else:
                raise ValueError("strategy must be mitigate, transfer, avoid or accept")
            self._recalc(risk, f"treatment: {strategy} ({risk['treatment']['status']})")
            self._snapshot(f"treatment {strategy} on {rid}")
            return risk

    # ---------------------------------------------------------------- sign-off
    def request_signoff(self, kind: str, subject_id: str, title: str, actor: str, details: dict) -> dict:
        signoff = {"signoff_id": new_id(), "kind": kind, "subject_id": subject_id, "title": title, "requested_by": actor,
                   "requested_utc": now_utc(), "details": details, "state": PENDING, "decision": None}
        self.store.put("signoff", signoff["signoff_id"], signoff)
        self.app.audit.record(actor, "requester", f"signoff.requested.{kind}", subject_id, {"signoff_id": signoff["signoff_id"]})
        return signoff

    def decide_signoff(self, signoff_id: str, user: dict, approve: bool, rationale: str) -> dict:
        """M11-03: only a signed human decision moves anything out of PENDING_CISO_APPROVAL."""
        with self.lock:
            signoff = self.store.get("signoff", signoff_id)
            if not signoff:
                raise KeyError(signoff_id)
            if signoff["state"] != PENDING:
                raise ValueError(f"this item was already {signoff['state']}")
            if len(rationale.strip()) < 20:
                raise ValueError("a signed rationale of at least 20 characters is required")
            payload = {"signoff_id": signoff_id, "kind": signoff["kind"], "subject_id": signoff["subject_id"],
                       "approve": approve, "rationale": rationale.strip()}
            signoff["state"] = "APPROVED" if approve else "REJECTED"
            signoff["decision"] = {**payload, "signer": user["sub"], "signer_name": user.get("name"), "signed_utc": now_utc(),
                                   "signature": self.app.auth.sign(user["sub"], payload), "algorithm": "HMAC-SHA256 over signer + decision"}
            self.store.put("signoff", signoff_id, signoff)
            if signoff["kind"] == "risk_acceptance":
                risk = self.store.get("risk", signoff["subject_id"])
                risk["treatment"]["status"] = signoff["state"]
                risk["status"] = "accepted" if approve else "open"
                self._recalc(risk, f"risk acceptance {signoff['state']} by {user['sub']}")
            elif signoff["kind"] == "conflict_resolution":
                self.store.put("conflict_decision", signoff["subject_id"], {
                    "conflict_id": signoff["subject_id"], "status": "RESOLVED_BY_LEGAL_REVIEW" if approve else "REJECTED_NEEDS_REWORK",
                    "chosen_option": signoff["details"].get("option"), **signoff["decision"]})
            elif signoff["kind"] == "aar_signoff":
                aar = self.store.get("aar", signoff["subject_id"])
                if aar:
                    aar["status"] = "SIGNED" if approve else "RETURNED"
                    aar["signed"] = signoff["decision"]
                    self.store.put("aar", aar["incident_id"], aar)
            self.app.audit.record(user["sub"], user["role"], f"signoff.{signoff['state'].lower()}.{signoff['kind']}", signoff["subject_id"],
                                  {"signoff_id": signoff_id, "signature": signoff["decision"]["signature"][:16]})
            return signoff

    def signoffs(self) -> list[dict]:
        items = sorted(self.store.list("signoff"), key=lambda s: s["requested_utc"], reverse=True)
        for s in items:
            if s["decision"]:
                d = s["decision"]
                payload = {k: d[k] for k in ("signoff_id", "kind", "subject_id", "approve", "rationale")}
                s["signature_valid"] = self.app.auth.signature_valid(d["signer"], payload, d["signature"])
        return items

    # =============================================================== resilience
    def bia(self) -> dict:
        return resilience.bia_table(self.app.assets())

    def update_bia(self, asset_id: str, values: dict, actor: str) -> dict:
        asset = self.app.asset(asset_id)
        if not asset:
            raise KeyError(asset_id)
        merged = {k: values.get(k, asset.get(k)) for k in ("rto_minutes", "wrt_minutes", "mtd_minutes", "rpo_minutes", "backup_interval_minutes")}
        check = resilience.validate_bia(merged["rto_minutes"], merged["wrt_minutes"], merged["mtd_minutes"], merged["rpo_minutes"],
                                        merged["backup_interval_minutes"])
        if not check["valid"]:
            return {"saved": False, **check}
        asset.update(merged, updated_utc=now_utc())
        self.store.put("asset", asset_id, asset)
        self.app.audit.record(actor, "ciso", "bia.updated", asset["hostname"], merged)
        return {"saved": True, **check}

    def site(self, asset_id: str, budget: float, primary_cost: float) -> dict:
        asset = self.app.asset(asset_id)
        out = resilience.recommend_site(asset["mtd_minutes"], asset["wrt_minutes"], asset["rpo_minutes"], budget, primary_cost,
                                        asset.get("revenue_per_hour_usd", 0))
        return {"asset": asset["hostname"], "mtd_minutes": asset["mtd_minutes"], "wrt_minutes": asset["wrt_minutes"], **out}

    def start_clocks(self, incident_id: str, aware_utc: str | None, actor: str) -> dict:
        incident = self.store.get("incident", incident_id)
        if not incident:
            raise KeyError(incident_id)
        asset = self.app.asset(incident["asset_id"])
        extra = [c for c in self._clauses.values() if c["source"] == "uploaded" and "IR.BREACH_NOTIFICATION" in c["objectives"]]
        record = {"incident_id": incident_id, "asset": asset["hostname"], "aware_utc": aware_utc or incident["timeline"]["detected_utc"],
                  "started_by": actor, "data_classes": asset.get("data_classes", []),
                  "clocks": resilience.breach_clocks(aware_utc or incident["timeline"]["detected_utc"], asset["applicable_standards"], extra)}
        self.store.put("breach_clock", incident_id, record)
        self.app.audit.record(actor, "ciso", "breach.clocks_started", incident_id, {"clocks": len(record["clocks"])})
        return self.clocks(incident_id)

    def clocks(self, incident_id: str | None = None) -> dict | list:
        records = [self.store.get("breach_clock", incident_id)] if incident_id else self.store.list("breach_clock")
        out = [{**r, "clocks": [resilience.clock_status(c) for c in r["clocks"]]} for r in records if r]
        return (out[0] if out else {}) if incident_id else out

    def notify_clock(self, incident_id: str, key: str, evidence: str, actor: str) -> dict:
        record = self.store.get("breach_clock", incident_id)
        for clock in record["clocks"]:
            if clock["key"] == key:
                clock.update(notified_utc=now_utc(), evidence=evidence, notified_by=actor)
        self.store.put("breach_clock", incident_id, record)
        self.app.audit.record(actor, "ciso", "breach.notified", f"{incident_id}:{key}", {"evidence": evidence[:120]})
        return self.clocks(incident_id)

    def aar(self, incident_id: str) -> dict:
        incident = self.store.get("incident", incident_id)
        if not incident:
            raise KeyError(incident_id)
        asset = self.app.asset(incident["asset_id"])
        findings = [f for f in self.store.list("finding") if incident.get("exercise_run_id")
                    and f["exercise_run_id"] == incident["exercise_run_id"] and f["asset_id"] == asset["asset_id"]]
        clocks = (self.clocks(incident_id) or {}).get("clocks", [])
        patch = incident["containment"].get("virtual_patch") or {}
        titles = {f["finding_id"]: f["title"] for f in findings}
        patches = [{"status": "validated", "finding_title": titles.get(i, i)} for i in patch.get("validated_finding_ids", [])] + \
                  [{"status": "not_patchable", "finding_title": titles.get(i, i)} for i in patch.get("unpatchable_finding_ids", [])]
        doc = resilience.build_aar(incident, asset, findings, self.app.company["sla_targets_minutes"][str(asset["criticality_tier"])], patches, clocks)

        def local(f: dict) -> str:
            met = "met" if f["sla_met"] else "did not meet"
            return (f"On {f['asset']} (Tier {f['tier']}) the SOC handled '{f['technique']}'. The response {met} the service-level targets. "
                    f"{len(f['root_causes'])} verified weakness(es) contributed. What went well: {' '.join(f['went_well']) or 'nothing recorded.'} "
                    f"To improve: {' '.join(f['to_improve']) or 'nothing recorded.'}")

        narrative = self.app.ai.narrate("grc.aar", {"asset": doc["asset"], "tier": doc["asset_tier"], "technique": doc["technique"],
                                                    "sla_met": doc["sla_met"], "root_causes": doc["root_causes"][:5],
                                                    "went_well": doc["went_well"], "to_improve": doc["to_improve"]}, local,
                                        run_id=incident.get("exercise_run_id"), audience="executive board")
        doc.update(narrative=narrative.text, generated_by=narrative.provider, run_id=incident.get("exercise_run_id"))
        previous = self.store.get("aar", incident_id)
        if previous and previous.get("status") == "SIGNED":
            return previous
        self.store.put("aar", incident_id, doc)
        self.app.trace(incident.get("exercise_run_id"), "aar", doc["title"], asset_id=asset["asset_id"], ref=incident_id, actor="mobius-grc",
                       detail={"sla_met": doc["sla_met"], "recommendations": len(doc["recommendations"])})
        return doc

    def fixtures(self) -> dict:
        """Snapshots used by Standalone Mode (A-04) so Red and Blue can run without GRC."""
        from ..api.routes_bridge import profile_of
        return {"asset_profiles.json": [profile_of(a) for a in self.app.assets()]}

    def kpi_compliance(self) -> list[dict]:
        rows = []
        for incident in self.store.list("incident"):
            asset = self.app.asset(incident["asset_id"])
            sla = self.app.company["sla_targets_minutes"][str(asset["criticality_tier"])]
            row = {"incident_id": incident["incident_id"], "title": incident["title"], "asset": asset["hostname"], "tier": asset["criticality_tier"]}
            for key in ("mttd", "mttc", "mttr"):
                value = incident["kpi"].get(f"{key}_sec")
                row[key] = {"actual_sec": value, "target_sec": sla[key] * 60, "met": None if value is None else value <= sla[key] * 60}
            rows.append(row)
        return rows

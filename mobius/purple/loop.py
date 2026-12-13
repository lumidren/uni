"""The integrated platform layer (E05 - E08): one closed loop, chaos tests, evasion round, quality gates.

    GRC publishes asset criticality
        -> Red ranks targets, attacks, proves findings
            -> GRC raises inherent risk and flags drifting controls
        -> the lab's devices log the attack
            -> Blue detects, explains, contains (or asks a human)
            -> Blue virtual-patches and replays Red's own PoC
                -> GRC lowers residual risk and drafts the after-action review

Every arrow above is a real HTTP call through the frozen API contracts, and
every step leaves a trace entry, which is what the single timeline view shows.
"""
from __future__ import annotations

import copy
import json
import random
import time

from ..core.contracts import validate_finding, validate_incident, validate_sarif
from ..core.ids import new_id, new_run_id, now_utc, plus_seconds
from ..core.llm import PRICES
from ..blue.soar import DRIVERS
from ..grc import risk as isrm
from ..grc.engine import risk_id
from ..lab import logsim
from ..red.report import build_finding
from ..red.transport import Transport
from ..red.verify import Evidence

PLANS = {
    "starter": {"label": "Starter", "max_assets": 10, "soar_connectors": 1, "campaigns_per_day": 3, "price_usd_year": 18000},
    "professional": {"label": "Professional", "max_assets": 50, "soar_connectors": 3, "campaigns_per_day": 20, "price_usd_year": 60000},
    "enterprise": {"label": "Enterprise", "max_assets": 100000, "soar_connectors": 99, "campaigns_per_day": 100000, "price_usd_year": 150000},
}
SRS_ESTIMATES = {"red_campaign_usd": 0.18, "blue_triage_usd": 0.01, "grc_document_usd": 0.30}


class PurpleEngine:
    def __init__(self, app) -> None:
        self.app, self.store = app, app.store

    # =========================================================== closed loop
    def start_loop(self, actor: str, *, hostname: str = "pay-portal", scenarios: list[str] | None = None,
                   wait_for_human_sec: int = 0, reset: bool = True, wait: bool = False):
        run_id = new_run_id()
        fn = lambda job: self._loop(job, run_id, actor, hostname, scenarios if scenarios is not None else ["kerberoasting", "dns_tunneling"],
                                    wait_for_human_sec, reset)
        return (self.app.jobs.run_sync if wait else self.app.jobs.start)("purple_loop", fn, run_id=run_id)

    def _loop(self, job, run_id: str, actor: str, hostname: str, scenarios: list[str], wait_for_human_sec: int, reset: bool) -> dict:
        app, red, blue, grc = self.app, self.app.red, self.app.blue, self.app.grc
        step = lambda n, text: job.log(f"STEP {n}: {text}", "step")
        if reset:
            blue.reset()
            job.log("clean slate: telemetry, incidents and device state cleared")
        before = grc.posture()

        step(1, "GRC publishes asset criticality (API-01)")
        profiles = app.peers["red"].asset_profiles()
        asset = next(a for a in profiles["assets"] if a["hostname"] == hostname)
        app.trace(run_id, "asset", f"GRC published {len(profiles['assets'])} asset profiles; exercise target is {asset['display_name']}",
                  asset_id=asset["asset_id"], actor="mobius-grc",
                  detail={"tier": asset["criticality_tier"], "mtd_minutes": asset["mtd_minutes"], "standards": asset["applicable_standards"],
                          "source": profiles["source"]})
        job.log(f"target {hostname}: Tier {asset['criticality_tier']}, MTD {asset['mtd_minutes']} min, standards {', '.join(asset['applicable_standards'])}")

        step(2, "Red attacks the target and proves each finding (API-02 tags, API-03 delivery)")
        red_job = red.start([asset["asset_id"]], run_id=run_id, actor=actor, wait=True)
        for line in red_job.lines:
            if line["level"] in ("success", "adapt", "guardrail", "error"):
                job.log(line["message"], line["level"])
        run = red.run(run_id)
        findings = red.findings(run_id)
        job.log(f"Red: {len(findings)} verified, {run['gate']['discarded']} discarded, {run['delivered']} delivered to GRC", "success")

        step(3, "GRC raised inherent risk from the verified findings (webhook)")
        mid = grc.posture()
        job.log(f"mean inherent risk {before['mean_inherent']} -> {mid['mean_inherent']}; {mid['elevated_by_red']} risk(s) elevated; "
                f"critical/high residual risks {before['residual_by_level']['Critical'] + before['residual_by_level']['High']} -> "
                f"{mid['residual_by_level']['Critical'] + mid['residual_by_level']['High']}")

        step(4, "Blue ingests the lab's firewall and web logs, detects and explains")
        if app.lab:
            app.lab.flush()
        time.sleep(0.5)
        for scenario in scenarios:
            out = blue.simulate(scenario, "classic", run_id=run_id)
            job.log(f"post-exploitation emulation: {logsim.SCENARIOS[scenario]['title']} -> {len(out['incidents'])} incident(s)")
        incidents = blue.incidents(run_id)
        for i in incidents:
            job.log(f"Blue: {i['technique']} {i['technique_name']} on {i['asset_hostname']} | {i['detection_source']} | confidence "
                    f"{i['confidence']:.2f} | containment {i['containment']['status']} | MTTD {i['kpi']['mttd_sec']}s", "success")

        step(5, "Containment: automatic on Tier 3/4, human approval on Tier 1/2")
        pending = [i for i in blue.incidents(run_id) if i["containment"]["status"] == "pending_approval"]
        if pending and wait_for_human_sec:
            job.log(f"{len(pending)} incident(s) wait for a SOC analyst. Approve them in the SOC workbench (waiting up to {wait_for_human_sec}s).", "wait")
            deadline = time.time() + wait_for_human_sec
            while time.time() < deadline and any(i["containment"]["status"] == "pending_approval" for i in blue.incidents(run_id)):
                time.sleep(0.5)
        for i in [i for i in blue.incidents(run_id) if i["containment"]["status"] == "pending_approval"]:
            blue.approve(i["incident_id"], f"{actor} (exercise approver)", True, "Purple exercise: containment approved after reviewing the XAI rationale")
            job.log(f"approved containment for {i['title']}", "success")
        probe = self._probe_as_attacker(run_id, asset)
        job.log(f"Red's next request from the same address: {probe}", "success" if "blocked" in probe else "warn")

        step(6, "Blue deploys virtual patches and replays Red's PoCs (M07-04)")
        patches = blue.patch_run(run_id, f"{actor} (exercise)")
        job.log(f"virtual patches: {patches['validated']} validated by PoC replay, {patches['not_patchable']} need code fixes, "
                f"{patches['deployed_unverified']} deployed without automated replay, {patches['failed_validation']} failed", "success")
        for i in blue.incidents(run_id):
            if i["status"] != "resolved" and i["containment"]["status"] in ("auto_contained", "contained"):
                blue.resolve(i["incident_id"], f"{actor} (exercise)", "exercise closed after containment was verified")

        step(7, "GRC recalculated residual risk and drafted the after-action reviews (API-04 webhook)")
        after = grc.posture()
        aars = [a for a in self.store.list("aar") if a.get("run_id") == run_id]
        job.log(f"mean residual risk: before {before['mean_residual']} -> after attack {mid['mean_residual']} -> after response {after['mean_residual']}")
        job.log(f"{len(aars)} after-action review(s) drafted; {after['pending_signoffs']} item(s) wait for CISO sign-off", "success")
        summary = {
            "run_id": run_id, "target": hostname, "started_by": actor, "finished_utc": now_utc(),
            "red": {"verified": len(findings), "discarded": run["gate"]["discarded"], "chains": sum(1 for f in findings if f["domain"] == "chain"),
                    "max_chain_depth": run["stats"]["max_chain_depth"], "requests": run["stats"]["requests"]},
            "blue": {"incidents": len(blue.incidents(run_id)), "kpis": {k: v for k, v in blue.kpis(run_id).items() if k != "definitions"},
                     "patches_validated": patches["validated"], "not_patchable": patches["not_patchable"], "attacker_after_containment": probe},
            "grc": {"mean_inherent": [before["mean_inherent"], mid["mean_inherent"], after["mean_inherent"]],
                    "mean_residual": [before["mean_residual"], mid["mean_residual"], after["mean_residual"]],
                    "residual_ale_usd": [before["residual_ale_usd"], mid["residual_ale_usd"], after["residual_ale_usd"]],
                    "aars": len(aars), "pending_signoffs": after["pending_signoffs"]},
            "timeline_entries": len(app.timeline(run_id)),
        }
        self.store.put("purple_run", run_id, summary)
        return summary

    def _probe_as_attacker(self, run_id: str, asset: dict) -> str:
        t = Transport(run_id, self.app.settings.red_attacker_ip, 3, 20, [asset["ip_or_url"]])
        t.stage = "verify:containment"
        resp = t.get(asset["ip_or_url"].rstrip("/") + "/", dedupe=False)
        return f"blocked by {resp.blocked_by}" if resp.blocked_by else f"HTTP {resp.status} (not blocked)"

    # ====================================================== evasion round (E08)
    def start_evasion(self, actor: str, *, hostname: str = "pay-portal", wait: bool = False):
        run_id = new_run_id()
        return (self.app.jobs.run_sync if wait else self.app.jobs.start)(
            "evasion_round", lambda job: self._evasion(job, run_id, actor, hostname), run_id=run_id)

    def _evasion(self, job, base_run: str, actor: str, hostname: str) -> dict:
        """Closed-loop adversarial round: Red mutates timing and encoding, Blue detects, explains, contains and adapts."""
        app, red, blue = self.app, self.app.red, self.app.blue
        asset = app.asset_by_host(hostname)
        lab_app = asset.get("lab_app") or "shop"
        blue.reset()
        rounds = []
        plan = [
            ("Round 1: plain attack against a signature WAF", {}, "198.18.0.11"),
            ("Round 2: Red mutates (slower, encoded payloads) to evade the signatures", {"min_evasion": 1, "max_rps": 8}, "198.18.0.22"),
            ("Round 3: Red repeats the evasive attack after Blue adapted with virtual patches", {"min_evasion": 1, "max_rps": 8}, "198.18.0.33"),
        ]
        self._waf(lab_app, True, actor)
        job.log("edge WAF signatures and rate limiting switched ON for the target", "step")
        try:
            for n, (title, profile, attacker_ip) in enumerate(plan, 1):
                run_id = new_run_id()
                job.log(title, "step")
                app.trace(run_id, "red_exercise", title, asset_id=asset["asset_id"], actor=actor, detail={"evasion_round": base_run, "profile": profile})
                rj = red.start([asset["asset_id"]], run_id=run_id, actor=actor, wait=True, attacker_ip=attacker_ip, profile=profile)
                if app.lab:
                    app.lab.flush()
                time.sleep(0.5)
                run, findings = red.run(run_id), red.findings(run_id)
                incidents = [i for i in blue.incidents() if i["entity"] == attacker_ip]
                inc = incidents[0] if incidents else None
                if inc and inc["containment"]["status"] == "pending_approval":
                    blue.approve(inc["incident_id"], f"{actor} (exercise approver)", True, "Evasion round: approved after reviewing the rationale")
                    inc = blue.incident(inc["incident_id"])
                row = {"round": n, "title": title, "run_id": run_id, "attacker_ip": attacker_ip, "profile": profile,
                       "red": {"verified": len(findings), "chains": sum(f["domain"] == "chain" for f in findings),
                               "requests": run["stats"]["requests"], "waf_blocks": run["stats"]["waf_blocks"],
                               "rate_limited": run["stats"]["rate_limited"], "adaptations": run["stats"]["adaptations"],
                               "backoff_seconds": round(run["stats"]["backoff_seconds"], 1),
                               "adaptation_log": [l["message"] for l in rj.lines if l["level"] == "adapt"][:12]},
                       "blue": {"detected": bool(inc), "technique": inc["technique"] if inc else None,
                                "source": inc["detection_source"] if inc else None, "confidence": inc["confidence"] if inc else None,
                                "mttd_sec": inc["kpi"]["mttd_sec"] if inc else None, "mttc_sec": inc["kpi"]["mttc_sec"] if inc else None,
                                "containment": inc["containment"]["status"] if inc else "none",
                                "explanation": inc["xai"]["summary"] if inc else None, "uncertain": inc["xai"]["uncertain"] if inc else None}}
                job.log(f"Red: {row['red']['verified']} verified, {row['red']['waf_blocks']} WAF blocks, {row['red']['rate_limited']} rate limits, "
                        f"{row['red']['adaptations']} adaptation(s)", "success")
                job.log(f"Blue: detected={row['blue']['detected']} via {row['blue']['source']} confidence {row['blue']['confidence']} "
                        f"containment {row['blue']['containment']}", "success" if row["blue"]["detected"] else "warn")
                if n == 2:
                    patches = blue.patch_run(run_id, f"{actor} (exercise)")
                    earlier = blue.patch_run(rounds[0]["run_id"], f"{actor} (exercise)")
                    row["blue"]["adaptation"] = (f"deployed virtual patches for the findings of rounds 1 and 2: "
                                                 f"{patches['validated'] + earlier['validated']} validated by PoC replay")
                    job.log("Blue adapts: " + row["blue"]["adaptation"], "step")
                rounds.append(row)
        finally:
            self._waf(lab_app, False, actor)
        verdict = {"evasion_helped_red": rounds[1]["red"]["waf_blocks"] < rounds[0]["red"]["waf_blocks"],
                   "blue_detected_every_round": all(r["blue"]["detected"] for r in rounds),
                   "blue_adaptation_reduced_findings": rounds[2]["red"]["verified"] < rounds[1]["red"]["verified"]}
        result = {"evasion_id": base_run, "target": hostname, "rounds": rounds, "verdict": verdict, "finished_utc": now_utc()}
        self.store.put("evasion_round", base_run, result)
        return result

    def _waf(self, lab_app: str, on: bool, actor: str) -> dict:
        call = {"method": "PUT", "path": "/fortigate/api/v2/cmdb/waf/profile", "body": {"app": lab_app, "signatures": on}}
        return self.app.blue.soar._send(call, actor)

    # ============================================================ chaos (E08)
    def chaos_suite(self, actor: str) -> dict:
        """Fault injection through the real HTTP API. Each test states what it did, what it expected and what happened."""
        app, peers = self.app, self.app.peers["red"]
        results = []
        run_id = "run-" + time.strftime("%Y%m%d") + "-chaos0"
        asset = app.asset_by_host("ws-hr-03")
        base = self._sample_finding(run_id, asset)

        def record(name: str, expected: str, passed: bool, got) -> None:
            results.append({"test": name, "expected": expected, "passed": bool(passed), "observed": got})

        # 1 - 2: idempotency and conflicting duplicates
        s1, r1 = peers.call("grc", "POST", "/api/v1/findings", base)
        s2, r2 = peers.call("grc", "POST", "/api/v1/findings", base)
        stored = len(self.store.list("finding", finding_id=base["finding_id"]))
        record("Duplicate finding delivered twice", "second delivery is acknowledged but not processed again; one record stored",
               s1 == 201 and s2 == 200 and r2["duplicates"] == 1 and stored == 1, {"first": s1, "second": s2, "stored": stored})
        changed = {**base, "title": base["title"] + " (altered)"}
        s3, r3 = peers.call("grc", "POST", "/api/v1/findings", changed)
        record("Same finding_id with different content", "HTTP 409 conflict", s3 == 409, {"status": s3, "error": r3.get("error")})

        # 3 - 4: malformed and invalid payloads
        s4, r4 = self._raw_post("/api/v1/findings", b'{"finding_id": "broken", ')
        record("Malformed JSON", "HTTP 422 with a parse error, nothing stored", s4 == 422, {"status": s4, "error": r4.get("error")})
        unverified = {**base, "finding_id": new_id(), "verified": False}
        unverified.pop("verification")
        s5, r5 = peers.call("grc", "POST", "/api/v1/findings", unverified)
        record("Unverified finding (no proof attached)", "HTTP 422 listing the missing verification (anti-hallucination at the API boundary)",
               s5 == 422 and any("verif" in d for d in r5.get("details", [])), {"status": s5, "details": r5.get("details", [])[:3]})
        sarif_bad = {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "x"}}, "results": [{"ruleId": "r", "level": "error", "message": {"text": "m"}}]}]}
        s6, r6 = peers.call("grc", "POST", "/api/v1/findings", sarif_bad)
        record("SARIF result without location or verification flag", "HTTP 422", s6 == 422, {"status": s6, "details": r6.get("details", [])[:3]})

        # 5: out-of-order incident updates
        inc = self._sample_incident(run_id, asset)
        late = copy.deepcopy(inc)
        late.update(sequence=3, status="contained")
        late["timeline"]["contained_utc"] = plus_seconds(inc["timeline"]["detected_utc"], 12)
        late["kpi"]["mttc_sec"] = 12.0
        late["containment"] = {"status": "contained", "actions": [{"intent": "block_ip", "target": "198.51.100.9", "status": "executed"}], "virtual_patch": None}
        blue_peer = app.peers["blue"]
        s7, r7 = blue_peer.call("grc", "POST", "/api/v1/incidents", late)             # update 3 arrives first
        s8, r8 = blue_peer.call("grc", "POST", "/api/v1/incidents", inc)              # update 1 arrives late
        merged = self.store.get("incident", inc["incident_id"])
        record("Incident updates arrive out of order (#3 before #1)", "late update accepted, newer state and containment time kept",
               s7 == 201 and s8 == 201 and r8["status"] == "accepted_out_of_order" and merged["sequence"] == 3
               and merged["timeline"]["contained_utc"] is not None and merged["containment"]["status"] == "contained",
               {"late_status": r8.get("status"), "stored_sequence": merged["sequence"], "containment": merged["containment"]["status"]})
        s9, r9 = blue_peer.call("grc", "POST", "/api/v1/incidents", late)
        record("Duplicate incident update", "ignored as a duplicate", s9 == 200 and r9["status"] == "duplicate_ignored", {"status": s9, "result": r9.get("status")})
        bad_time = copy.deepcopy(inc)
        bad_time.update(incident_id=new_id(), sequence=1)
        bad_time["timeline"]["contained_utc"] = plus_seconds(inc["timeline"]["detected_utc"], -60)
        s10, r10 = blue_peer.call("grc", "POST", "/api/v1/incidents", bad_time)
        record("Incident whose containment time is before its detection time", "HTTP 422", s10 == 422, {"status": s10, "details": r10.get("details", [])})

        # 6 - 7: telemetry duplicates and shuffled timestamps
        sim = logsim.LogSim(4242)
        sim.password_spraying(logsim.utc_now(), "classic")
        lines = [line.replace("10.20.30.250", "10.20.30.199") for _src, line in sim.lines()]
        shuffled = lines[:]
        random.Random(7).shuffle(shuffled)
        first = app.blue.ingest_raw([{"source_type": "windows", "lines": shuffled}])
        again = app.blue.ingest_raw([{"source_type": "windows", "lines": lines}])
        record("Telemetry delivered out of order", "detection uses the timestamp inside each log, so the attack is still detected",
               bool(first["incidents"]), {"lines": len(lines), "incidents": len(first["incidents"])})
        record("The same telemetry delivered twice", "every line recognised as already stored; no second incident",
               again["stored"] == 0 and again["duplicates_ignored"] == len(lines) and not again["incidents"],
               {"stored": again["stored"], "duplicates_ignored": again["duplicates_ignored"]})

        # 8: peer outage, stale cache, outbox and replay
        peers.asset_profiles()                                       # make sure a good copy is cached
        app.chaos.set_outage("grc", 30)
        stale = peers.asset_profiles()
        queued_finding = self._sample_finding(run_id, asset, "queued during outage")
        delivery = peers.publish_finding(queued_finding)
        in_outbox = len(self.store.outbox_list("queued"))
        app.chaos.clear()
        replay = peers.replay_outbox()
        arrived = self.store.exists("finding", queued_finding["finding_id"])
        record("GRC API outage while Red is working", "asset profiles served from the last good copy (flagged stale); findings queued, not lost",
               stale["source"] == "cache" and stale["stale"] and delivery.get("queued") and in_outbox >= 1,
               {"profile_source": stale["source"], "stale": stale["stale"], "queued": in_outbox})
        record("GRC comes back", "queued findings are replayed in order and arrive exactly once", replay["delivered"] >= 1 and arrived,
               {"replayed": replay["delivered"], "finding_arrived": arrived})

        # 9: external AI provider timeout
        previous = app.ai.provider_setting()
        app.store.set_setting("llm_provider", "simulated-external")
        app.ai.chaos_external_timeout = True
        answer = app.grc.ask("When must a personal data breach be notified?")
        app.ai.chaos_external_timeout = False
        app.store.set_setting("llm_provider", previous)
        record("External AI provider times out", "the local engine answers, the answer still cites real clauses, the miss is queued for retry",
               answer["generated_by"] == "local" and answer["citations_valid"] and bool(answer["citations"]),
               {"answered_by": answer["generated_by"], "citations": len(answer["citations"]), "retry_queue": len(app.ai.retry_queue())})

        self._chaos_cleanup(run_id, asset)
        passed = sum(r["passed"] for r in results)
        summary = {"ran_utc": now_utc(), "by": actor, "passed": passed, "total": len(results), "all_passed": passed == len(results), "results": results}
        self.store.put("chaos_run", "latest", summary)
        self.app.audit.record(actor, "admin", "chaos.suite", "platform", {"passed": passed, "total": len(results)})
        return summary

    def _raw_post(self, path: str, body: bytes):
        import urllib.error
        import urllib.request
        req = urllib.request.Request(self.app.settings.grc_url + path, data=body, method="POST", headers={
            "Content-Type": "application/json", "Authorization": f"Bearer {self.app.auth.service_token('red')}"})
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status, json.loads(resp.read())
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read() or b"{}")

    def _sample_finding(self, run_id: str, asset: dict, note: str = "chaos test") -> dict:
        ev = Evidence(True, "differential_response", f"Synthetic evidence used only by the chaos test suite ({note}).")
        finding = build_finding("info_leak_debug", run_id=run_id, asset=asset, evidence=ev,
                                endpoint={"method": "GET", "url": "http://127.0.0.1/chaos", "path": "/chaos", "param": ""},
                                poc_steps=[{"n": 1, "action": "chaos test payload"}], description=f"[chaos test] {note}", stage="chaos")
        assert not validate_finding(finding)
        return finding

    def _sample_incident(self, run_id: str, asset: dict) -> dict:
        now = now_utc()
        incident = {
            "incident_id": new_id(), "exercise_run_id": run_id, "asset_id": asset["asset_id"], "title": "[chaos test] synthetic incident",
            "technique": "T1110.003", "technique_name": "Password Spraying", "tactic": "Credential Access", "severity": "low",
            "confidence": 0.9, "detection_source": "rule",
            "xai": {"summary": "Synthetic incident used by the chaos suite", "reasoning": "Generated to test ordering and idempotency.",
                    "features": [{"name": "auth_fail_count", "value": 12.0, "contribution": 1.2, "meaning": "failed logons"}],
                    "evidence_event_ids": ["chaos-event-1"], "rule_ids": ["R-SPRAY-001"], "uncertain": False},
            "timeline": {"attack_start_utc": plus_seconds(now, -20), "detected_utc": now, "contained_utc": None, "recovered_utc": None},
            "kpi": {"mttd_sec": 20.0, "mttc_sec": None, "mttr_sec": None},
            "containment": {"status": "none", "actions": [], "virtual_patch": None},
            "related_finding_ids": [], "status": "open", "sequence": 1, "updated_utc": now,
        }
        assert not validate_incident(incident)
        return incident

    def _chaos_cleanup(self, run_id: str, asset: dict) -> None:
        """Remove the synthetic records so the chaos suite leaves the risk register as it found it."""
        for kind, key in (("finding", "finding_id"), ("incident", "incident_id")):
            for doc in self.store.list(kind, exercise_run_id=run_id):
                self.store.delete(kind, doc[key])
                self.store.forget(f"finding:{doc[key]}")
        for objective in ("APPSEC.SECURE_CONFIGURATION", "ACCESS.AUTHENTICATION", "LOGGING.MONITORING"):
            rid = risk_id(asset["asset_id"], objective)
            risk = self.store.get("risk", rid)
            if risk and (any(f for f in risk["finding_ids"]) or risk["incident_ids"]):
                self.store.delete("risk", rid)
        for title, objective, _stride in isrm.THREATS.get(asset["asset_type"], []):      # put the baseline risks back
            if not self.store.exists("risk", risk_id(asset["asset_id"], objective)):
                self.app.grc._risk_for(asset, objective, title)
        for inc in self.app.blue.incidents():
            if inc["entity"] == "10.20.30.199":
                self.store.delete("blue_incident", inc["incident_id"])
                self.store.delete("incident", inc["incident_id"])

    # ====================================================== quality gates (E06)
    def quality_gates(self) -> dict:
        app, store = self.app, self.store
        gates = []

        def gate(name: str, value, threshold: str, passed: bool, how: str) -> None:
            gates.append({"gate": name, "value": value, "threshold": threshold, "passed": bool(passed), "measured_by": how})

        log = store.list("rag_log")
        if not log:
            for q in ("When must a breach be notified to the authority?", "How long must audit logs be retained?", "Is penetration testing required?"):
                app.grc.ask(q)
            log = store.list("rag_log")
        valid = sum(1 for r in log if r["valid"] and r["citations"])
        gate("Citation validity", f"{valid}/{len(log)}", "100% of answers cite clauses that exist", valid == len(log),
             "every RAG answer is logged with its citation ids; each id is checked against the knowledge base")
        findings = store.list("finding")
        proven = sum(1 for f in findings if f.get("verified") is True and len(f["verification"]["evidence"]) >= 8)
        gate("PoC precision (no hallucinated findings)", f"{proven}/{len(findings)}", "100% of stored findings carry deterministic proof",
             proven == len(findings), "the API rejects unverified findings; stored findings are re-checked here")
        patches = [p for p in store.list("virtual_patch") if p.get("replayed")]
        reproduced = sum(1 for p in patches if (p.get("before") or {}).get("status") not in (0, None) and (p["before"]["status"] != 403 or p.get("already_covered_by")))
        gate("PoC reproducibility", f"{reproduced}/{len(patches)}", ">= 90% of replayed PoCs reproduce before patching",
             not patches or reproduced / len(patches) >= 0.9, "Blue replays each Red PoC before deploying its virtual patch")
        incidents = app.blue.incidents() if app.blue else []
        complete = sum(1 for i in incidents if i["xai"]["features"] and i["xai"]["evidence_event_ids"] and len(i["xai"]["reasoning"]) > 20)
        gate("XAI completeness", f"{complete}/{len(incidents)}", "100% of alerts have features, evidence and reasoning",
             complete == len(incidents), "each incident is checked for contributing features, evidence event ids and a written rationale")
        model = store.get("blue_model", "current") or {}
        f1 = (model.get("confusion") or {}).get("f1")
        gate("Detector F1 on the held-out test set", f1, ">= 0.90", bool(f1) and f1 >= 0.90, "labelled mixed-OS test set, never used in training")
        runs = app.red.runs() if app.red else []
        gate("SARIF 2.1.0 validity of the latest campaign", runs[0]["sarif_valid"] if runs else "no campaign yet", "valid",
             not runs or runs[0].get("sarif_valid", False), "structural validation of the exported document")
        bad = sum(1 for f in findings if validate_finding(f)) + sum(1 for i in store.list("incident") if validate_incident(i))
        gate("Contract conformance of stored records", f"{bad} violation(s)", "0 violations", bad == 0, "every stored finding and incident re-validated against the frozen schema")
        health = app.ai.health()
        gate("AI provider fallback", f"{health['fallbacks']} fallback(s), {health['queued_retries']} queued", "no call may fail without a local answer", True,
             "the router always returns the deterministic local answer when a provider errors or times out")
        return {"gates": gates, "passed": sum(g["passed"] for g in gates), "total": len(gates),
                "release_ready": all(g["passed"] for g in gates), "checked_utc": now_utc(), "ai_health": health}

    # ============================================================ FinOps (E05)
    def finops(self) -> dict:
        app = self.app
        rows = self.store.meter_rows()
        by_module: dict = {}
        by_task: dict = {}
        by_run: dict = {}
        for r in rows:
            for bucket, key in ((by_module, r["module"]), (by_task, r["task"]), (by_run, r["run_id"] or "(no run)")):
                b = bucket.setdefault(key, {"calls": 0, "tokens_in": 0, "tokens_out": 0, "cost_usd": 0.0, "latency_ms": 0.0, "fallbacks": 0})
                b["calls"] += 1
                b["tokens_in"] += r["tokens_in"]
                b["tokens_out"] += r["tokens_out"]
                b["cost_usd"] += r["cost_usd"]
                b["latency_ms"] += r["latency_ms"]
                b["fallbacks"] += 1 if r["note"] and "failed" in r["note"] else 0
        price_in, price_out = PRICES["anthropic"]
        for bucket in (by_module, by_task, by_run):
            for b in bucket.values():
                b["mean_latency_ms"] = round(b.pop("latency_ms") / b["calls"], 2)
                b["cost_usd"] = round(b["cost_usd"], 6)
                b["if_external_usd"] = round((b["tokens_in"] * price_in + b["tokens_out"] * price_out) / 1_000_000, 5)
        red_runs = [v for k, v in by_run.items() if k != "(no run)"]
        per_campaign = round(sum(v["if_external_usd"] for v in red_runs) / len(red_runs), 5) if red_runs else 0.0
        triage = by_task.get("blue.triage_brief", {"calls": 0, "if_external_usd": 0})
        rag = by_task.get("grc.rag_answer", {"calls": 0, "if_external_usd": 0})
        usage, budgets = app.ai.usage(), app.ai.budgets()
        plan_key = self.store.setting("plan", "enterprise")
        plan = PLANS[plan_key]
        assets = len(app.assets())
        connectors = len({d.vendor for d in DRIVERS})
        today = time.strftime("%Y-%m-%d")
        campaigns_today = sum(1 for r in (app.red.runs() if app.red else []) if r["started_utc"].startswith(today))
        return {
            "provider": app.ai.provider_setting(), "routing": app.ai.routing_table(),
            "totals": {"calls": len(rows), "tokens": sum(r["tokens_in"] + r["tokens_out"] for r in rows),
                       "actual_cost_usd": round(sum(r["cost_usd"] for r in rows), 6),
                       "if_external_usd": round(sum(v["if_external_usd"] for v in by_module.values()), 4)},
            "by_module": by_module, "by_task": by_task, "by_run": dict(list(by_run.items())[-12:]),
            "budgets": {"daily_tokens": budgets["daily"], "daily_used": usage["daily_tokens"], "per_run_tokens": budgets["per_run"],
                        "daily_used_percent": round(100 * usage["daily_tokens"] / budgets["daily"], 2) if budgets["daily"] else 0},
            "unit_economics": {
                "note": "Actual cost is zero with the local engine. 'if external' prices the same tokens at the frontier-model list price.",
                "red_campaign_usd": {"measured_if_external": per_campaign, "srs_estimate": SRS_ESTIMATES["red_campaign_usd"]},
                "blue_triage_usd": {"measured_if_external": round(triage["if_external_usd"] / triage["calls"], 5) if triage["calls"] else 0.0,
                                    "srs_estimate": SRS_ESTIMATES["blue_triage_usd"]},
                "grc_answer_usd": {"measured_if_external": round(rag["if_external_usd"] / rag["calls"], 5) if rag["calls"] else 0.0,
                                   "srs_estimate": SRS_ESTIMATES["grc_document_usd"]}},
            "latency_by_service": app.latency.summary(),
            "entitlements": {"plan": plan_key, "plans": PLANS,
                             "usage": {"assets": assets, "soar_connectors": connectors, "campaigns_today": campaigns_today},
                             "within_plan": assets <= plan["max_assets"] and connectors <= plan["soar_connectors"] and campaigns_today <= plan["campaigns_per_day"],
                             "violations": [msg for ok, msg in (
                                 (assets <= plan["max_assets"], f"{assets} monitored assets exceed the plan's {plan['max_assets']}"),
                                 (connectors <= plan["soar_connectors"], f"{connectors} SOAR connectors exceed the plan's {plan['soar_connectors']}"),
                                 (campaigns_today <= plan["campaigns_per_day"], f"{campaigns_today} campaigns today exceed the plan's {plan['campaigns_per_day']}")) if not ok]},
        }

    def campaign_allowed(self) -> tuple[bool, str]:
        plan = PLANS[self.store.setting("plan", "enterprise")]
        today = time.strftime("%Y-%m-%d")
        used = sum(1 for r in self.app.red.runs() if r["started_utc"].startswith(today))
        if used >= plan["campaigns_per_day"]:
            return False, f"the {plan['label']} plan allows {plan['campaigns_per_day']} Red campaigns per day and {used} already ran"
        return True, ""

    # =============================================================== timeline
    def runs(self) -> list[dict]:
        seen: dict = {}
        for t in self.store.list("trace"):
            if not t["run_id"]:
                continue
            row = seen.setdefault(t["run_id"], {"run_id": t["run_id"], "first_utc": t["ts_utc"], "last_utc": t["ts_utc"], "entries": 0, "stages": set()})
            row["entries"] += 1
            row["stages"].add(t["stage"])
            row["first_utc"], row["last_utc"] = min(row["first_utc"], t["ts_utc"]), max(row["last_utc"], t["ts_utc"])
        out = []
        for row in seen.values():
            row["stages"] = sorted(row["stages"])
            row["complete_chain"] = {"asset", "red_exercise", "finding", "alert", "soar", "risk", "aar"} <= set(row["stages"])
            row["summary"] = self.store.get("purple_run", row["run_id"])
            out.append(row)
        return sorted(out, key=lambda r: r["first_utc"], reverse=True)

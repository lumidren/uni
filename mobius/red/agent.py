"""Mobius Red: the campaign orchestrator (CNC 418).

One campaign, start to finish:

    1. read asset profiles from GRC (API-01) and rank targets          M02-01
    2. for each target: recon -> plan -> attack modules -> chains      M02, M03
    3. every hypothesis passes the proof gate or is discarded          M04-02/03
    4. verified findings go to GRC (API-03) as JSON, and to disk
       as JSON + SARIF 2.1.0                                           M04-04

Guardrails are not in this file. They live in transport.py and allowlist.py,
below everything the agent can decide, so no plan can switch them off.
"""
from __future__ import annotations

import json
import re
import secrets
import time

from ..core.contracts import validate_finding, validate_sarif
from ..core.ids import RUN_RE, new_run_id, now_utc
from . import allowlist, chain, modules_llm, modules_logic, modules_mobile, modules_web
from .memory import Memory
from .oob import OOBListener
from .recon import Recon
from .report import build_finding, to_sarif
from .transport import BudgetExhausted, OutOfScope, Transport
from .verify import Evidence, Gate, Hypothesis

REGULATED = {"PCI-DSS", "GDPR", "EG-PDPL", "ISO42001"}
MODULES = {"web_app": [modules_web, modules_logic], "api": [modules_mobile], "mobile_backend": [modules_mobile],
           "llm_chatbot": [modules_llm]}


def rank_targets(assets: list[dict]) -> list[dict]:
    """GRC-driven prioritisation (M02-01): most critical and most regulated first. The formula is shown in the UI."""
    ranked = []
    for a in assets:
        if not a.get("in_red_scope"):
            continue
        regulated = sorted(REGULATED & set(a.get("applicable_standards", [])))
        score = (5 - a["criticality_tier"]) * 25 + 5 * len(regulated) + 3 * len(a.get("data_classes", []))
        ranked.append({**a, "priority_score": score,
                       "priority_reason": f"tier {a['criticality_tier']} -> {(5 - a['criticality_tier']) * 25} pts, "
                                          f"{len(regulated)} regulated standard(s) ({', '.join(regulated) or 'none'}) -> {5 * len(regulated)} pts, "
                                          f"{len(a.get('data_classes', []))} data class(es) -> {3 * len(a.get('data_classes', []))} pts"})
    return sorted(ranked, key=lambda a: -a["priority_score"])


class TargetRun:
    """Everything one target's attack modules need, passed around as `ctx`."""

    def __init__(self, engine, job, run: dict, asset: dict, transport: Transport, gate: Gate) -> None:
        self.engine, self.job, self.run, self.asset = engine, job, run, asset
        self.t, self.gate, self.oob = transport, gate, engine.oob
        self.mem = Memory()
        self.base = asset["ip_or_url"].rstrip("/")
        self.findings: list[dict] = []
        self.adaptations = 0
        self.accounts: dict = {}
        # Gate decisions per hypothesis OBJECT. Holding the object keeps its id() unique for the whole run:
        # a bare set of ids is unsafe, because Python reuses the id of a freed object.
        self._gated: dict[int, tuple[Hypothesis, bool]] = {}
        self.min_evasion = run.get("min_evasion", 0)

    def levels(self, count: int) -> range:
        """Evasion levels to try, lowest first. A "stealth" campaign skips the plain payloads entirely."""
        return range(min(self.min_evasion, count - 1), count)

    # -- small helpers ------------------------------------------------------
    def url(self, path: str) -> str:
        return self.base + (path if path.startswith("/") else "/" + path)

    def log(self, message: str, level: str = "info") -> None:
        self.job.log(f"[{self.asset['hostname']}] {message}", level)

    def stage(self, name: str) -> None:
        self.t.stage = name
        self.log(f"stage: {name}")

    def adapt(self, message: str) -> None:
        self.adaptations += 1
        self.log("adapting: " + message, "adapt")

    # -- the proof gate -------------------------------------------------------
    def gate_ok(self, hyp: Hypothesis, evidence: Evidence) -> bool:
        ok = self.gate.decide(hyp, evidence)
        self._gated[id(hyp)] = (hyp, ok)
        if not ok:
            self.log(f"discarded: {hyp.vuln_class} on {hyp.target} ({evidence.evidence[:90]})", "discard")
        return ok

    def reject(self, hyp: Hypothesis, evidence: Evidence) -> None:
        self.gate_ok(hyp, evidence)
        return None

    def accept(self, hyp: Hypothesis, evidence: Evidence, *, endpoint: dict, poc_steps: list, description: str,
               curl: str = "", chain_steps: list | None = None, title_suffix: str = "", **_ignored) -> dict | None:
        seen = self._gated.get(id(hyp))
        passed = seen[1] if seen is not None and seen[0] is hyp else self.gate_ok(hyp, evidence)
        if not passed:                                 # nothing becomes a finding unless the gate said yes for THIS hypothesis
            return None
        finding = build_finding(hyp.vuln_class, run_id=self.run["run_id"], asset=self.asset, evidence=evidence,
                                endpoint=endpoint, poc_steps=poc_steps, description=description, stage=self.t.stage,
                                chain_steps=chain_steps, curl=curl, title_suffix=title_suffix)
        finding["hypothesis"] = hyp.rationale
        problems = validate_finding(finding)
        if problems:                                   # never export something the contract would reject
            self.log(f"finding failed its own schema check and was dropped: {problems[:2]}", "error")
            return None
        self.findings.append(finding)
        self.engine.store.put("red_finding", finding["finding_id"], finding)
        self.log(f"VERIFIED {finding['severity'].upper()} {finding['title']} [{evidence.method}]", "success")
        delivery = self.engine.app.peers["red"].publish_finding(finding)
        finding["_delivery"] = delivery
        self.engine.store.put("red_finding", finding["finding_id"], finding)
        self.engine.app.trace(self.run["run_id"], "finding", finding["title"], asset_id=self.asset["asset_id"],
                              ref=finding["finding_id"], actor="mobius-red",
                              detail={"severity": finding["severity"], "cvss": finding["cvss"]["base_score"],
                                      "proof": evidence.method, "chain_depth": len(finding["chain_steps"]),
                                      "delivered_to_grc": delivery.get("delivered", False)})
        return finding

    # -- accounts the agent creates for itself ----------------------------------
    def register_account(self, tag: str, session: str | None = None) -> dict:
        reg = next((e for e in self.mem.endpoints.values() if e.method == "POST" and re.search(r"regist|signup", e.path, re.I)), None)
        login = next((e for e in self.mem.endpoints.values() if e.method == "POST" and re.search(r"login|signin", e.path, re.I)), None)
        if not (reg and login):
            return {}
        user = {"username": f"red{tag}{secrets.token_hex(3)}", "password": "Lab-" + secrets.token_hex(6)}
        user["email"] = f"{user['username']}@red-team.test"
        self.t.post(self.url(reg.path), data=user, dedupe=False)
        resp = self.t.post(self.url(login.path), data={"username": user["username"], "password": user["password"]},
                           session=session or f"tmp-{user['username']}", dedupe=False)
        user["set_cookie"] = resp.set_cookies[0] if resp.set_cookies else ""
        self.mem.sessions[session or user["username"]] = {"username": user["username"], "password": user["password"],
                                                          "cookies": sorted(self.t.jars.get(session or "", {}))}
        return user

    def create_accounts(self) -> None:
        a, b = self.register_account("a", "A"), self.register_account("b", "B")
        if a and b and a.get("set_cookie"):
            self.accounts = {"A": a, "B": b, "cookie_name": a["set_cookie"].split("=")[0], "set_cookie": a["set_cookie"]}
            self.log(f"created two test accounts ({a['username']}, {b['username']}) to compare what each may access")

    def me_endpoint(self):
        for ep in self.mem.endpoints.values():
            if ep.method == "GET" and re.search(r"/(me|whoami|account|profile)$", ep.path) and ep.path.startswith("/api"):
                doc = self.t.get(self.url(ep.path), session="A").json()
                if isinstance(doc, dict) and "username" in doc:
                    return ep
        return None


class RedEngine:
    def __init__(self, app) -> None:
        self.app, self.store, self.settings = app, app.store, app.settings
        self.oob = OOBListener(self.settings.lab_bind, self.settings.oob_port, self.settings.oob_host)
        self._oob_started = False

    def ensure_oob(self) -> None:
        if not self._oob_started:
            self.oob.start()
            self._oob_started = True

    # ------------------------------------------------------------ campaigns
    def start(self, asset_ids: list[str] | None = None, *, run_id: str | None = None, actor: str = "red.operator",
              max_steps: int | None = None, capture: dict | None = None, wait: bool = False,
              attacker_ip: str | None = None, profile: dict | None = None):
        run_id = run_id or new_run_id()
        if not RUN_RE.match(run_id):                 # a malformed ID would be rejected later by every contract; fail early instead
            raise ValueError(f"exercise run ID {run_id!r} does not match run-YYYYMMDD-xxxxxx")
        fn = lambda job: self._campaign(job, run_id, asset_ids or [], actor, max_steps, capture, attacker_ip, profile or {})
        runner = self.app.jobs.run_sync if wait else self.app.jobs.start
        return runner("red_campaign", fn, run_id=run_id)

    def _campaign(self, job, run_id: str, asset_ids: list[str], actor: str, max_steps: int | None, capture: dict | None,
                  attacker_ip: str | None = None, profile: dict | None = None) -> dict:
        profile = profile or {}
        self.ensure_oob()
        started = time.time()
        job.log(f"campaign {run_id} started by {actor}")
        profiles = self.app.peers["red"].asset_profiles()                       # API-01
        job.log(f"asset profiles from GRC: {len(profiles['assets'])} asset(s), source={profiles['source']}"
                + (" (STALE: GRC unreachable, using last good copy)" if profiles.get("stale") else ""),
                "warn" if profiles.get("stale") else "info")
        ranked = rank_targets(profiles["assets"])
        chosen = [a for a in ranked if not asset_ids or a["asset_id"] in asset_ids]
        run = {"run_id": run_id, "status": "running", "started_utc": now_utc(), "actor": actor,
               "asset_source": profiles["source"], "asset_stale": bool(profiles.get("stale")),
               "ranking": [{k: a[k] for k in ("asset_id", "hostname", "display_name", "criticality_tier", "priority_score",
                                              "priority_reason", "ip_or_url")} for a in ranked],
               "targets": [a["asset_id"] for a in chosen], "per_target": {}, "finding_ids": [],
               "profile": profile, "min_evasion": int(profile.get("min_evasion", 0))}
        self.store.put("red_run", run_id, run)
        for a in ranked:
            job.log(f"priority {a['priority_score']:>3}: {a['hostname']} ({a['priority_reason']})")
        transport = Transport(run_id, attacker_ip or self.settings.red_attacker_ip, max_steps or self.settings.red_max_steps,
                              float(profile.get("max_rps") or self.settings.red_max_rps), [a["ip_or_url"] for a in chosen],
                              on_event=lambda kind, msg: job.log(msg, "adapt" if kind == "adapt" else "guardrail"))
        gate, all_findings, adaptations = Gate(), [], 0
        try:
            for asset in chosen:
                ctx = TargetRun(self, job, run, asset, transport, gate)
                self.app.trace(run_id, "red_exercise", f"Red campaign started against {asset['hostname']}",
                               asset_id=asset["asset_id"], actor=actor,
                               detail={"priority_score": asset["priority_score"], "tier": asset["criticality_tier"]})
                try:
                    self._attack(ctx, capture)
                except BudgetExhausted as exc:
                    ctx.log(f"stopped: {exc}", "guardrail")
                except OutOfScope as exc:
                    ctx.log(f"refused: {exc}", "guardrail")
                all_findings += ctx.findings
                adaptations += ctx.adaptations
                run["per_target"][asset["asset_id"]] = {"hostname": asset["hostname"], "memory": ctx.mem.snapshot(),
                                                        "findings": len(ctx.findings), "adaptations": ctx.adaptations}
                run["finding_ids"] = [f["finding_id"] for f in all_findings]
                self.store.put("red_run", run_id, run)
        finally:
            sarif = to_sarif(all_findings, run_id)
            exports = self.settings.data_dir / "exports"
            (exports / f"{run_id}.findings.json").write_text(json.dumps(all_findings, indent=2), encoding="utf-8")
            (exports / f"{run_id}.sarif.json").write_text(json.dumps(sarif, indent=2), encoding="utf-8")
            chains = [f for f in all_findings if f["domain"] == "chain"]
            summary = self.app.ai.narrate("red.report", {
                "run_id": run_id, "targets": [a["hostname"] for a in chosen], "verified": len(all_findings),
                "discarded": len(gate.discarded), "chains": [c["title"] for c in chains],
                "by_severity": {s: sum(1 for f in all_findings if f["severity"] == s) for s in ("critical", "high", "medium", "low")},
            }, local=_summary_text, run_id=run_id, audience="security lead")
            run.update({
                "status": "done", "ended_utc": now_utc(), "duration_sec": round(time.time() - started, 1),
                "stats": {**transport.stats.__dict__, "step_budget": transport.max_steps, "adaptations": adaptations,
                          "max_chain_depth": max([len(f["chain_steps"]) for f in all_findings] or [0])},
                "gate": gate.stats(), "discarded": gate.discarded, "refusals": transport.refusals,
                "sarif_valid": not validate_sarif(sarif), "summary": summary.text, "summary_ai": summary.meta(),
                "delivered": sum(1 for f in all_findings if f.get("_delivery", {}).get("delivered")),
                "queued": sum(1 for f in all_findings if f.get("_delivery", {}).get("queued")),
            })
            self.store.put("red_run", run_id, run)
        job.log(f"campaign finished: {len(all_findings)} verified finding(s), {len(gate.discarded)} hypothesis(es) discarded, "
                f"{transport.stats.requests} request(s)", "success")
        return {"run_id": run_id, "findings": len(all_findings), "discarded": len(gate.discarded)}

    def _attack(self, ctx: TargetRun, capture: dict | None) -> None:
        ctx.stage("recon")
        recon = Recon(ctx.t, ctx.mem, ctx.log)
        recon.crawl(ctx.base)
        if capture and ctx.asset["asset_type"] in ("mobile_backend", "api"):
            recon.ingest_capture(capture)
            ctx.log("ingested the uploaded mobile traffic capture")
        plan = self.app.ai.narrate("red.plan", {
            "asset": ctx.asset["hostname"], "type": ctx.asset["asset_type"], "endpoints": len(ctx.mem.endpoints),
            "with_parameters": sum(1 for e in ctx.mem.endpoints.values() if e.params),
            "modules": [m.__name__.split("_")[-1] for m in MODULES.get(ctx.asset["asset_type"], [])],
        }, local=lambda f: (f"Plan for {f['asset']} ({f['type']}): {f['endpoints']} endpoints mapped, {f['with_parameters']} take "
                            f"input. Test every input for its context, then run modules {', '.join(f['modules'])}, then look for chains."),
            run_id=ctx.run["run_id"])
        ctx.log(plan.text)
        if ctx.asset["asset_type"] == "web_app":
            ctx.create_accounts()
        for module in MODULES.get(ctx.asset["asset_type"], []):
            try:
                module.run(ctx)
            except (BudgetExhausted, OutOfScope):
                raise
            except Exception as exc:                 # one failing module must not lose the others' findings
                ctx.log(f"module {module.__name__.split('.')[-1]} stopped early: {type(exc).__name__}: {exc}", "error")
        chain.run(ctx)

    # --------------------------------------------------------------- reads
    def runs(self) -> list[dict]:
        return sorted(self.store.list("red_run"), key=lambda r: r["started_utc"], reverse=True)

    def run(self, run_id: str) -> dict | None:
        return self.store.get("red_run", run_id)

    def findings(self, run_id: str | None = None) -> list[dict]:
        found = self.store.list("red_finding", exercise_run_id=run_id) if run_id else self.store.list("red_finding")
        return sorted(found, key=lambda f: -f["cvss"]["base_score"])

    def sarif(self, run_id: str) -> dict:
        return to_sarif(self.findings(run_id), run_id)

    def allowlist_selftest(self, url: str) -> dict:
        try:
            ip, port, host = allowlist.resolve_allowed(url)
            return {"url": url, "allowed": True, "resolved_ip": ip, "port": port,
                    "note": "inside the lab allowlist (a campaign still limits requests to its own targets)"}
        except allowlist.TargetNotAllowed as exc:
            return {"url": url, "allowed": False, "reason": str(exc), "note": "refused before any socket was opened"}


def _summary_text(f: dict) -> str:
    sev = ", ".join(f"{n} {s}" for s, n in f["by_severity"].items() if n) or "none"
    chains = ("Proven chains: " + "; ".join(f["chains"]) + ".") if f["chains"] else "No multi-step chain was proven."
    return (f"Campaign {f['run_id']} tested {', '.join(f['targets'])}. {f['verified']} finding(s) were proven by a deterministic "
            f"check ({sev}); {f['discarded']} hypothesis(es) had no proof and were discarded, so nothing unverified was exported. {chains}")

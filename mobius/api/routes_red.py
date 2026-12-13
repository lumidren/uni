"""Red Operator Console API (CNC 418)."""
from __future__ import annotations

import json

from ..red import allowlist
from ..red.agent import rank_targets
from .server import ApiError, Ctx, Raw, Router


def register(r: Router, app) -> None:
    red = app.red

    def targets(ctx: Ctx):
        profiles = app.peers["red"].asset_profiles()
        return {"source": profiles["source"], "stale": bool(profiles.get("stale")), "ranking": rank_targets(profiles["assets"]),
                "formula": "(5 - tier) x 25  +  5 x regulated standards  +  3 x data classes"}

    def start(ctx: Ctx):
        body = ctx.body if isinstance(ctx.body, dict) else {}
        if getattr(app, "purple", None):
            allowed, why = app.purple.campaign_allowed()      # SaaS entitlement check (E05)
            if not allowed:
                raise ApiError(403, "campaign limit reached for the current licence plan", [why])
        try:
            job = red.start(body.get("asset_ids") or [], actor=ctx.actor, max_steps=body.get("max_steps"),
                            capture=body.get("capture"), run_id=body.get("run_id"),
                            profile=body.get("profile") if isinstance(body.get("profile"), dict) else None)
        except ValueError as exc:
            raise ApiError(422, "invalid campaign request", [str(exc)])
        return 202, {"job_id": job.id, "run_id": job.meta["run_id"]}

    def runs(ctx: Ctx):
        keep = ("run_id", "status", "started_utc", "ended_utc", "duration_sec", "actor", "gate", "stats", "summary", "targets")
        return {"runs": [{k: run.get(k) for k in keep} | {"findings": len(run.get("finding_ids", []))} for run in red.runs()]}

    def run(ctx: Ctx):
        found = red.run(ctx.params["run_id"])
        if not found:
            raise ApiError(404, "no such campaign")
        return found

    def findings(ctx: Ctx):
        return {"findings": red.findings(ctx.q("run_id"))}

    def finding(ctx: Ctx):
        found = app.store.get("red_finding", ctx.params["id"])
        if not found:
            raise ApiError(404, "no such finding")
        return found

    def export(ctx: Ctx):
        run_id, fmt = ctx.params["run_id"], ctx.q("format", "sarif")
        if not red.run(run_id):
            raise ApiError(404, "no such campaign")
        if fmt == "sarif":
            body, name = red.sarif(run_id), f"{run_id}.sarif.json"
        else:
            body, name = [{k: v for k, v in f.items() if not k.startswith("_")} for f in red.findings(run_id)], f"{run_id}.findings.json"
        return Raw(json.dumps(body, indent=2).encode(), "application/json",
                   headers={"Content-Disposition": f'attachment; filename="{name}"'})

    def republish(ctx: Ctx):
        """Send a finished campaign to GRC again, as one SARIF document. Proves SARIF ingestion and idempotency."""
        (run_id,) = ctx.need("run_id")
        if not red.run(run_id):
            raise ApiError(404, "no such campaign")
        status, data = app.peers["red"].call("grc", "POST", "/api/v1/findings", red.sarif(run_id),
                                             {"X-Exercise-Run-ID": run_id})
        return {"grc_status": status, "grc_response": data}

    def guardrails(ctx: Ctx):
        return {"allowlist": allowlist.describe(), "step_budget": app.settings.red_max_steps,
                "max_requests_per_second": app.settings.red_max_rps, "attacker_identity": app.settings.red_attacker_ip,
                "duplicate_suppression": "SHA-256 of method + URL + body + identity",
                "proof_gate": "a finding is exported only with deterministic verification evidence",
                "oob_listener": red.oob.summary()}

    def guardrail_test(ctx: Ctx):
        (url,) = ctx.need("url")
        result = red.allowlist_selftest(str(url))
        app.audit.record(ctx.actor, ctx.role, "red.allowlist_test", str(url)[:120], {"allowed": result["allowed"]})
        return result

    def sample_capture(ctx: Ctx):
        if not app.lab:
            raise ApiError(404, "the lab is not running in this process")
        return app.lab.apps["mobile"].sample_capture()

    r.get("/api/v1/red/targets", targets, "red.view", "red")
    r.post("/api/v1/red/campaigns", start, "red.run", "red")
    r.get("/api/v1/red/campaigns", runs, "red.view", "red")
    r.get("/api/v1/red/campaigns/{run_id}", run, "red.view", "red")
    r.get("/api/v1/red/campaigns/{run_id}/export", export, "red.view", "red")
    r.post("/api/v1/red/republish", republish, "red.run", "red")
    r.get("/api/v1/red/findings", findings, "red.view", "red")
    r.get("/api/v1/red/findings/{id}", finding, "red.view", "red")
    r.get("/api/v1/red/guardrails", guardrails, "red.view", "red")
    r.post("/api/v1/red/guardrails/test", guardrail_test, "red.run", "red")
    r.get("/api/v1/red/sample-capture", sample_capture, "red.view", "red")

"""Purple Team API: closed loop, unified trace timeline, evasion round and chaos suite (E07, E08)."""
from __future__ import annotations

from ..app import TRACE_STAGES
from .server import ApiError, Ctx, Router

STAGE_TITLES = {"asset": "Asset", "red_exercise": "Red exercise", "finding": "Verified finding / chain", "telemetry": "Telemetry",
                "alert": "Blue XAI alert", "soar": "SOAR action", "incident": "Incident update", "risk": "Risk update", "aar": "After-action review"}


def register(r: Router, app) -> None:
    purple = app.purple

    def loop(ctx: Ctx):
        body = ctx.body if isinstance(ctx.body, dict) else {}
        hostname = body.get("hostname", "pay-portal")
        asset = app.asset_by_host(hostname)
        if not asset or not asset.get("in_red_scope"):
            raise ApiError(422, "choose a target that is in Red scope", [a["hostname"] for a in app.assets() if a.get("in_red_scope")])
        job = purple.start_loop(ctx.actor, hostname=hostname, scenarios=body.get("scenarios"),
                                wait_for_human_sec=min(int(body.get("wait_for_human_sec", 0)), 300), reset=body.get("reset", True))
        return 202, {"job_id": job.id, "run_id": job.meta["run_id"]}

    def evasion(ctx: Ctx):
        body = ctx.body if isinstance(ctx.body, dict) else {}
        job = purple.start_evasion(ctx.actor, hostname=body.get("hostname", "pay-portal"))
        return 202, {"job_id": job.id, "evasion_id": job.meta["run_id"]}

    def evasions(ctx: Ctx):
        return {"rounds": sorted(app.store.list("evasion_round"), key=lambda e: e["finished_utc"], reverse=True)}

    def runs(ctx: Ctx):
        return {"runs": purple.runs()}

    def timeline(ctx: Ctx):
        run_id = ctx.q("run_id")
        if not run_id:
            raise ApiError(422, "pass ?run_id=")
        entries = app.timeline(run_id)
        assets = {a["asset_id"]: a["hostname"] for a in app.assets()}
        for e in entries:
            e["asset"] = assets.get(e["asset_id"])
            e["stage_title"] = STAGE_TITLES[e["stage"]]
        present = [s for s in TRACE_STAGES if any(e["stage"] == s for e in entries)]
        return {"run_id": run_id, "entries": entries, "stages": [{"key": s, "title": STAGE_TITLES[s], "count": sum(e["stage"] == s for e in entries)}
                                                                for s in TRACE_STAGES],
                "chain": " -> ".join(STAGE_TITLES[s] for s in present), "summary": app.store.get("purple_run", run_id)}

    def chaos_run(ctx: Ctx):
        return purple.chaos_suite(ctx.actor)

    def chaos_last(ctx: Ctx):
        return {"latest": app.store.get("chaos_run", "latest"), "state": app.chaos.state(),
                "outbox": app.store.outbox_list()[-20:]}

    def outage(ctx: Ctx):
        service, seconds = ctx.need("service", "seconds")
        if service not in ("grc", "red", "blue") or not isinstance(seconds, (int, float)) or not 0 <= seconds <= 120:
            raise ApiError(422, "service must be grc, red or blue; seconds between 0 and 120")
        if seconds == 0:
            app.chaos.clear()
        else:
            app.chaos.set_outage(service, float(seconds))
        app.audit.record(ctx.actor, ctx.role, "chaos.outage", service, {"seconds": seconds})
        return app.chaos.state()

    def replay(ctx: Ctx):
        return {name: peer.replay_outbox() for name, peer in app.peers.items() if name in ("red", "blue")}

    r.post("/api/v1/purple/loop", loop, "purple.run", "purple")
    r.post("/api/v1/purple/evasion", evasion, "purple.run", "purple")
    r.get("/api/v1/purple/evasion", evasions, "purple.view", "purple")
    r.get("/api/v1/purple/runs", runs, "purple.view", "purple")
    r.get("/api/v1/purple/timeline", timeline, "purple.view", "purple")
    r.post("/api/v1/purple/chaos", chaos_run, "chaos.run", "purple")
    r.get("/api/v1/purple/chaos", chaos_last, "purple.view", "purple")
    r.post("/api/v1/purple/chaos/outage", outage, "chaos.run", "purple")
    r.post("/api/v1/purple/chaos/replay", replay, "chaos.run", "purple")

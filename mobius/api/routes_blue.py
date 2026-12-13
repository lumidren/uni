"""SOC Analyst Workbench API (CNC 411)."""
from __future__ import annotations

from ..blue import rules
from ..core.contracts import validate
from ..lab import logsim
from .server import ApiError, Ctx, Router


def register(r: Router, app) -> None:
    blue = app.blue

    # ----------------------------------------------------------- telemetry
    def ingest(ctx: Ctx):
        body = ctx.body
        if not isinstance(body, dict) or not isinstance(body.get("batches"), list):
            raise ApiError(422, "body must be {\"batches\": [{\"source_type\": ..., \"lines\": [...]}]}")
        for i, batch in enumerate(body["batches"]):
            if not isinstance(batch, dict) or not isinstance(batch.get("lines"), list):
                raise ApiError(422, f"batches[{i}] needs a 'lines' array")
        return blue.ingest_raw(body["batches"], via="api")

    def events(ctx: Ctx):
        found = app.store.events(run_id=ctx.q("run_id"), entity=ctx.q("entity"), source=ctx.q("source"),
                                 limit=min(int(ctx.q("limit", "200")), 1000), newest_first=True)
        return {"count": len(found), "total_stored": app.store.event_count(), "events": found}

    def schema_check(ctx: Ctx):
        """Validate one stored event against the frozen schema (used in the demo to show M05-04)."""
        found = app.store.events(limit=1, newest_first=True)
        if not found:
            return {"checked": 0}
        event = {k: v for k, v in found[0].items() if k != "entity"}
        return {"checked": 1, "event": found[0], "problems": validate("event", event)}

    def health(ctx: Ctx):
        return blue.health()

    # ----------------------------------------------------------- detection
    def incidents(ctx: Ctx):
        keep = ("incident_id", "title", "technique", "technique_name", "tactic", "severity", "confidence", "detection_source",
                "entity", "asset_hostname", "asset_tier", "status", "timeline", "kpi", "exercise_run_id", "sequence", "event_count")
        return {"incidents": [{k: i.get(k) for k in keep} | {"containment_status": i["containment"]["status"],
                                                             "uncertain": i["xai"]["uncertain"],
                                                             "pending_actions": sum(a["status"] == "pending_approval" for a in i["containment"]["actions"])}
                              for i in blue.incidents(ctx.q("run_id"))],
                "kpis": blue.kpis(ctx.q("run_id"))}

    def incident(ctx: Ctx):
        found = blue.incident(ctx.params["id"])
        if not found:
            raise ApiError(404, "no such incident")
        for action in found["containment"]["actions"]:
            action.pop("calls", None)
        return found

    def approve(ctx: Ctx):
        (decision,) = ctx.need("approve")
        note = str((ctx.body or {}).get("note", ""))[:500]
        if not note.strip():
            raise ApiError(422, "a short justification note is required for the audit trail")
        found = blue.approve(ctx.params["id"], ctx.actor, bool(decision), note)
        if not found:
            raise ApiError(404, "no such incident")
        app.audit.record(ctx.actor, ctx.role, "blue.containment_" + ("approved" if decision else "denied"), ctx.params["id"], {"note": note})
        return {"incident_id": found["incident_id"], "containment": found["containment"]["status"], "kpi": found["kpi"]}

    def resolve(ctx: Ctx):
        body = ctx.body if isinstance(ctx.body, dict) else {}
        found = blue.resolve(ctx.params["id"], ctx.actor, str(body.get("note", ""))[:500], bool(body.get("release")))
        if not found:
            raise ApiError(404, "no such incident")
        return {"incident_id": found["incident_id"], "status": found["status"], "kpi": found["kpi"]}

    def rule_list(ctx: Ctx):
        disabled = set(app.store.setting("disabled_rules", []))
        return {"rules": [r | {"enabled": r["rule_id"] not in disabled} for r in rules.catalogue()]}

    def rule_toggle(ctx: Ctx):
        (enabled,) = ctx.need("enabled")
        disabled = set(app.store.setting("disabled_rules", []))
        (disabled.discard if enabled else disabled.add)(ctx.params["rule_id"])
        app.store.set_setting("disabled_rules", sorted(disabled))
        return {"rule_id": ctx.params["rule_id"], "enabled": bool(enabled)}

    # --------------------------------------------------------------- model
    def model(ctx: Ctx):
        return blue.evaluation()

    def retrain(ctx: Ctx):
        metrics = blue.train()
        return {"retrained": True, "confusion": metrics["confusion"], "auc": metrics["auc"]}

    def threshold(ctx: Ctx):
        (value,) = ctx.need("threshold")
        if not isinstance(value, (int, float)) or not 0.05 <= value <= 0.95:
            raise ApiError(422, "threshold must be a number between 0.05 and 0.95")
        app.store.set_setting("detect_threshold", round(float(value), 2))
        return {"threshold": round(float(value), 2), "at_threshold": blue.evaluation()["at_active_threshold"]}

    # ---------------------------------------------------------- simulation
    def scenarios(ctx: Ctx):
        return {"scenarios": [{"key": k, **v} for k, v in logsim.SCENARIOS.items()], "variants": ["classic", "stealth"],
                "transports": ["api", "syslog"]}

    def simulate(ctx: Ctx):
        (scenario,) = ctx.need("scenario")
        body = ctx.body
        if scenario == "background":
            return blue.simulate_background(int(body.get("windows", 12)))
        if scenario not in logsim.SCENARIOS:
            raise ApiError(422, "unknown scenario", list(logsim.SCENARIOS))
        return blue.simulate(scenario, body.get("variant", "classic"), body.get("run_id"), body.get("transport", "api"),
                             body.get("spoof_source"))

    # ---------------------------------------------------------------- SOAR
    def soar(ctx: Ctx):
        return blue.soar.catalogue() | {"device_state": blue.soar.device_state()}

    def patch_run(ctx: Ctx):
        (run_id,) = ctx.need("run_id")
        return blue.patch_run(str(run_id), ctx.actor)

    def patches(ctx: Ctx):
        found = app.store.list("virtual_patch")
        run_id = ctx.q("run_id")
        return {"patches": [p for p in found if not run_id or p["run_id"] == run_id]}

    def autonomy(ctx: Ctx):
        (value,) = ctx.need("auto_contain_confidence")
        if not isinstance(value, (int, float)) or not 0.5 <= value <= 0.99:
            raise ApiError(422, "auto_contain_confidence must be between 0.5 and 0.99")
        app.store.set_setting("auto_contain_confidence", float(value))
        return {"auto_contain_confidence": float(value)}

    r.post("/api/v1/telemetry/raw", ingest, "api.peer", "blue", audit=False)
    r.get("/api/v1/blue/events", events, "blue.view", "blue")
    r.get("/api/v1/blue/schema-check", schema_check, "blue.view", "blue")
    r.get("/api/v1/blue/health", health, "blue.view", "blue")
    r.get("/api/v1/blue/incidents", incidents, "blue.view", "blue")
    r.get("/api/v1/blue/incidents/{id}", incident, "blue.view", "blue")
    r.post("/api/v1/blue/incidents/{id}/approval", approve, "blue.approve", "blue")
    r.post("/api/v1/blue/incidents/{id}/resolve", resolve, "blue.operate", "blue")
    r.get("/api/v1/blue/rules", rule_list, "blue.view", "blue")
    r.post("/api/v1/blue/rules/{rule_id}", rule_toggle, "blue.operate", "blue")
    r.get("/api/v1/blue/model", model, "blue.view", "blue")
    r.post("/api/v1/blue/model/retrain", retrain, "blue.operate", "blue")
    r.post("/api/v1/blue/model/threshold", threshold, "blue.operate", "blue")
    r.get("/api/v1/blue/scenarios", scenarios, "blue.view", "blue")
    r.post("/api/v1/blue/simulate", simulate, "blue.operate", "blue")
    r.get("/api/v1/blue/soar", soar, "blue.view", "blue")
    r.post("/api/v1/blue/soar/autonomy", autonomy, "blue.operate", "blue")
    r.post("/api/v1/blue/virtual-patch", patch_run, "blue.operate", "blue")
    r.get("/api/v1/blue/virtual-patches", patches, "blue.view", "blue")

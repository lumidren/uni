"""Platform Administrator and AI Governance Officer API (M01-06, E04, E05, E06)."""
from __future__ import annotations

import json

from ..config import PKG
from ..core.auth import PERMISSIONS, ROLES
from ..core.llm import TASKS
from ..purple.loop import PLANS
from .server import ApiError, Ctx, Router


def register(r: Router, app) -> None:
    def users(ctx: Ctx):
        return {"users": app.auth.users(), "roles": {k: {"title": v["title"], "permissions": v["perms"]} for k, v in ROLES.items()},
                "permissions": PERMISSIONS, "sso": {"issuer": "mobius-sso", "token": "HS256 JWT, same signing key across all portals",
                                                    "session_hours": app.settings.session_hours}}

    def user_state(ctx: Ctx):
        (disabled,) = ctx.need("disabled")
        user = app.store.get("user", ctx.params["username"])
        if not user:
            raise ApiError(404, "no such user")
        if user["username"] == ctx.actor:
            raise ApiError(422, "you cannot disable your own account")
        user["disabled"] = bool(disabled)
        app.store.put("user", user["username"], user)
        return app.auth.public_user(user)

    def audit(ctx: Ctx):
        return {"entries": app.audit.entries(int(ctx.q("limit", "150")), ctx.q("actor"), ctx.q("action")), "verification": app.audit.verify()}

    def audit_verify(ctx: Ctx):
        return app.audit.verify()

    def finops(ctx: Ctx):
        return app.purple.finops()

    def budgets(ctx: Ctx):
        body = ctx.body if isinstance(ctx.body, dict) else {}
        for key, setting in (("daily", "token_budget_daily"), ("per_run", "token_budget_per_run")):
            if key in body:
                if not isinstance(body[key], int) or isinstance(body[key], bool) or body[key] < 0:
                    raise ApiError(422, f"{key} must be a whole number of tokens")
                app.store.set_setting(setting, body[key])
        return app.ai.budgets()

    def provider(ctx: Ctx):
        (name,) = ctx.need("provider")
        if name not in ("local", "ollama", "anthropic", "simulated-external"):
            raise ApiError(422, "provider must be local, ollama, anthropic or simulated-external")
        app.store.set_setting("llm_provider", name)
        return {"provider": name, "routing": app.ai.routing_table(),
                "note": "Tasks marked sensitive stay on a local provider whatever is selected here."}

    def plan(ctx: Ctx):
        (name,) = ctx.need("plan")
        if name not in PLANS:
            raise ApiError(422, "unknown plan", sorted(PLANS))
        app.store.set_setting("plan", name)
        return app.purple.finops()["entitlements"]

    def gates(ctx: Ctx):
        return app.purple.quality_gates()

    def mode(ctx: Ctx):
        (name,) = ctx.need("mode")
        if name not in ("integrated", "standalone"):
            raise ApiError(422, "mode must be integrated or standalone")
        app.store.set_setting("mode", name)
        return {"mode": name, "meaning": "live HTTP between subsystems" if name == "integrated" else "peer answers come from JSON fixtures"}

    def system(ctx: Ctx):
        s = app.settings
        return {"service": s.service, "mode": app.store.setting("mode", s.mode), "version": "1.0.0", "started_utc": app.started_utc,
                "peers": {"grc": s.grc_url, "red": s.red_url, "blue": s.blue_url},
                "lab": app.lab.describe() if app.lab else None, "latency": app.latency.summary(), "chaos": app.chaos.state(),
                "store": {"events": app.store.event_count(), "findings": app.store.count("finding"), "incidents": app.store.count("incident"),
                          "risks": app.store.count("risk"), "audit_entries": app.audit.verify()["entries"],
                          "outbox_queued": len(app.store.outbox_list("queued"))},
                "ai_tasks": TASKS, "syslog_port": s.syslog_port}

    def lab_variant(ctx: Ctx):
        (variant,) = ctx.need("variant")
        if not app.lab:
            raise ApiError(404, "the lab is not running in this process")
        if not isinstance(variant, str) or not variant.replace("-", "").isalnum() or len(variant) > 24:
            raise ApiError(422, "variant must be a short word, for example 'alpha' or 'kilo7'")
        described = app.lab.restart(variant)
        app.audit.record(ctx.actor, ctx.role, "lab.variant", variant, {})
        return described | {"layout": app.lab.variant.describe() if ctx.q("reveal") == "1" else "hidden (the Red agent has to discover it)"}

    def traceability(ctx: Ctx):
        return json.loads((PKG / "data" / "srs_traceability.json").read_text(encoding="utf-8"))

    def reset(ctx: Ctx):
        """Demo reset: clears telemetry, incidents and device state. Findings, risks and the audit log are kept."""
        return app.blue.reset()

    r.get("/api/v1/admin/users", users, "admin.view", "admin")
    r.post("/api/v1/admin/users/{username}", user_state, "admin.manage", "admin")
    r.get("/api/v1/admin/audit", audit, "audit.view", "admin")
    r.get("/api/v1/admin/audit/verify", audit_verify, "audit.view", "admin")
    r.get("/api/v1/admin/finops", finops, "admin.view", "admin")
    r.post("/api/v1/admin/finops/budgets", budgets, "admin.manage", "admin")
    r.post("/api/v1/admin/ai/provider", provider, "admin.manage", "admin")
    r.post("/api/v1/admin/plan", plan, "admin.manage", "admin")
    r.get("/api/v1/admin/quality-gates", gates, "admin.view", "admin")
    r.post("/api/v1/admin/mode", mode, "admin.manage", "admin")
    r.get("/api/v1/admin/system", system, "admin.view", "admin")
    r.post("/api/v1/admin/lab/variant", lab_variant, "admin.manage", "admin")
    r.get("/api/v1/admin/srs-traceability", traceability, "assets.read", "admin")
    r.post("/api/v1/admin/reset", reset, "admin.manage", "admin")

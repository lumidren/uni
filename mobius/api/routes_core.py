"""Core routes: sign-in (the SSO simulation), who-am-I, health, jobs and the API document."""
from __future__ import annotations

from ..core.auth import PERMISSIONS, ROLES
from ..core.contracts import schema
from ..core.ids import now_utc
from .server import ApiError, Ctx, Router


def register(r: Router, app) -> None:
    def login(ctx: Ctx):
        username, password = ctx.need("username", "password")
        user = app.auth.check_password(str(username), str(password))
        if not user:
            app.audit.record(str(username)[:40], "none", "auth.login_failed", "sso")
            raise ApiError(401, "wrong username or password")
        app.audit.record(user["username"], user["role"], "auth.login", "sso")
        return {"token": app.auth.issue(user), "user": app.auth.public_user(user)}

    def demo_login(ctx: Ctx):
        """One-click persona sign-in for live demos. Off unless MOBIUS_DEMO_LOGIN=1 (the loopback default)."""
        if not app.settings.demo_login:
            raise ApiError(403, "demo sign-in is disabled")
        (username,) = ctx.need("username")
        user = app.store.get("user", str(username))
        if not user or user.get("disabled"):
            raise ApiError(404, "no such persona")
        app.audit.record(user["username"], user["role"], "auth.demo_login", "sso")
        return {"token": app.auth.issue(user), "user": app.auth.public_user(user)}

    def personas(ctx: Ctx):
        return {"demo_login": app.settings.demo_login,
                "personas": [{"username": u["username"], "display_name": u["display_name"], "role": u["role"],
                              "role_title": u["role_title"]} for u in app.auth.users() if not u["disabled"]]}

    def me(ctx: Ctx):
        if not ctx.user:
            raise ApiError(401, "sign in first")
        if ctx.user["role"] == "service":
            return {"username": ctx.user["sub"], "role": "service", "permissions": ROLES["service"]["perms"]}
        return app.auth.public_user(app.store.get("user", ctx.user["sub"]))

    def health(ctx: Ctx):
        return {"status": "ok", "service": app.settings.service, "mode": app.store.setting("mode", app.settings.mode),
                "time_utc": now_utc(), "started_utc": app.started_utc, "version": "1.0.0",
                "lab": app.lab.describe() if app.lab else None, "chaos": app.chaos.state()}

    def job(ctx: Ctx):
        found = app.jobs.get(ctx.params["id"])
        if not found:
            raise ApiError(404, "no such job")
        return found.view(int(ctx.q("since", "0")))

    def rbac(ctx: Ctx):
        return {"permissions": PERMISSIONS, "roles": {name: {"title": spec["title"], "permissions": spec["perms"]}
                                                      for name, spec in ROLES.items()}}

    def contracts(ctx: Ctx):
        return {name: schema(name) for name in ("asset_profile", "finding", "incident", "event")}

    r.post("/api/v1/auth/login", login, audit=False)
    r.post("/api/v1/auth/demo-login", demo_login, audit=False)
    r.get("/api/v1/auth/personas", personas)
    r.get("/api/v1/auth/me", me)
    r.get("/api/v1/health", health)
    r.get("/api/v1/jobs/{id}", job, "assets.read")
    r.get("/api/v1/rbac", rbac, "assets.read")
    r.get("/api/v1/contracts", contracts)

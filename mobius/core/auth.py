"""Identity, roles and the SSO simulation (M01-06, E04-01).

One identity provider ("Mobius SSO") signs a token after login. Every portal,
and every container in integrated mode, checks that same signature, so one
login works everywhere. Roles map to permissions in ONE table below, and the
API gateway checks the permission on every request.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import time

from .store import Store

# ----------------------------------------------------------------- RBAC table
PERMISSIONS = {
    "assets.read":  "Read the asset registry (API-01)",
    "red.view":     "See Red campaigns and findings",
    "red.run":      "Launch Red campaigns",
    "blue.view":    "See telemetry, alerts and incidents",
    "blue.operate": "Run simulations, tune detection, manage rules",
    "blue.approve": "Approve or deny containment on critical assets",
    "grc.view":     "See compliance, risk and resilience data",
    "grc.edit":     "Upload regulations, edit risks, BIA and treatments",
    "grc.signoff":  "Sign risk acceptances and policy exceptions (CISO only)",
    "purple.view":  "See the unified trace timeline",
    "purple.run":   "Run the closed-loop exercise",
    "chaos.run":    "Inject faults for resilience testing",
    "admin.view":   "See users, FinOps and AI governance settings",
    "admin.manage": "Change users, budgets, routing and entitlements",
    "audit.view":   "Read and verify the audit log",
    "api.peer":     "Machine-to-machine publishing between subsystems",
}

ROLES = {
    "red_operator": {
        "title": "Red Team Operator", "home": "red",
        "perms": ["assets.read", "red.view", "red.run", "purple.view"],
    },
    "soc_analyst": {
        "title": "SOC Analyst", "home": "blue",
        "perms": ["assets.read", "blue.view", "blue.operate", "blue.approve", "red.view", "purple.view"],
    },
    "ciso": {
        "title": "CISO / Risk Owner", "home": "grc",
        "perms": ["assets.read", "grc.view", "grc.edit", "grc.signoff", "red.view", "blue.view",
                  "purple.view", "purple.run", "audit.view"],
    },
    "admin": {
        "title": "Platform Administrator", "home": "admin",
        "perms": ["assets.read", "admin.view", "admin.manage", "red.view", "blue.view", "grc.view",
                  "purple.view", "purple.run", "chaos.run", "audit.view"],
    },
    "auditor": {
        "title": "Auditor (read-only)", "home": "grc",
        "perms": ["assets.read", "red.view", "blue.view", "grc.view", "purple.view", "admin.view", "audit.view"],
    },
    "service": {
        "title": "Subsystem service account", "home": "",
        "perms": ["assets.read", "api.peer", "red.view", "blue.view", "grc.view", "purple.view"],
    },
}


def can(role: str, permission: str) -> bool:
    return permission in ROLES.get(role, {}).get("perms", [])


# ------------------------------------------------------------------ passwords
def hash_password(password: str, salt: str | None = None) -> tuple[str, str]:
    salt = salt or secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), 120_000)
    return digest.hex(), salt


# --------------------------------------------------------------------- tokens
def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


class Auth:
    def __init__(self, store: Store, secret: bytes, session_hours: int = 12) -> None:
        self.store = store
        self.secret = secret
        self.session_seconds = session_hours * 3600

    # -- users ----------------------------------------------------------------
    def create_user(self, username: str, display_name: str, role: str, password: str) -> dict:
        if role not in ROLES:
            raise ValueError(f"unknown role {role}")
        pw_hash, salt = hash_password(password)
        user = {"username": username, "display_name": display_name, "role": role,
                "pw_hash": pw_hash, "salt": salt, "disabled": False}
        self.store.put("user", username, user)
        return user

    def public_user(self, user: dict) -> dict:
        role = ROLES[user["role"]]
        return {"username": user["username"], "display_name": user["display_name"], "role": user["role"],
                "role_title": role["title"], "home": role["home"], "permissions": role["perms"],
                "disabled": user.get("disabled", False)}

    def users(self) -> list[dict]:
        return [self.public_user(u) for u in self.store.list("user")]

    def check_password(self, username: str, password: str) -> dict | None:
        user = self.store.get("user", username)
        if not user or user.get("disabled"):
            return None
        digest, _ = hash_password(password, user["salt"])
        return user if hmac.compare_digest(digest, user["pw_hash"]) else None

    # -- tokens (HS256 JWT built with the standard library) -------------------
    def issue(self, user: dict, seconds: int | None = None) -> str:
        now = int(time.time())
        header = _b64(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
        claims = _b64(json.dumps({
            "iss": "mobius-sso", "sub": user["username"], "name": user["display_name"],
            "role": user["role"], "iat": now, "exp": now + (seconds or self.session_seconds),
        }).encode())
        sig = _b64(hmac.new(self.secret, f"{header}.{claims}".encode(), hashlib.sha256).digest())
        return f"{header}.{claims}.{sig}"

    def service_token(self, name: str) -> str:
        return self.issue({"username": f"svc-{name}", "display_name": f"{name} service", "role": "service"},
                          seconds=24 * 3600)

    def verify(self, token: str) -> dict | None:
        """Returns the claims, or None if the token is forged, expired or malformed."""
        try:
            header, claims, sig = token.split(".")
            if json.loads(_unb64(header)).get("alg") != "HS256":   # never accept "none"
                return None
            expected = _b64(hmac.new(self.secret, f"{header}.{claims}".encode(), hashlib.sha256).digest())
            if not hmac.compare_digest(expected, sig):
                return None
            data = json.loads(_unb64(claims))
            if data.get("iss") != "mobius-sso" or data.get("exp", 0) < time.time():
                return None
            if data.get("role") not in ROLES:
                return None
            if data["role"] != "service":
                user = self.store.get("user", data["sub"])
                if not user or user.get("disabled"):
                    return None
            return data
        except Exception:
            return None

    # -- signatures for human approvals (M11-03) ------------------------------
    def sign(self, username: str, payload: dict) -> str:
        """A keyed signature that binds WHO approved WHAT. Changing either breaks it."""
        body = json.dumps({"signer": username, "payload": payload}, sort_keys=True, separators=(",", ":"))
        return hmac.new(self.secret, body.encode(), hashlib.sha256).hexdigest()

    def signature_valid(self, username: str, payload: dict, signature: str) -> bool:
        return hmac.compare_digest(self.sign(username, payload), signature)

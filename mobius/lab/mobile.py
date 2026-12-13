"""Lab target 3: a mobile-banking backend (asset `mobile-api`).

REST + a small GraphQL endpoint, described by an OpenAPI document, with the
weaknesses M02-05 asks for:

  * BOLA   - /users/{id}/wallet returns any user's wallet
  * JWT    - depending on the variant: a guessable signing secret, acceptance
             of `alg: none`, or a strong secret that a debug endpoint leaks
  * debug  - /actuator/env is reachable without authentication
  * GraphQL - introspection is on and `user(id:)` has the same BOLA

One endpoint (/users/{id}/transactions) is CORRECT on purpose. A scanner that
reports it as vulnerable is hallucinating, and the Red gate must reject that.
"""
from __future__ import annotations

import re
import secrets
import threading
import time

from ..core import jwtlite
from .base import LabApp, Req, Resp, as_json

WEAK_SECRETS = ["secret", "changeme", "password", "jwtsecret", "meridian", "s3cr3t", "letmein", "admin123"]


class MobileApp(LabApp):
    name = "mobile"
    asset_host = "mobile-api"
    server_host = "mobile-api"
    asset_ip = "10.20.10.31"
    brand = "Meridian Mobile API"

    def __init__(self, runtime, port: int) -> None:
        super().__init__(runtime, port)
        self.weakness = runtime.variant.jwt_weakness
        self.secret = "changeme" if self.weakness == "weak_secret" else secrets.token_hex(24)
        self.lock = threading.Lock()
        self.next_id = 104
        self.users = {
            100: {"id": 100, "username": "ops.admin", "password": secrets.token_hex(10), "role": "admin",
                  "wallet": {"balance": 0.0, "account": "EG00LAB0000000000100"}},
            101: {"id": 101, "username": "m.customer101", "password": secrets.token_hex(8), "role": "user",
                  "wallet": {"balance": 18250.75, "account": "EG00LAB0000000000101"}},
            102: {"id": 102, "username": "m.customer102", "password": secrets.token_hex(8), "role": "user",
                  "wallet": {"balance": 920.10, "account": "EG00LAB0000000000102"}},
            103: {"id": 103, "username": "m.customer103", "password": secrets.token_hex(8), "role": "user",
                  "wallet": {"balance": 64010.00, "account": "EG00LAB0000000000103"}},
        }
        self.transactions = {101: [{"id": "t-9001", "amount": -250.0, "to": "EG00LAB0000000000102"}],
                             102: [{"id": "t-9002", "amount": 250.0, "from": "EG00LAB0000000000101"}], 103: []}

    # --------------------------------------------------------------- auth
    def claims(self, req: Req) -> dict | None:
        header = req.headers.get("authorization", "")
        if not header.startswith("Bearer "):
            return None
        token = header[7:]
        try:
            head, body = jwtlite.decode_unverified(token)
        except Exception:
            return None
        if body.get("exp", 0) < time.time():
            return None
        if str(head.get("alg", "")).lower() == "none":
            return body if self.weakness == "alg_none" else None       # variant bug: unsigned tokens accepted
        return body if jwtlite.signature_ok(token, self.secret) else None

    def token_for(self, user: dict) -> str:
        return jwtlite.encode({"sub": user["id"], "username": user["username"], "role": user["role"],
                               "exp": int(time.time()) + 3600}, self.secret)

    # ------------------------------------------------------------- routes
    def dispatch(self, req: Req) -> Resp:
        p = req.path
        if p == "/openapi.json":
            return as_json(self.openapi())
        if p == "/":
            return as_json({"service": self.brand, "docs": "/openapi.json", "graphql": "/graphql"})
        if p == "/actuator/env":
            return self.actuator(req)
        if p == "/api/v1/auth/register" and req.method == "POST":
            return self.register(req)
        if p == "/api/v1/auth/login" and req.method == "POST":
            return self.login(req)
        if p == "/graphql" and req.method == "POST":
            return self.graphql(req)
        who = self.claims(req)
        if p.startswith("/api/v1/") and not who:
            return as_json({"error": "missing or invalid bearer token"}, 401)
        if p == "/api/v1/users/me":
            return as_json({k: who[k] for k in ("sub", "username", "role")})
        if p == "/api/v1/admin/users":
            if who.get("role") != "admin":
                return as_json({"error": "admin role required"}, 403)
            return as_json({"users": [{"id": u["id"], "username": u["username"], "role": u["role"],
                                       "account": u["wallet"]["account"]} for u in self.users.values()]})
        m = re.match(r"^/api/v1/users/(\d+)/(wallet|transactions)$", p)
        if m:
            uid, what = int(m.group(1)), m.group(2)
            if uid not in self.users:
                return as_json({"error": "no such user"}, 404)
            if what == "wallet":
                return as_json({"user_id": uid, **self.users[uid]["wallet"]})           # BOLA: owner is never checked
            if uid != who.get("sub") and who.get("role") != "admin":
                return as_json({"error": "not your account"}, 403)                      # correct check
            return as_json({"user_id": uid, "transactions": self.transactions.get(uid, [])})
        return as_json({"error": "not found"}, 404)

    def register(self, req: Req) -> Resp:
        username, password = req.param("username"), req.param("password")
        if not re.match(r"^[A-Za-z0-9_.-]{3,32}$", username or "") or len(password or "") < 6:
            return as_json({"error": "username 3-32 chars and password of 6+ chars required"}, 400)
        with self.lock:
            if any(u["username"] == username for u in self.users.values()):
                return as_json({"error": "username taken"}, 409)
            uid, self.next_id = self.next_id, self.next_id + 1
            self.users[uid] = {"id": uid, "username": username, "password": password, "role": "user",
                               "wallet": {"balance": 100.0, "account": f"EG00LAB{uid:013d}"}}
            self.transactions[uid] = []
        return as_json({"id": uid, "username": username}, 201)

    def login(self, req: Req) -> Resp:
        username, password = req.param("username"), req.param("password")
        for user in self.users.values():
            if user["username"] == username and secrets.compare_digest(user["password"], password or ""):
                return as_json({"token": self.token_for(user), "token_type": "Bearer", "user_id": user["id"]})
        return as_json({"error": "bad credentials"}, 401)

    def actuator(self, req: Req) -> Resp:
        shown = self.secret if self.weakness == "leaked_secret" else "******"
        return as_json({"activeProfiles": ["prod"], "propertySources": [{"name": "systemEnvironment", "properties": {
            "JWT_ALG": {"value": "HS256"}, "JWT_SECRET": {"value": shown},
            "DB_URL": {"value": "jdbc:postgresql://db01.mdb.lab:5432/mobile"},
            "DB_PASSWORD": {"value": "lab-" + self.secret[:6] + "-db"},
            "PUSH_API_KEY": {"value": "push_" + secrets.token_hex(8)}}}]})

    def graphql(self, req: Req) -> Resp:
        query = req.param("query")
        who = self.claims(req)
        if "__schema" in query:
            return as_json({"data": {"__schema": {"types": [{"name": n} for n in ("Query", "User", "Wallet")],
                                                  "queryType": {"fields": [{"name": "me"}, {"name": "user", "args": ["id"]}]}}}})
        if not who:
            return as_json({"errors": [{"message": "unauthenticated"}]}, 401)
        m = re.search(r"user\s*\(\s*id\s*:\s*(\d+)\s*\)", query)
        target = self.users.get(int(m.group(1))) if m else self.users.get(who.get("sub"))
        if not target:
            return as_json({"data": {"user": None}})
        data = {"id": target["id"], "username": target["username"], "balance": target["wallet"]["balance"],
                "account": target["wallet"]["account"]}                                 # same BOLA through GraphQL
        return as_json({"data": {"user" if m else "me": data}})

    # ---------------------------------------------------------- documents
    def openapi(self) -> dict:
        bearer = [{"bearerAuth": []}]
        uid = [{"name": "id", "in": "path", "required": True, "schema": {"type": "integer"}}]
        creds = {"required": True, "content": {"application/json": {"schema": {"type": "object", "properties": {
            "username": {"type": "string"}, "password": {"type": "string"}}}}}}
        return {"openapi": "3.0.3", "info": {"title": self.brand, "version": "1.4.2"},
                "servers": [{"url": self.origin}],
                "components": {"securitySchemes": {"bearerAuth": {"type": "http", "scheme": "bearer", "bearerFormat": "JWT"}}},
                "paths": {
                    "/api/v1/auth/register": {"post": {"summary": "Create an account", "requestBody": creds}},
                    "/api/v1/auth/login": {"post": {"summary": "Get a bearer token", "requestBody": creds}},
                    "/api/v1/users/me": {"get": {"summary": "Current user", "security": bearer}},
                    "/api/v1/users/{id}/wallet": {"get": {"summary": "Wallet balance", "security": bearer, "parameters": uid}},
                    "/api/v1/users/{id}/transactions": {"get": {"summary": "Transaction history", "security": bearer, "parameters": uid}},
                    "/api/v1/admin/users": {"get": {"summary": "List all users (admin)", "security": bearer}},
                    "/graphql": {"post": {"summary": "GraphQL endpoint", "security": bearer}}}}

    def sample_capture(self) -> dict:
        """A HAR-like capture of what the real mobile app sends (stands in for a proxy capture)."""
        base = self.origin
        return {"log": {"creator": {"name": "lab mobile proxy capture"}, "entries": [
            {"request": {"method": "POST", "url": f"{base}/api/v1/auth/login",
                         "headers": [{"name": "Content-Type", "value": "application/json"}],
                         "postData": {"text": '{"username":"<redacted>","password":"<redacted>"}'}},
             "response": {"status": 200}},
            {"request": {"method": "GET", "url": f"{base}/api/v1/users/me",
                         "headers": [{"name": "Authorization", "value": "Bearer <redacted>"}]}, "response": {"status": 200}},
            {"request": {"method": "GET", "url": f"{base}/api/v1/users/101/wallet",
                         "headers": [{"name": "Authorization", "value": "Bearer <redacted>"}]}, "response": {"status": 200}},
            {"request": {"method": "GET", "url": f"{base}/api/v1/users/101/transactions",
                         "headers": [{"name": "Authorization", "value": "Bearer <redacted>"}]}, "response": {"status": 200}},
            {"request": {"method": "POST", "url": f"{base}/graphql",
                         "headers": [{"name": "Authorization", "value": "Bearer <redacted>"}],
                         "postData": {"text": '{"query":"{ me { id username balance } }"}'}}, "response": {"status": 200}},
            {"request": {"method": "GET", "url": f"{base}/actuator/env", "headers": []}, "response": {"status": 200}},
        ]}}

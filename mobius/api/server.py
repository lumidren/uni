"""The Mobius API gateway: one small HTTP server built on the standard library.

Every request goes through the same pipeline, in this order:

    1. find the route                        -> 404 / 405
    2. chaos switch (simulated outage)       -> 503        (E08)
    3. who is calling? (SSO token)           -> 401        (E04)
    4. is that role allowed? (RBAC table)    -> 403        (M01-06)
    5. parse the JSON body                   -> 422        (E08)
    6. run the handler
    7. write the audit entry for any change               (M01-06)
    8. record latency for the FinOps dashboard            (E05)

Handlers stay tiny because the pipeline does the repetitive work.
"""
from __future__ import annotations

import json
import mimetypes
import re
import sys
import threading
import time
import traceback
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Callable
from urllib.parse import parse_qs, urlparse

from ..config import PKG
from ..core.auth import can

WEB = PKG / "web"


class ApiError(Exception):
    def __init__(self, status: int, message: str, details=None) -> None:
        super().__init__(message)
        self.status, self.message, self.details = status, message, details


@dataclass
class Raw:
    """A non-JSON response (file download, HTML)."""
    body: bytes
    content_type: str = "application/octet-stream"
    status: int = 200
    headers: dict = field(default_factory=dict)


@dataclass
class Route:
    method: str
    template: str
    pattern: re.Pattern
    handler: Callable
    perm: str | None
    service: str
    audit: bool


@dataclass
class Ctx:
    app: object
    method: str
    path: str
    params: dict
    query: dict
    headers: dict
    raw: bytes
    body: object
    user: dict | None
    route: Route

    @property
    def actor(self) -> str:
        return self.user["sub"] if self.user else "anonymous"

    @property
    def role(self) -> str:
        return self.user["role"] if self.user else "none"

    def need(self, *names: str) -> list:
        """Fetch required fields from the JSON body or answer 422."""
        if not isinstance(self.body, dict):
            raise ApiError(422, "a JSON object body is required")
        missing = [n for n in names if n not in self.body]
        if missing:
            raise ApiError(422, "missing required field(s)", missing)
        return [self.body[n] for n in names]

    def q(self, name: str, default=None):
        return self.query.get(name, default)

    def header(self, name: str, default=None):
        return self.headers.get(name.lower(), default)


class Router:
    def __init__(self) -> None:
        self.routes: list[Route] = []

    def add(self, method: str, template: str, handler: Callable, perm: str | None = None,
            service: str = "core", audit: bool | None = None) -> None:
        regex = re.sub(r"\{(\w+)\}", r"(?P<\1>[^/]+)", template)
        self.routes.append(Route(method, template, re.compile(f"^{regex}$"), handler, perm, service,
                                 method != "GET" if audit is None else audit))

    def get(self, template, handler, perm=None, service="core"):
        self.add("GET", template, handler, perm, service)

    def post(self, template, handler, perm=None, service="core", audit=None):
        self.add("POST", template, handler, perm, service, audit)

    def match(self, method: str, path: str):
        seen_path = False
        for route in self.routes:
            m = route.pattern.match(path)
            if m:
                seen_path = True
                if route.method == method:
                    return route, m.groupdict()
        return (405 if seen_path else 404), {}


def make_handler(app, router: Router):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        server_version = "Mobius"

        def log_message(self, *args) -> None:   # keep the console quiet
            pass

        # -------------------------------------------------------- plumbing
        def _send(self, status: int, body: bytes, content_type: str, extra: dict | None = None) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Cache-Control", "no-store")
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def _json(self, status: int, payload, extra: dict | None = None) -> None:
            self._send(status, json.dumps(payload, default=str).encode(), "application/json; charset=utf-8", extra)

        def _static(self, path: str) -> None:
            rel = "index.html" if path in ("/", "") else path.lstrip("/")
            target = (WEB / rel).resolve()
            if not str(target).startswith(str(WEB.resolve())) or not target.is_file():
                target = WEB / "index.html"          # single-page app fallback
            ctype = {".woff2": "font/woff2"}.get(target.suffix) or mimetypes.guess_type(target.name)[0] or "application/octet-stream"
            if target.suffix in (".js", ".css", ".html", ".svg", ".json"):
                ctype += "; charset=utf-8"
            csp = ("default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
                   "font-src 'self'; script-src 'self'; frame-ancestors 'none'")
            extra = {"Content-Security-Policy": csp}
            if target.suffix in (".woff2", ".svg"):
                extra["Cache-Control"] = "public, max-age=31536000, immutable"
            self._send(200, target.read_bytes(), ctype, extra)

        def _user(self) -> dict | None:
            header = self.headers.get("Authorization", "")
            token = header[7:] if header.startswith("Bearer ") else None
            if not token:
                for part in self.headers.get("Cookie", "").split(";"):
                    name, _, value = part.strip().partition("=")
                    if name == "mobius_token":
                        token = value
            return app.auth.verify(token) if token else None

        # -------------------------------------------------------- pipeline
        def _handle(self, method: str) -> None:
            started = time.perf_counter()
            url = urlparse(self.path)
            path = url.path
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(length) if length else b""

            if not path.startswith("/api/"):
                return self._static(path) if method == "GET" else self._json(404, {"error": "not found"})

            route, params = router.match(method, path)
            if route == 404:
                return self._json(404, {"error": f"no such endpoint: {path}"})
            if route == 405:
                return self._json(405, {"error": f"{method} is not allowed on {path}"})

            status, service = 500, route.service
            try:
                is_peer_call = bool(self.headers.get("X-Mobius-Peer"))
                app.chaos.before_request(service, is_peer_call)          # may raise 503 or add latency

                user = self._user()
                if route.perm:
                    if not user:
                        raise ApiError(401, "sign in first")
                    if not can(user["role"], route.perm):
                        app.audit.record(user["sub"], user["role"], "access.denied", path,
                                         {"needed": route.perm, "method": method})
                        raise ApiError(403, f"your role ({user['role']}) lacks the permission {route.perm}")

                body = None
                ctype = (self.headers.get("Content-Type") or "").lower()
                if raw and ("json" in ctype or not ctype):
                    try:
                        body = json.loads(raw.decode("utf-8"))
                    except (ValueError, UnicodeDecodeError) as exc:
                        raise ApiError(422, "malformed JSON body", [str(exc)])

                ctx = Ctx(app, method, path, params, {k: v[0] for k, v in parse_qs(url.query).items()},
                          {k.lower(): v for k, v in self.headers.items()}, raw, body, user, route)
                result = route.handler(ctx)

                if isinstance(result, Raw):
                    status = result.status
                    self._send(result.status, result.body, result.content_type, result.headers)
                else:
                    status, payload = result if isinstance(result, tuple) else (200, result)
                    self._json(status, payload)

                if route.audit and user:
                    app.audit.record(user["sub"], user["role"], f"{method} {route.template}", path,
                                     {"status": status})
            except ApiError as exc:
                status = exc.status
                payload = {"error": exc.message}
                if exc.details is not None:
                    payload["details"] = exc.details
                self._json(exc.status, payload)
            except (BrokenPipeError, ConnectionResetError):
                pass
            except Exception as exc:                      # never leak a stack trace to the client
                traceback.print_exc(file=sys.stderr)
                self._json(500, {"error": "internal error", "type": type(exc).__name__})
            finally:
                app.latency.record(service, (time.perf_counter() - started) * 1000, status)

        def do_GET(self):
            self._handle("GET")

        def do_POST(self):
            self._handle("POST")

        def do_PUT(self):
            self._handle("PUT")

        def do_DELETE(self):
            self._handle("DELETE")

    return Handler


class QuietServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 128

    def handle_error(self, request, client_address) -> None:
        pass   # dropped connections are normal during chaos tests


def start_server(app, router: Router, bind: str, port: int) -> QuietServer:
    server = QuietServer((bind, port), make_handler(app, router))
    threading.Thread(target=server.serve_forever, name=f"mobius-api-{port}", daemon=True).start()
    return server

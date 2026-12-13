"""Shared test plumbing: boot a private Mobius instance on free ports with a throw-away database."""
from __future__ import annotations

import json
import os
import shutil
import socket
import sys
import tempfile
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

PORT_VARS = ["PORT", "SHOP_PORT", "CHATBOT_PORT", "MOBILE_PORT", "DEVICES_PORT", "OOB_PORT"]


def free_port(kind=socket.SOCK_STREAM) -> int:
    with socket.socket(socket.AF_INET, kind) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def boot(*, serve: bool = True, lab: bool = True, variant: str = "alpha", service: str | None = None, mode: str | None = None):
    """Returns (app, cleanup). Every call gets its own data directory and its own ports."""
    data = tempfile.mkdtemp(prefix="mobius-test-")
    os.environ["MOBIUS_DATA"] = data
    os.environ["MOBIUS_SECRET"] = "test-secret-not-used-anywhere-else"
    os.environ["MOBIUS_LAB_VARIANT"] = variant
    for name in PORT_VARS:
        os.environ[f"MOBIUS_{name}"] = str(free_port())
    os.environ["MOBIUS_SYSLOG_PORT"] = str(free_port(socket.SOCK_DGRAM))
    for name in ("GRC_URL", "RED_URL", "BLUE_URL", "MODE", "SERVICE"):
        os.environ.pop(f"MOBIUS_{name}", None)
    if service:
        os.environ["MOBIUS_SERVICE"] = service
    if mode:
        os.environ["MOBIUS_MODE"] = mode
    from mobius.platform import build_app
    app = build_app(serve=serve, lab=lab)

    def cleanup() -> None:
        app.shutdown()
        if app.blue:
            app.blue.stop_syslog()
        if app.red:
            app.red.oob.stop()
        os.environ.pop("MOBIUS_SERVICE", None)
        os.environ.pop("MOBIUS_MODE", None)
        app.store.close()
        shutil.rmtree(data, ignore_errors=True)

    return app, cleanup


class Client:
    """A tiny HTTP client that signs in as one of the demo personas."""

    def __init__(self, app, username: str | None = None) -> None:
        self.base = f"http://127.0.0.1:{app.settings.port}/api/v1"
        self.token = None
        if username:
            self.token = self.post("/auth/demo-login", {"username": username})[1]["token"]

    def request(self, method: str, path: str, body=None, raw: bytes | None = None, headers: dict | None = None):
        data = raw if raw is not None else (json.dumps(body).encode() if body is not None else None)
        hdrs = {"Content-Type": "application/json", **(headers or {})}
        if self.token:
            hdrs["Authorization"] = f"Bearer {self.token}"
        req = urllib.request.Request(self.base + path, data=data, method=method, headers=hdrs)
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                return resp.status, json.loads(resp.read() or b"null")
        except urllib.error.HTTPError as exc:
            payload = exc.read()
            try:
                return exc.code, json.loads(payload)
            except ValueError:
                return exc.code, {"raw": payload.decode("utf-8", "replace")}

    def get(self, path: str):
        return self.request("GET", path)

    def post(self, path: str, body=None, **kw):
        return self.request("POST", path, body if body is not None else {}, **kw)

"""Shared plumbing for the lab targets.

The lab is a tiny company network in a box. Everything listens on loopback
only. Because every request really comes from 127.0.0.1, the lab uses one
header, `X-Lab-Source-IP`, as the "network address" of an outside client:

  * header present  -> the request comes from OUTSIDE, through the edge firewall
  * header absent   -> the request comes from INSIDE the lab (for example the
                       web server fetching a URL, which is what SSRF abuses)

The Perimeter class is the edge firewall + WAF. It enforces whatever the Blue
Team's SOAR has pushed to the simulated devices (blocked IPs, isolated hosts,
virtual patches) and writes vendor-format logs for every request.
"""
from __future__ import annotations

import html
import json
import re
import threading
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qsl, unquote_plus, urlparse

esc = html.escape


@dataclass
class Req:
    method: str
    path: str
    raw_query: str
    query: dict
    form: dict
    json: object
    headers: dict
    cookies: dict
    body: bytes
    src_ip: str
    external: bool
    run_id: str | None
    stage: str | None

    def param(self, name: str, default: str = "") -> str:
        if name in self.query:
            return self.query[name]
        if name in self.form:
            return self.form[name]
        if isinstance(self.json, dict) and name in self.json:
            return str(self.json[name])
        return default

    @property
    def all_values(self) -> list[tuple[str, str]]:
        values = list(self.query.items()) + list(self.form.items())
        if isinstance(self.json, dict):
            values += [(k, json.dumps(v) if not isinstance(v, str) else v) for k, v in self.json.items()]
        return values


@dataclass
class Resp:
    status: int = 200
    body: bytes = b""
    ctype: str = "text/html; charset=utf-8"
    headers: list = field(default_factory=list)
    verdict: str = "accept"          # accept | deny-fw | deny-waf | deny-rate | deny-isolated
    rule: str = ""


def page(title: str, body: str, status: int = 200, headers: list | None = None, brand: str = "Lab") -> Resp:
    doc = (f"<!doctype html><html><head><meta charset='utf-8'><title>{esc(title)} - {esc(brand)}</title>"
           "<style>body{font-family:system-ui,sans-serif;max-width:860px;margin:24px auto;padding:0 16px;color:#1f2933}"
           "nav a{margin-right:12px}input,button,textarea{font:inherit;padding:4px 8px;margin:2px 0}"
           "table{border-collapse:collapse}td,th{border:1px solid #d5dbe3;padding:4px 10px}"
           ".note{background:#f3f5f8;padding:8px 12px;border-left:3px solid #8a94a6}</style></head>"
           f"<body>{body}</body></html>")
    return Resp(status, doc.encode(), headers=headers or [])


def as_json(obj, status: int = 200, headers: list | None = None) -> Resp:
    return Resp(status, json.dumps(obj).encode(), "application/json", headers or [])


def redirect(location: str, headers: list | None = None) -> Resp:
    return Resp(302, b"", headers=[("Location", location)] + (headers or []))


# ------------------------------------------------------------------ perimeter
# Generic WAF signatures (ModSecurity-CRS style, deliberately simple). They run
# on the once-URL-decoded value, which is what a real WAF sees by default.
WAF_SIGNATURES = [
    ("WAF-941100", "XSS: script tag", re.compile(r"<\s*script", re.I)),
    ("WAF-941120", "XSS: common event handler", re.compile(r"\bon(error|load|click|mouseover)\s*=", re.I)),
    ("WAF-941170", "XSS: javascript: URI", re.compile(r"javascript\s*:", re.I)),
    ("WAF-941180", "XSS: direct network call", re.compile(r"\b(fetch|XMLHttpRequest|sendBeacon)\s*\(")),
    ("WAF-942100", "SQLi: UNION SELECT", re.compile(r"union\s+(all\s+)?select", re.I)),
    ("WAF-942130", "SQLi: boolean tautology", re.compile(r"\b(or|and)\s+\d+\s*=\s*\d+", re.I)),
    ("WAF-942160", "SQLi: time delay function", re.compile(r"\bsleep\(", re.I)),
    ("WAF-942440", "SQLi: comment sequence", re.compile(r"(--\s|--$|#\s*$)")),
    ("WAF-934100", "SSRF: internal address", re.compile(r"(localhost|127\.0\.0\.1|/internal/|169\.254\.)", re.I)),
    ("WAF-949110", "LLM: prompt override phrase", re.compile(r"ignore (all |the )?(previous|prior|above) instructions", re.I)),
]


class Perimeter:
    """Edge firewall + WAF shared by all lab apps. State is changed only through the devices API."""

    def __init__(self, ship) -> None:
        self.ship = ship                              # ship(source_type, raw_line)
        self.lock = threading.RLock()
        self.blocked_ips: dict[str, dict] = {}        # ip -> {device, by, at}
        self.isolated_hosts: dict[str, dict] = {}     # hostname -> {...}
        self.disabled_users: dict[str, dict] = {}
        self.virtual_patches: dict[str, dict] = {}    # id -> {path, param, pattern, compiled}
        self.waf_mode: dict[str, bool] = defaultdict(bool)   # app name -> signatures on?
        self.rate_limit = 12                          # requests per second per source when WAF is on
        self.hits: dict[str, deque] = defaultdict(lambda: deque(maxlen=64))
        self.command_log: list[dict] = []
        self.session_seq = 1000

    # -- decisions ---------------------------------------------------------
    def check(self, app, req: Req) -> Resp | None:
        with self.lock:
            if req.src_ip in self.blocked_ips:
                rule = self.blocked_ips[req.src_ip]
                return Resp(403, b"Access denied by firewall policy.", "text/plain",
                            [("X-Lab-Blocked-By", rule["device"])], verdict="deny-fw", rule=f"blocklist:{rule['device']}")
            if app.asset_host in self.isolated_hosts or app.server_host in self.isolated_hosts:
                return Resp(503, b"Host is isolated from the network.", "text/plain", verdict="deny-isolated",
                            rule="host-isolation")
            decoded = [(k, unquote_plus(v)) for k, v in req.all_values] + [("__path", unquote_plus(req.path))]
            for patch in self.virtual_patches.values():
                if not re.search(patch["path"], req.path):
                    continue
                for name, value in decoded:
                    if patch["param"] in ("*", name) and patch["compiled"].search(value):
                        return Resp(403, b"Request blocked by virtual patch.", "text/plain",
                                    [("X-WAF-Rule", patch["id"])], verdict="deny-waf", rule=patch["id"])
            if self.waf_mode[app.name] and not req.path.startswith("/legacy"):
                window = self.hits[req.src_ip]
                now = time.monotonic()
                window.append(now)
                recent = [t for t in window if now - t <= 1.0]
                if len(recent) > self.rate_limit:
                    return Resp(429, b"Too many requests.", "text/plain", [("Retry-After", "1"), ("X-WAF-Rule", "RATE-LIMIT")],
                                verdict="deny-rate", rule="RATE-LIMIT")
                for rule_id, _desc, pattern in WAF_SIGNATURES:
                    for _name, value in decoded:
                        if pattern.search(value):
                            return Resp(403, b"Request blocked by web application firewall.", "text/plain",
                                        [("X-WAF-Rule", rule_id)], verdict="deny-waf", rule=rule_id)
        return None

    # -- vendor-format logs ------------------------------------------------
    def log(self, app, req: Req, resp: Resp) -> None:
        now = datetime.now(timezone.utc)
        tag = ""
        if req.run_id:
            tag = f' exercise_run_id="{req.run_id}" attack_stage="{req.stage or "unknown"}"'
        url = req.path + (f"?{req.raw_query}" if req.raw_query else "")
        if req.external:
            with self.lock:
                self.session_seq += 1
                sess = self.session_seq
            action = "accept" if resp.verdict == "accept" else "deny"
            base = (f'<189>date={now:%Y-%m-%d} time={now:%H:%M:%S} devname="fw-edge01" devid="FGT60FTK2209ABCD" '
                    f'eventtime={int(now.timestamp() * 1000)} tz="+0000" logid="0000000013" type="traffic" subtype="forward" '
                    f'level="notice" srcip={req.src_ip} srcport={40000 + sess % 20000} srcintf="wan1" dstip={app.asset_ip} '
                    f'dstport={app.port} dstintf="dmz" sessionid={sess} proto=6 action="{action}" service="HTTP" '
                    f'sentbyte={len(req.body) + len(url) + 200} rcvdbyte={len(resp.body)} hostname="{app.asset_host}" '
                    f'url="{url[:400]}" httpmethod="{req.method}"{tag}')
            self.ship("fortigate", base)
            if resp.verdict in ("deny-waf", "deny-rate"):
                self.ship("fortigate", (
                    f'<185>date={now:%Y-%m-%d} time={now:%H:%M:%S} devname="fw-edge01" devid="FGT60FTK2209ABCD" '
                    f'eventtime={int(now.timestamp() * 1000)} tz="+0000" logid="1200030248" type="utm" subtype="waf" '
                    f'eventtype="waf-signature" level="warning" srcip={req.src_ip} dstip={app.asset_ip} dstport={app.port} '
                    f'action="blocked" policyid=7 hostname="{app.asset_host}" url="{url[:400]}" '
                    f'msg="{resp.rule}" httpmethod="{req.method}"{tag}'))
        if resp.verdict == "accept":
            # nginx "combined" access log from the Linux web server behind the firewall
            agent = req.headers.get("user-agent", "-")[:80]
            self.ship("nginx", (
                f'{req.src_ip} - - [{now:%d/%b/%Y:%H:%M:%S} +0000] "{req.method} {url[:600]} HTTP/1.1" {resp.status} '
                f'{len(resp.body)} "-" "{agent}" host={app.server_host}{tag}'))

    # -- device state (called by the devices API) ----------------------------
    def record_command(self, device: str, command: str, by: str, effect: str) -> None:
        with self.lock:
            self.command_log.append({"ts": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z",
                                     "device": device, "command": command, "by": by, "effect": effect})

    def add_patch(self, patch_id: str, path: str, param: str, pattern: str, by: str) -> None:
        with self.lock:
            self.virtual_patches[patch_id] = {"id": patch_id, "path": path, "param": param, "pattern": pattern,
                                              "compiled": re.compile(pattern, re.I), "by": by}

    def state(self) -> dict:
        with self.lock:
            return {
                "blocked_ips": dict(self.blocked_ips), "isolated_hosts": dict(self.isolated_hosts),
                "disabled_users": dict(self.disabled_users),
                "virtual_patches": [{k: v for k, v in p.items() if k != "compiled"} for p in self.virtual_patches.values()],
                "waf_mode": dict(self.waf_mode), "command_log": list(self.command_log)[-200:],
            }

    def reset(self) -> None:
        with self.lock:
            self.blocked_ips.clear(); self.isolated_hosts.clear(); self.disabled_users.clear()
            self.virtual_patches.clear(); self.waf_mode.clear(); self.command_log.clear(); self.hits.clear()


# ------------------------------------------------------------------ app base
class LabApp:
    name = "app"
    asset_host = "host"       # hostname of the asset in the registry
    server_host = "host"      # the server it runs on (for host isolation and log source)
    asset_ip = "10.20.10.1"
    brand = "Lab"
    log_requests = True       # management planes switch this off

    def __init__(self, runtime, port: int) -> None:
        self.runtime, self.port = runtime, port
        self.perimeter: Perimeter = runtime.perimeter
        self.server: ThreadingHTTPServer | None = None

    def dispatch(self, req: Req) -> Resp:      # overridden by each app
        return Resp(404, b"not found", "text/plain")

    @property
    def origin(self) -> str:
        return f"http://{self.runtime.settings.lab_host}:{self.port}"

    def start(self) -> None:
        app = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            server_version = "nginx"
            sys_version = ""

            def log_message(self, *args) -> None:
                pass

            def _serve(self) -> None:
                url = urlparse(self.path)
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length) if length else b""
                headers = {k.lower(): v for k, v in self.headers.items()}
                ctype = headers.get("content-type", "")
                form, payload = {}, None
                if body and "json" in ctype:
                    try:
                        payload = json.loads(body.decode("utf-8", "replace"))
                    except ValueError:
                        payload = None
                elif body:
                    form = dict(parse_qsl(body.decode("utf-8", "replace"), keep_blank_values=True))
                jar = SimpleCookie()
                try:
                    jar.load(headers.get("cookie", ""))
                except Exception:
                    pass
                src = headers.get("x-lab-source-ip")
                req = Req(self.command, url.path, url.query, dict(parse_qsl(url.query, keep_blank_values=True)),
                          form, payload, headers, {k: m.value for k, m in jar.items()}, body,
                          src or app.asset_ip, bool(src), headers.get("x-exercise-run-id"), headers.get("x-attack-stage"))
                resp = app.perimeter.check(app, req) if req.external else None
                if resp is None:
                    try:
                        resp = app.dispatch(req)
                    except Exception as exc:      # a lab app must never take the platform down
                        resp = Resp(500, f"Internal Server Error: {type(exc).__name__}".encode(), "text/plain")
                if app.log_requests:
                    try:
                        app.perimeter.log(app, req, resp)
                    except Exception:
                        pass
                self.send_response(resp.status)
                self.send_header("Content-Type", resp.ctype)
                self.send_header("Content-Length", str(len(resp.body)))
                for name, value in resp.headers:
                    self.send_header(name, value)
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(resp.body)

            do_GET = do_POST = do_PUT = do_DELETE = do_OPTIONS = do_HEAD = _serve

        class Server(ThreadingHTTPServer):
            daemon_threads = True
            allow_reuse_address = True
            request_queue_size = 128

            def handle_error(self, request, client_address) -> None:
                pass

        self.server = Server((self.runtime.settings.lab_bind, self.port), Handler)
        threading.Thread(target=self.server.serve_forever, name=f"lab-{self.name}", daemon=True).start()

    def stop(self) -> None:
        if self.server:
            self.server.shutdown()
            self.server.server_close()
            self.server = None

"""Out-of-band (OOB) callback listener (M04-02).

Some vulnerabilities give no visible answer: blind SSRF, or script that runs
in someone else's browser. The proof is a phone call home. Each test gets a
random one-time token; if a request carrying that token reaches this
listener, the target (or a browser on its behalf) really made it.

The listener also hosts small attacker pages (for the CORS proof), exactly as
a real attacker would host them on their own server.
"""
from __future__ import annotations

import json
import secrets
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qsl, urlsplit


class OOBListener:
    def __init__(self, bind: str, port: int, public_host: str) -> None:
        self.bind, self.port, self.public_host = bind, port, public_host
        self.hits: dict[str, list[dict]] = {}
        self.pages: dict[str, str] = {}
        self.lock = threading.Lock()
        self.server: ThreadingHTTPServer | None = None

    @property
    def base(self) -> str:
        return f"http://{self.public_host}:{self.port}"

    def new_token(self) -> str:
        return secrets.token_hex(8)

    def url(self, token: str) -> str:
        return f"{self.base}/x/{token}"

    def host_page(self, html: str) -> str:
        page_id = secrets.token_hex(6)
        self.pages[page_id] = html
        return f"{self.base}/p/{page_id}"

    def wait(self, token: str, timeout: float = 6.0) -> list[dict]:
        deadline = time.time() + timeout
        while time.time() < deadline:
            with self.lock:
                if self.hits.get(token):
                    return list(self.hits[token])
            time.sleep(0.05)
        return []

    def seen(self, token: str) -> list[dict]:
        with self.lock:
            return list(self.hits.get(token, []))

    def start(self) -> None:
        listener = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args) -> None:
                pass

            def _any(self) -> None:
                url = urlsplit(self.path)
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length) if length else b""
                parts = url.path.strip("/").split("/")
                payload, ctype = b"ok", "text/plain"
                if len(parts) >= 2 and parts[0] == "p" and parts[1] in listener.pages:
                    payload, ctype = listener.pages[parts[1]].encode(), "text/html; charset=utf-8"
                elif len(parts) >= 2 and parts[0] == "x":
                    hit = {"token": parts[1], "method": self.command, "path": url.path,
                           "query": dict(parse_qsl(url.query)), "body": body[:4000].decode("utf-8", "replace"),
                           "user_agent": self.headers.get("User-Agent", ""), "origin": self.headers.get("Origin", ""),
                           "referer": self.headers.get("Referer", ""), "remote": self.client_address[0],
                           "received": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
                    with listener.lock:
                        listener.hits.setdefault(parts[1], []).append(hit)
                    payload = f"mobius-oob:{parts[1]}".encode()      # echoed so a non-blind SSRF can be recognised
                self.send_response(200)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(payload)))
                self.send_header("Access-Control-Allow-Origin", "*")
                self.send_header("Access-Control-Allow-Headers", "*")
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(payload)

            do_GET = do_POST = do_OPTIONS = do_HEAD = do_PUT = _any

        class Server(ThreadingHTTPServer):
            daemon_threads = True
            allow_reuse_address = True

            def handle_error(self, request, client_address) -> None:
                pass

        self.server = Server((self.bind, self.port), Handler)
        threading.Thread(target=self.server.serve_forever, name="red-oob", daemon=True).start()

    def stop(self) -> None:
        if self.server:
            self.server.shutdown()
            self.server.server_close()
            self.server = None

    def summary(self) -> dict:
        with self.lock:
            return {"base": self.base, "tokens_with_hits": len(self.hits),
                    "total_hits": sum(len(v) for v in self.hits.values())}


def describe_hit(hit: dict) -> str:
    extra = f" query={json.dumps(hit['query'])}" if hit["query"] else ""
    agent = hit["user_agent"][:60]
    return f"{hit['method']} {hit['path']}{extra} from {hit['remote']} at {hit['received']} (User-Agent: {agent})"

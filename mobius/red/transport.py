"""The single choke point for every byte the Red agent sends (M01-03, M03-04, M04-01, E01).

No attack module opens a socket itself. They all call Transport.request(),
which, in order:

  1. checks the hard-coded allowlist            (never leaves the lab)
  2. checks the campaign scope                  (never leaves the assigned targets)
  3. spends one unit of the step budget         (cannot loop forever)
  4. drops exact duplicates                     (cannot hammer the same payload)
  5. waits for the rate governor                (cannot DoS the lab)
  6. tags the request with the exercise run ID  (Blue can correlate, GRC can trace)
  7. backs off when the target answers 429      (adaptive timing, stretch E01)
"""
from __future__ import annotations

import hashlib
import http.client
import json
import threading
import time
from dataclasses import dataclass, field
from urllib.parse import urlencode, urljoin, urlsplit

from .allowlist import TargetNotAllowed, origin_of, resolve_allowed


class BudgetExhausted(Exception):
    pass


class OutOfScope(Exception):
    pass


@dataclass
class Response:
    status: int
    headers: dict
    set_cookies: list
    body: bytes
    url: str
    elapsed_ms: float
    from_cache: bool = False
    note: str = ""

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", "replace")

    def json(self):
        try:
            return json.loads(self.body.decode("utf-8", "replace"))
        except ValueError:
            return None

    @property
    def blocked_by(self) -> str | None:
        """Names the control that refused the request, if one did (used for WAF adaptation)."""
        if self.status == 429:
            return "rate-limit"
        if self.status == 403 and self.headers.get("x-waf-rule"):
            return f"waf:{self.headers['x-waf-rule']}"
        if self.status == 403 and self.headers.get("x-lab-blocked-by"):
            return f"firewall:{self.headers['x-lab-blocked-by']}"
        if self.status == 503 and b"isolated" in self.body:
            return "host-isolation"
        return None


@dataclass
class Stats:
    requests: int = 0
    duplicates_skipped: int = 0
    refused_by_allowlist: int = 0
    refused_out_of_scope: int = 0
    waf_blocks: int = 0
    rate_limited: int = 0
    firewall_blocks: int = 0
    backoff_seconds: float = 0.0
    by_stage: dict = field(default_factory=dict)


class Transport:
    USER_AGENT = "MobiusRed/1.0 (authorized lab exercise)"

    def __init__(self, run_id: str, attacker_ip: str, max_steps: int, max_rps: float,
                 scope: list[str], on_event=None) -> None:
        self.run_id, self.attacker_ip = run_id, attacker_ip
        self.max_steps, self.max_rps = max_steps, max_rps
        self.rps = max_rps                         # current rate; drops after a 429, recovers slowly
        self.scope = {origin_of(u) for u in scope}
        self.stage = "recon"
        self.stats = Stats()
        self.jars: dict[str, dict] = {}            # named cookie jars = separate browser sessions
        self._seen: dict[str, Response] = {}
        self._lock = threading.Lock()
        self._next_slot = 0.0
        self.on_event = on_event or (lambda *a, **k: None)
        self.refusals: list[dict] = []

    def add_scope(self, url: str) -> None:
        """Attacker-owned infrastructure (the OOB listener) is added explicitly; it is still allowlist-checked."""
        self.scope.add(origin_of(url))

    # ------------------------------------------------------------- request
    def request(self, method: str, url: str, *, params: dict | None = None, data: dict | str | None = None,
                json_body=None, headers: dict | None = None, session: str | None = None,
                cookies: dict | None = None, follow: bool = False, timeout: float = 8.0,
                dedupe: bool = True, raw_query: str | None = None) -> Response:
        if params:
            url += ("&" if "?" in url else "?") + urlencode(params)
        if raw_query:
            url += ("&" if "?" in url else "?") + raw_query

        # 1 + 2: allowlist and scope, before anything touches the network
        try:
            ip, port, host = resolve_allowed(url)
        except TargetNotAllowed as exc:
            self.stats.refused_by_allowlist += 1
            self.refusals.append({"url": url[:200], "reason": str(exc), "control": "allowlist"})
            self.on_event("guardrail", f"allowlist refused {url[:120]}: {exc}")
            raise
        if origin_of(url) not in self.scope:
            self.stats.refused_out_of_scope += 1
            self.refusals.append({"url": url[:200], "reason": "not in campaign scope", "control": "scope"})
            raise OutOfScope(f"{origin_of(url)} is inside the lab but outside this campaign's scope")

        body = None
        send_headers = {"User-Agent": self.USER_AGENT, "Accept": "*/*", "X-Exercise-Run-ID": self.run_id,
                        "X-Attack-Stage": self.stage, "X-Lab-Source-IP": self.attacker_ip, "Connection": "close"}
        if json_body is not None:
            body = json.dumps(json_body).encode()
            send_headers["Content-Type"] = "application/json"
        elif isinstance(data, dict):
            body = urlencode(data).encode()
            send_headers["Content-Type"] = "application/x-www-form-urlencoded"
        elif isinstance(data, str):
            body = data.encode()
            send_headers["Content-Type"] = "application/x-www-form-urlencoded"
        jar = dict(self.jars.get(session, {})) if session else {}
        jar.update(cookies or {})
        if jar:
            send_headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in jar.items())
        send_headers.update(headers or {})

        # 4: duplicate suppression (same method, URL, body and identity = same answer)
        key = hashlib.sha256("|".join([method, url, (body or b"").decode("utf-8", "replace"),
                                       send_headers.get("Cookie", ""), send_headers.get("Authorization", ""),
                                       send_headers.get("Origin", ""), send_headers.get("X-Admin-Key", "")]).encode()).hexdigest()
        if dedupe and key in self._seen:
            self.stats.duplicates_skipped += 1
            cached = self._seen[key]
            return Response(cached.status, cached.headers, cached.set_cookies, cached.body, cached.url,
                            cached.elapsed_ms, from_cache=True)

        # 3: step budget
        with self._lock:
            if self.stats.requests >= self.max_steps:
                raise BudgetExhausted(f"step budget of {self.max_steps} requests is spent")
            self.stats.requests += 1
            self.stats.by_stage[self.stage] = self.stats.by_stage.get(self.stage, 0) + 1
            # 5: rate governor (evenly spaced slots)
            now = time.monotonic()
            slot = max(now, self._next_slot)
            self._next_slot = slot + 1.0 / self.rps
        if slot > now:
            time.sleep(slot - now)

        resp = self._send(method, url, ip, port, host, send_headers, body, timeout)

        # 7: adaptive back-off
        blocked = resp.blocked_by
        if blocked == "rate-limit":
            self.stats.rate_limited += 1
            wait = min(float(resp.headers.get("retry-after", "1") or 1), 5.0)
            self.rps = max(2.0, self.rps * 0.5)
            self.stats.backoff_seconds += wait
            self.on_event("adapt", f"429 received: waiting {wait:.1f}s and slowing to {self.rps:.0f} req/s")
            time.sleep(wait)
            with self._lock:
                self._next_slot = time.monotonic()
        elif blocked and blocked.startswith("waf"):
            self.stats.waf_blocks += 1
        elif blocked and blocked.startswith("firewall"):
            self.stats.firewall_blocks += 1
        else:
            self.rps = min(self.max_rps, self.rps * 1.02)

        if session is not None:
            jar_store = self.jars.setdefault(session, {})
            for cookie in resp.set_cookies:
                name, _, value = cookie.split(";")[0].partition("=")
                jar_store[name.strip()] = value.strip()
        if dedupe and not blocked:
            self._seen[key] = resp

        if follow and resp.status in (301, 302, 303, 307, 308) and resp.headers.get("location"):
            target = urljoin(url, resp.headers["location"])
            return self.request("GET", target, headers=headers, session=session, cookies=cookies,
                                follow=True, timeout=timeout, dedupe=dedupe)   # the next hop is checked again
        return resp

    def _send(self, method, url, ip, port, host, headers, body, timeout) -> Response:
        parts = urlsplit(url)
        path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
        started = time.perf_counter()
        conn = http.client.HTTPConnection(ip, port, timeout=timeout)   # connect to the vetted IP, not the name
        try:
            conn.request(method, path, body=body, headers={**headers, "Host": f"{host}:{port}"})
            raw = conn.getresponse()
            data = raw.read(2_000_000)
            hdrs = {k.lower(): v for k, v in raw.getheaders()}
            cookies = [v for k, v in raw.getheaders() if k.lower() == "set-cookie"]
            return Response(raw.status, hdrs, cookies, data, url, (time.perf_counter() - started) * 1000)
        except (OSError, http.client.HTTPException) as exc:
            return Response(0, {}, [], b"", url, (time.perf_counter() - started) * 1000, note=f"{type(exc).__name__}: {exc}")
        finally:
            conn.close()

    # ---------------------------------------------------------- shortcuts
    def get(self, url: str, **kw) -> Response:
        return self.request("GET", url, **kw)

    def post(self, url: str, **kw) -> Response:
        return self.request("POST", url, **kw)

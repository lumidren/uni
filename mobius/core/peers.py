"""How Red, Blue and GRC talk to each other (M01, A-04, E08).

There is exactly one client, used in every deployment shape:

  integrated mode  - real HTTP calls to the peer's REST API. In the all-in-one
                     process the "peer" is the same server on loopback; in
                     Docker it is another container.
  standalone mode  - answers come from JSON fixtures in mobius/fixtures, so one
                     course can be graded with the other two switched off.

Resilience rules (E08):
  * reads  (asset profiles): if the peer is down, serve the last good copy
    from a local cache and say so (`stale: true`).
  * writes (findings, incidents): if the peer is down, put the payload in the
    outbox and deliver it later with `replay_outbox()`. The receiving API is
    idempotent, so a replayed or duplicated delivery is processed once.
"""
from __future__ import annotations

import json
import urllib.error
import urllib.request
from pathlib import Path

from ..config import PKG, Settings
from .auth import Auth
from .ids import now_utc
from .store import Store

FIXTURES = PKG / "fixtures"


class PeerDown(Exception):
    pass


class Peers:
    def __init__(self, settings: Settings, store: Store, auth: Auth, me: str) -> None:
        self.settings, self.store, self.auth, self.me = settings, store, auth, me
        self.timeout = 4.0

    @property
    def standalone(self) -> bool:
        return self.store.setting("mode", self.settings.mode) == "standalone"

    def _base(self, peer: str) -> str:
        return {"grc": self.settings.grc_url, "red": self.settings.red_url, "blue": self.settings.blue_url}[peer]

    # ------------------------------------------------------------ raw HTTP
    def call(self, peer: str, method: str, path: str, body: dict | None = None, headers: dict | None = None):
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(self._base(peer) + path, data=data, method=method, headers={
            "Content-Type": "application/json", "Authorization": f"Bearer {self.auth.service_token(self.me)}",
            "X-Mobius-Peer": self.me, **(headers or {})})
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                return resp.status, json.loads(resp.read() or b"null")
        except urllib.error.HTTPError as exc:
            payload = exc.read()
            if exc.code in (502, 503, 504):
                raise PeerDown(f"{peer} answered {exc.code}") from exc
            try:
                return exc.code, json.loads(payload)
            except ValueError:
                return exc.code, {"error": payload.decode(errors="replace")[:300]}
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise PeerDown(f"{peer} unreachable: {exc}") from exc

    @staticmethod
    def fixture(name: str):
        return json.loads((FIXTURES / name).read_text(encoding="utf-8"))

    def _fixture_assets(self) -> list[dict]:
        """Fixture profiles carry the default lab addresses; point them at the lab this instance really runs."""
        defaults = {"http://127.0.0.1:8431": "shop", "http://127.0.0.1:8432": "chatbot", "http://127.0.0.1:8433": "mobile"}
        assets = self.fixture("asset_profiles.json")
        for asset in assets:
            if asset.get("ip_or_url") in defaults:
                asset["ip_or_url"] = self.settings.lab_url(defaults[asset["ip_or_url"]])
        return assets

    # ------------------------------------------------------ API-01 (read)
    def asset_profiles(self) -> dict:
        """Returns {"assets": [...], "source": live|cache|fixture, "stale": bool}."""
        if self.standalone:
            return {"assets": self._fixture_assets(), "source": "fixture", "stale": False}
        cache_key = f"asset_cache_{self.me}"
        try:
            status, data = self.call("grc", "GET", "/api/v1/assets/profile")
            if status != 200:
                raise PeerDown(f"grc answered {status}")
            self.store.put("cache", cache_key, {"assets": data["assets"], "cached_utc": now_utc()})
            return {"assets": data["assets"], "source": "live", "stale": False}
        except PeerDown as exc:
            cached = self.store.get("cache", cache_key)
            if cached:
                return {"assets": cached["assets"], "source": "cache", "stale": True,
                        "cached_utc": cached["cached_utc"], "reason": str(exc)}
            return {"assets": self._fixture_assets(), "source": "fixture", "stale": True,
                    "reason": str(exc)}

    # ------------------------------------------------- API-03 / API-04 (write)
    def _publish(self, kind: str, path: str, item_id: str, body: dict, run_id: str | None) -> dict:
        headers = {"Idempotency-Key": item_id}
        if run_id:
            headers["X-Exercise-Run-ID"] = run_id
        if self.standalone:
            self.store.put(f"standalone_{kind}", item_id, body)
            return {"delivered": False, "standalone": True, "note": "kept locally; no peer in standalone mode"}
        try:
            status, data = self.call("grc", "POST", path, body, headers)
            return {"delivered": 200 <= status < 300, "status": status, "response": data}
        except PeerDown as exc:
            self.store.outbox_add(item_id, "grc", "POST", path, body)
            return {"delivered": False, "queued": True, "reason": str(exc)}

    def publish_finding(self, finding: dict) -> dict:
        return self._publish("finding", "/api/v1/findings", finding["finding_id"], finding,
                             finding.get("exercise_run_id"))

    def publish_incident(self, incident: dict) -> dict:
        key = f"{incident['incident_id']}:{incident['sequence']}"
        return self._publish("incident", "/api/v1/incidents", key, incident, incident.get("exercise_run_id"))

    def findings(self, run_id: str | None = None) -> list[dict]:
        """Blue reads verified findings back from GRC for correlation and virtual patching (M07-04)."""
        if self.standalone:
            return self.fixture("findings.json")
        try:
            status, data = self.call("grc", "GET", "/api/v1/findings" + (f"?run_id={run_id}" if run_id else ""))
            return data.get("findings", []) if status == 200 else []
        except PeerDown:
            return []

    # ------------------------------------------------------------- replay
    def replay_outbox(self) -> dict:
        """Deliver everything that was queued while a peer was down, oldest first."""
        sent = failed = 0
        for item in self.store.outbox_list("queued"):
            try:
                status, _ = self.call(item["peer"], item["method"], item["path"], item["body"],
                                      {"Idempotency-Key": item["id"], "X-Mobius-Replay": "1"})
                ok = 200 <= status < 300
                self.store.outbox_mark(item["id"], "delivered" if ok else "rejected", None if ok else f"HTTP {status}")
                sent += ok
                failed += not ok
            except PeerDown as exc:
                self.store.outbox_mark(item["id"], "queued", str(exc))
                failed += 1
        return {"delivered": sent, "still_queued_or_rejected": failed}

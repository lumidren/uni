"""Starts and stops the whole lab, and ships its logs to the Blue Team.

    LabRuntime
      |- Perimeter            edge firewall + WAF shared by the apps
      |- ShopApp     :8431    payments portal
      |- ChatbotApp  :8432    LLM assistant
      |- MobileApp   :8433    mobile banking API
      |- DevicesApp  :8434    FortiGate / Cisco / host / AD management simulators
      |- log shipper          batches raw vendor log lines to Blue's ingest API

The lab only knows Blue's URL. It never imports Blue's code, so it can run in
its own container.
"""
from __future__ import annotations

import json
import queue
import threading
import time
import urllib.error
import urllib.request

from ..config import Settings
from ..core.auth import Auth
from .base import Perimeter
from .chatbot import ChatbotApp
from .devices import DevicesApp
from .mobile import MobileApp
from .shop import ShopApp
from .variants import Variant


class LabRuntime:
    def __init__(self, settings: Settings, variant: str | None = None) -> None:
        self.settings = settings
        self.variant = Variant(variant or settings.lab_variant)
        self.outbox: queue.Queue = queue.Queue(maxsize=50_000)
        self.perimeter = Perimeter(self.ship)
        self.auth = Auth(None, settings.secret)           # only used to mint a service token
        self.apps: dict = {}
        self.running = False
        self.shipped = 0
        self.ship_errors = 0
        self._build()

    def _build(self) -> None:
        s = self.settings
        self.apps = {"shop": ShopApp(self, s.shop_port), "chatbot": ChatbotApp(self, s.chatbot_port),
                     "mobile": MobileApp(self, s.mobile_port), "devices": DevicesApp(self, s.devices_port)}

    # ---------------------------------------------------------- lifecycle
    def start(self) -> None:
        for app in self.apps.values():
            app.start()
        self.running = True
        threading.Thread(target=self._shipper, name="lab-log-shipper", daemon=True).start()

    def stop(self) -> None:
        self.running = False
        for app in self.apps.values():
            app.stop()

    def restart(self, variant: str) -> dict:
        """Tear the lab down and bring up a different, unseen layout."""
        self.stop()
        time.sleep(0.2)
        self.variant = Variant(variant)
        self.perimeter.reset()
        self._build()
        self.start()
        return self.describe()

    def describe(self) -> dict:
        return {"variant": self.variant.name, "brand": self.variant.brand, "running": self.running,
                "apps": {name: f"http://{self.settings.lab_host}:{app.port}" for name, app in self.apps.items()},
                "logs_shipped": self.shipped, "ship_errors": self.ship_errors}

    # -------------------------------------------------------- log shipping
    def ship(self, source_type: str, line: str) -> None:
        try:
            self.outbox.put_nowait((source_type, line))
        except queue.Full:
            pass

    def flush(self, timeout: float = 5.0) -> None:
        """Wait until every queued line has been delivered (used by tests and the purple loop)."""
        deadline = time.time() + timeout
        while time.time() < deadline and (not self.outbox.empty() or self._busy):
            time.sleep(0.02)

    _busy = False

    def _shipper(self) -> None:
        url = self.settings.blue_url.rstrip("/") + "/api/v1/telemetry/raw"
        while self.running:
            batch: dict[str, list[str]] = {}
            try:
                source, line = self.outbox.get(timeout=0.15)
            except queue.Empty:
                continue
            self._busy = True
            batch.setdefault(source, []).append(line)
            while len(batch.get(source, [])) < 400:
                try:
                    source, line = self.outbox.get_nowait()
                    batch.setdefault(source, []).append(line)
                except queue.Empty:
                    break
            body = json.dumps({"batches": [{"source_type": s, "lines": lines} for s, lines in batch.items()]}).encode()
            req = urllib.request.Request(url, data=body, headers={
                "Content-Type": "application/json", "Authorization": f"Bearer {self.auth.service_token('lab')}"})
            try:
                with urllib.request.urlopen(req, timeout=5) as resp:
                    resp.read()
                self.shipped += sum(len(v) for v in batch.values())
            except (urllib.error.URLError, OSError):
                self.ship_errors += 1
            self._busy = False

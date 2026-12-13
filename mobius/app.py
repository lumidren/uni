"""The application object: builds the core once and hands it to every engine.

    App
     |- settings, store, audit, auth, ai (router), peers
     |- jobs      background work with a live log (campaigns, loops)
     |- chaos     fault switches used by the resilience tests (E08)
     |- latency   per-service response times for the FinOps page (E05)
     |- grc / red / blue / purple engines (attached by build_app)
"""
from __future__ import annotations

import json
import threading
import time
import traceback
from collections import defaultdict, deque

from .config import PKG, Settings
from .core.audit import AuditLog
from .core.auth import Auth
from .core.ids import new_id, now_utc, stable_id
from .core.llm import AIRouter
from .core.peers import Peers
from .core.store import Store

TRACE_STAGES = ["asset", "red_exercise", "finding", "telemetry", "alert", "soar", "incident", "risk", "aar"]


class Job:
    def __init__(self, kind: str, meta: dict) -> None:
        self.id = new_id()
        self.kind, self.meta = kind, meta
        self.status = "running"
        self.started_utc, self.ended_utc = now_utc(), None
        self.lines: list[dict] = []
        self.result = None
        self.error = None

    def log(self, message: str, level: str = "info", **data) -> None:
        self.lines.append({"ts_utc": now_utc(), "level": level, "message": message, **data})

    def view(self, since: int = 0) -> dict:
        return {"id": self.id, "kind": self.kind, "meta": self.meta, "status": self.status,
                "started_utc": self.started_utc, "ended_utc": self.ended_utc,
                "log": self.lines[since:], "log_total": len(self.lines), "result": self.result, "error": self.error}


class Jobs:
    def __init__(self) -> None:
        self.jobs: dict[str, Job] = {}

    def start(self, kind: str, fn, **meta) -> Job:
        job = Job(kind, meta)
        self.jobs[job.id] = job

        def run() -> None:
            try:
                job.result = fn(job)
                job.status = "done"
            except Exception as exc:
                traceback.print_exc()
                job.error, job.status = f"{type(exc).__name__}: {exc}", "failed"
                job.log(job.error, "error")
            finally:
                job.ended_utc = now_utc()

        threading.Thread(target=run, name=f"job-{kind}", daemon=True).start()
        return job

    def run_sync(self, kind: str, fn, **meta) -> Job:
        """Same as start() but waits. Used by tests and the CLI."""
        job = self.start(kind, fn, **meta)
        while job.status == "running":
            time.sleep(0.02)
        return job

    def get(self, job_id: str) -> Job | None:
        return self.jobs.get(job_id)

    def latest(self, kind: str) -> Job | None:
        matches = [j for j in self.jobs.values() if j.kind == kind]
        return matches[-1] if matches else None


class Chaos:
    """Fault switches. Each one is off unless a test or the chaos panel turns it on."""

    def __init__(self) -> None:
        self.outage_until: dict[str, float] = {}     # service -> epoch seconds
        self.latency_ms: dict[str, int] = {}

    def set_outage(self, service: str, seconds: float) -> None:
        self.outage_until[service] = time.time() + seconds

    def clear(self) -> None:
        self.outage_until.clear()
        self.latency_ms.clear()

    def is_down(self, service: str) -> bool:
        return self.outage_until.get(service, 0) > time.time()

    def before_request(self, service: str, is_peer_call: bool) -> None:
        from .api.server import ApiError
        delay = self.latency_ms.get(service)
        if delay:
            time.sleep(delay / 1000)
        # An outage hits machine-to-machine calls: the UI stays up so you can watch the recovery.
        if is_peer_call and self.is_down(service):
            raise ApiError(503, f"{service} is unavailable (simulated outage)")

    def state(self) -> dict:
        now = time.time()
        return {"outages": {s: round(t - now, 1) for s, t in self.outage_until.items() if t > now},
                "latency_ms": dict(self.latency_ms)}


class Latency:
    def __init__(self) -> None:
        self.samples: dict[str, deque] = defaultdict(lambda: deque(maxlen=500))
        self.errors: dict[str, int] = defaultdict(int)

    def record(self, service: str, ms: float, status: int) -> None:
        self.samples[service].append(ms)
        if status >= 500:
            self.errors[service] += 1

    def summary(self) -> list[dict]:
        out = []
        for service, values in sorted(self.samples.items()):
            ordered = sorted(values)
            pick = lambda p: round(ordered[min(len(ordered) - 1, int(len(ordered) * p))], 2)
            out.append({"service": service, "requests": len(ordered), "p50_ms": pick(0.50), "p95_ms": pick(0.95),
                        "max_ms": round(ordered[-1], 2), "server_errors": self.errors[service]})
        return out


class App:
    def __init__(self, settings: Settings | None = None, store: Store | None = None) -> None:
        self.settings = settings or Settings()
        self.store = store or Store(self.settings.db_path)
        self.audit = AuditLog(self.store)
        self.auth = Auth(self.store, self.settings.secret, self.settings.session_hours)
        self.ai = AIRouter(self.settings, self.store)
        self.jobs = Jobs()
        self.chaos = Chaos()
        self.latency = Latency()
        self.started_utc = now_utc()
        self.lab = None            # LabRuntime when the lab runs in this process
        self.servers: list = []
        # one Peers client per subsystem identity
        self.peers = {name: Peers(self.settings, self.store, self.auth, name) for name in ("red", "blue", "grc")}

    # ---------------------------------------------------------- company data
    @property
    def company(self) -> dict:
        return json.loads((PKG / "data" / "company.json").read_text(encoding="utf-8"))

    def asset(self, asset_id: str) -> dict | None:
        return self.store.get("asset", asset_id)

    def asset_by_host(self, hostname: str) -> dict | None:
        found = self.store.list("asset", hostname=hostname)
        return found[0] if found else None

    def assets(self) -> list[dict]:
        return self.store.list("asset")

    # ------------------------------------------------- E07 trace timeline
    def trace(self, run_id: str | None, stage: str, title: str, *, asset_id: str | None = None,
              ref: str | None = None, detail: dict | None = None, actor: str = "system",
              ts_utc: str | None = None) -> dict:
        assert stage in TRACE_STAGES, stage
        entry = {"trace_id": new_id(), "run_id": run_id, "stage": stage, "title": title, "asset_id": asset_id,
                 "ref": ref, "detail": detail or {}, "actor": actor, "ts_utc": ts_utc or now_utc()}
        self.store.put("trace", entry["trace_id"], entry)
        return entry

    def timeline(self, run_id: str) -> list[dict]:
        return sorted(self.store.list("trace", run_id=run_id), key=lambda t: (t["ts_utc"], TRACE_STAGES.index(t["stage"])))

    # ----------------------------------------------------------------- seed
    def seed(self, force: bool = False) -> dict:
        """Load the synthetic organisation and demo users. Safe to call again."""
        if self.store.setting("seeded") and not force:
            return {"seeded": False}
        data = self.company
        ids = {a["hostname"]: stable_id("asset:" + a["hostname"]) for a in data["assets"]}
        for a in data["assets"]:
            lab_app = a.get("lab_app")
            asset = {
                "asset_id": ids[a["hostname"]], "hostname": a["hostname"], "display_name": a["display_name"],
                "asset_type": a["asset_type"], "ip": a["ip"],
                "ip_or_url": self.settings.lab_url(lab_app) if lab_app else a["ip"],
                "lab_app": lab_app, "vendor": a.get("vendor"),
                "criticality_tier": a["criticality_tier"], "business_owner": a["business_owner"],
                "business_service": a["business_service"], "applicable_standards": a["applicable_standards"],
                "data_classes": a["data_classes"], "depends_on": [ids[h] for h in a["depends_on"]],
                "mtd_minutes": a["mtd_minutes"], "rto_minutes": a["rto_minutes"], "wrt_minutes": a["wrt_minutes"],
                "rpo_minutes": a["rpo_minutes"], "protected_infrastructure": a.get("protected_infrastructure", False),
                "in_red_scope": a.get("in_red_scope", False), "asset_value_usd": a["asset_value_usd"],
                "revenue_per_hour_usd": a["revenue_per_hour_usd"], "synthetic": True, "updated_utc": now_utc(),
            }
            self.store.put("asset", asset["asset_id"], asset)
        for person in data["identities"]:
            self.store.put("identity", person["username"], {**person, "synthetic": True, "disabled": False})
        users = json.loads((PKG / "data" / "demo_users.json").read_text(encoding="utf-8"))["users"]
        for u in users:
            if not self.store.exists("user", u["username"]):
                self.auth.create_user(u["username"], u["display_name"], u["role"], u["password"])
        self.store.set_setting("seeded", True)
        self.audit.record("system", "service", "seed.load", "company.json",
                          {"assets": len(data["assets"]), "identities": len(data["identities"]), "users": len(users)})
        return {"seeded": True, "assets": len(data["assets"])}

    def shutdown(self) -> None:
        for server in self.servers:
            server.shutdown()
            server.server_close()
        if self.lab:
            self.lab.stop()

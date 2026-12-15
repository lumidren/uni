"""End-to-end smoke test against a RUNNING Mobius deployment (used by CI after `docker compose up`).

    python tools/smoke.py                      all-in-one container on http://127.0.0.1:8418
    python tools/smoke.py --split              the default docker-compose.yml: GRC :8419, Red :8420, Blue :8421, lab
    docker compose run --rm purple             the same exercise from inside the compose network
    python tools/smoke.py --standalone         three independent containers answering from fixtures

The split run proves the Gate 2 requirement: API-01 -> API-03 -> API-04 between separate
containers with no schema errors, using only the public REST contracts.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
import urllib.error
import urllib.request


class Api:
    def __init__(self, base: str) -> None:
        self.base, self.token = base.rstrip("/") + "/api/v1", None

    def call(self, method: str, path: str, body=None):
        headers = {"Content-Type": "application/json"}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        req = urllib.request.Request(self.base + path, method=method, headers=headers,
                                     data=json.dumps(body).encode() if body is not None else None)
        try:
            with urllib.request.urlopen(req, timeout=60) as resp:
                return resp.status, json.loads(resp.read() or b"null")
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read() or b"{}")

    def wait(self, seconds: int = 120) -> None:
        deadline = time.time() + seconds
        while time.time() < deadline:
            try:
                if self.call("GET", "/health")[0] == 200:
                    return
            except (urllib.error.URLError, OSError):
                pass
            time.sleep(2)
        raise SystemExit(f"FAIL: {self.base} did not become healthy")

    def login(self, persona: str) -> "Api":
        status, body = self.call("POST", "/auth/demo-login", {"username": persona})
        if status != 200:
            raise SystemExit(f"FAIL: could not sign in as {persona}: {body}")
        self.token = body["token"]
        return self

    def job(self, job_id: str, seconds: int = 400) -> dict:
        deadline = time.time() + seconds
        while time.time() < deadline:
            job = self.call("GET", f"/jobs/{job_id}")[1]
            if job["status"] != "running":
                return job
            time.sleep(2)
        raise SystemExit("FAIL: job did not finish in time")


def check(name: str, ok: bool, detail="") -> None:
    print(f"  {'PASS' if ok else 'FAIL'}  {name}  {detail}")
    if not ok:
        raise SystemExit(1)


def all_in_one(base: str) -> None:
    api = Api(base)
    api.wait()
    api.login("ciso")
    status, out = api.call("POST", "/purple/loop", {"hostname": "pay-portal"})
    check("closed loop accepted", status == 202, out.get("run_id", ""))
    job = api.job(out["job_id"])
    check("closed loop finished", job["status"] == "done", job.get("error") or "")
    s = job["result"]
    check("Red proved findings", s["red"]["verified"] >= 10, f"{s['red']['verified']} verified, {s['red']['chains']} chains")
    check("Blue raised incidents", s["blue"]["incidents"] >= 3, str(s["blue"]["kpis"]["by_status"]))
    check("attacker blocked after containment", "blocked" in s["blue"]["attacker_after_containment"], s["blue"]["attacker_after_containment"])
    check("virtual patches validated", s["blue"]["patches_validated"] >= 3, str(s["blue"]["patches_validated"]))
    g = s["grc"]["mean_residual"]
    check("residual risk rose on proof and fell on response", g[1] > g[0] and g[2] < g[1], str(g))
    timeline = api.call("GET", f"/purple/timeline?run_id={s['run_id']}")[1]
    check("one trace covers every stage", all(st["count"] for st in timeline["stages"]), timeline["chain"])
    api.login("admin")
    chaos = api.call("POST", "/purple/chaos")[1]
    check("chaos suite", chaos["all_passed"], f"{chaos['passed']}/{chaos['total']}")


def split(grc_url: str, red_url: str, blue_url: str) -> None:
    grc, red, blue = Api(grc_url), Api(red_url), Api(blue_url)
    for api in (grc, red, blue):
        api.wait()
    grc.login("ciso"), red.login("red.operator"), blue.login("soc.analyst")
    assets = red.call("GET", "/red/targets")[1]
    check("API-01: Red received asset profiles from the GRC container", assets["source"] == "live" and len(assets["ranking"]) >= 3, assets["source"])
    target = next(a for a in assets["ranking"] if a["hostname"] == "pay-portal")
    check("GRC published the lab target's address", target["ip_or_url"].startswith("http"), target["ip_or_url"])
    status, out = red.call("POST", "/red/campaigns", {"asset_ids": [target["asset_id"]]})
    check("Red campaign started", status == 202, out.get("run_id", ""))
    job = red.job(out["job_id"])
    check("Red campaign finished", job["status"] == "done", job.get("error") or "")
    run = red.call("GET", f"/red/campaigns/{out['run_id']}")[1]
    check("Red proved findings in the lab container", run["gate"]["verified"] >= 8, f"{run['gate']['verified']} verified, {run['gate']['discarded']} discarded")
    stored = grc.call("GET", f"/findings?run_id={out['run_id']}")[1]
    check("API-03: every finding reached the GRC container", stored["count"] == run["gate"]["verified"] == run["delivered"], f"{stored['count']} stored")
    risks = grc.call("GET", "/grc/risks")[1]
    check("GRC raised inherent risk", risks["posture"]["elevated_by_red"] >= 1, f"{risks['posture']['elevated_by_red']} risk(s) elevated")
    incident = None
    for _ in range(30):
        found = [i for i in blue.call("GET", f"/blue/incidents?run_id={out['run_id']}")[1]["incidents"] if i["technique"] == "T1190"]
        if found:
            incident = found[0]
            break
        time.sleep(2)
    check("Blue detected the tagged attack from the lab's logs", incident is not None, incident["title"] if incident else "")
    if incident["containment_status"] == "pending_approval":
        status, body = blue.call("POST", f"/blue/incidents/{incident['incident_id']}/approval", {"approve": True, "note": "split-mode smoke test"})
        check("human approval executed containment through the lab's device API", status == 200 and body["containment"] == "contained", str(body))
    patches = blue.call("POST", "/blue/virtual-patch", {"run_id": out["run_id"]})[1]
    check("virtual patches validated by PoC replay", patches["validated"] >= 3, f"{patches['validated']} validated, {patches['not_patchable']} not patchable")
    blue.call("POST", f"/blue/incidents/{incident['incident_id']}/resolve", {"note": "smoke test"})
    in_grc = grc.call("GET", f"/incidents?run_id={out['run_id']}")[1]
    check("API-04: the incident with KPIs reached the GRC container", in_grc["count"] >= 1 and in_grc["incidents"][0]["kpi"]["mttd_sec"] is not None)
    posture = grc.call("GET", "/grc/posture")[1]["posture"]
    check("GRC recalculated residual risk from Blue's outcome", posture["reduced_by_blue"] >= 1, f"{posture['reduced_by_blue']} risk(s) reduced")
    aars = grc.call("GET", "/grc/aars")[1]["aars"]
    check("after-action review drafted", len(aars) >= 1)


def standalone(grc_url: str, red_url: str, blue_url: str) -> None:
    grc, red, blue = Api(grc_url), Api(red_url), Api(blue_url)
    for api in (grc, red, blue):
        api.wait()
        check(f"{api.base} runs in standalone mode", api.call("GET", "/health")[1]["mode"] == "standalone")
    grc.login("ciso"), red.login("red.operator"), blue.login("soc.analyst")
    posture = grc.call("GET", "/grc/risks")[1]["posture"]
    check("GRC alone: fixture findings and incidents moved the risk register",
          posture["elevated_by_red"] >= 1 and posture["reduced_by_blue"] >= 1, f"{posture['elevated_by_red']} up, {posture['reduced_by_blue']} down")
    targets = red.call("GET", "/red/targets")[1]
    check("Red alone: targets ranked from the fixture", targets["source"] == "fixture" and len(targets["ranking"]) == 3)
    target = next(a for a in targets["ranking"] if a["hostname"] == "mobile-api")
    out = red.call("POST", "/red/campaigns", {"asset_ids": [target["asset_id"]]})[1]
    job = red.job(out["job_id"])
    run = red.call("GET", f"/red/campaigns/{out['run_id']}")[1]
    check("Red alone: a campaign proves findings against its own lab", job["status"] == "done" and run["gate"]["verified"] >= 5,
          f"{run['gate']['verified']} verified")
    check("Blue alone: simulator accepted", blue.call("POST", "/blue/simulate", {"scenario": "kerberoasting"})[0] == 200)
    incident = blue.call("GET", "/blue/incidents")[1]["incidents"][0]
    check("Blue alone: detected and contained on its own lab devices", incident["containment_status"] == "auto_contained", incident["title"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--split", action="store_true")
    parser.add_argument("--standalone", action="store_true")
    parser.add_argument("--base", default="http://127.0.0.1:8418")
    parser.add_argument("--grc", default="http://127.0.0.1:8419")
    parser.add_argument("--red", default="http://127.0.0.1:8420")
    parser.add_argument("--blue", default="http://127.0.0.1:8421")
    args = parser.parse_args()
    if args.split:
        split(args.grc, args.red, args.blue)
    elif args.standalone:
        standalone(args.grc, args.red, args.blue)
    else:
        all_in_one(args.base)
    print("\nALL SMOKE CHECKS PASSED")
    sys.exit(0)

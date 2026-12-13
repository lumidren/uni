"""The four cross-course APIs (M01-02 .. M01-05). This file IS the integration contract.

    API-01  GET  /api/v1/assets/profile   GRC -> Red, Blue   asset criticality and BIA values
    API-02  X-Exercise-Run-ID / X-Attack-Stage headers       ground-truth correlation tags
    API-03  POST /api/v1/findings         Red -> GRC         verified findings (JSON or SARIF 2.1.0)
    API-04  POST /api/v1/incidents        Blue -> GRC        incidents, XAI, KPIs, containment

Data-integrity rules enforced here (E08):
  * a payload that breaks the schema is rejected with HTTP 422 and the exact reasons
  * the same finding or incident delivered twice is processed once (idempotent)
  * the same id with DIFFERENT content is refused with HTTP 409
  * incident updates may arrive out of order; they are merged by sequence number
    and by event time, never by arrival time
"""
from __future__ import annotations

import hashlib
import json

from ..core.contracts import sarif_to_findings, validate_finding, validate_incident, validate_sarif
from ..core.ids import now_utc
from .server import ApiError, Ctx, Router

PROFILE_FIELDS = ("asset_id", "hostname", "display_name", "ip_or_url", "ip", "asset_type", "criticality_tier",
                  "mtd_minutes", "rto_minutes", "wrt_minutes", "rpo_minutes", "applicable_standards", "business_owner",
                  "business_service", "data_classes", "depends_on", "protected_infrastructure", "in_red_scope",
                  "synthetic", "updated_utc")


def _digest(doc: dict) -> str:
    stable = {k: v for k, v in doc.items() if not k.startswith("_")}
    return hashlib.sha256(json.dumps(stable, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def profile_of(asset: dict) -> dict:
    return {k: asset[k] for k in PROFILE_FIELDS if k in asset}


def register(r: Router, app) -> None:
    # ------------------------------------------------------------- API-01
    def assets_profile(ctx: Ctx):
        assets = [profile_of(a) for a in app.assets()]
        wanted = ctx.q("asset_id") or ctx.q("hostname")
        if wanted:
            assets = [a for a in assets if wanted in (a["asset_id"], a["hostname"])]
            if not assets:
                raise ApiError(404, "no such asset")
        return {"schema": "mobius/asset_profile/v1", "generated_utc": now_utc(), "count": len(assets), "assets": assets}

    r.get("/api/v1/assets/profile", assets_profile, "assets.read", "grc")

    # ------------------------------------------------------------- API-03
    def post_findings(ctx: Ctx):
        body = ctx.body
        if not isinstance(body, dict):
            raise ApiError(422, "a JSON object is required", ["body is not a JSON object"])
        if "runs" in body or body.get("version") == "2.1.0":               # SARIF 2.1.0 document
            problems = validate_sarif(body)
            if problems:
                raise ApiError(422, "SARIF document failed validation", problems)
            findings, fmt = sarif_to_findings(body), "sarif-2.1.0"
            if not findings:
                raise ApiError(422, "SARIF results carry no Mobius finding payload", ["results[].properties.mobius_finding missing"])
        elif "findings" in body:
            findings, fmt = body["findings"], "json-batch"
        else:
            findings, fmt = [body], "json"
        results, accepted, duplicates = [], 0, 0
        for i, finding in enumerate(findings):
            problems = validate_finding(finding)
            if not problems and not app.asset(finding["asset_id"]):
                problems = [f"asset_id: {finding['asset_id']} is not in the asset registry"]
            if problems:
                raise ApiError(422, f"finding {i} failed validation: nothing was stored", problems)
        for finding in findings:
            state = app.store.seen_before(f"finding:{finding['finding_id']}", _digest(finding))
            if state == "conflict":
                raise ApiError(409, "a different finding already uses this finding_id", [finding["finding_id"]])
            if state == "duplicate":
                duplicates += 1
                results.append({"finding_id": finding["finding_id"], "status": "duplicate_ignored"})
                continue
            stored = {**{k: v for k, v in finding.items() if not k.startswith("_")}, "received_utc": now_utc(),
                      "received_from": ctx.actor, "format": fmt}
            app.store.put("finding", stored["finding_id"], stored)
            effect = app.grc.on_finding(stored) if getattr(app, "grc", None) else {}
            accepted += 1
            results.append({"finding_id": stored["finding_id"], "status": "accepted", **effect})
        return 201 if accepted else 200, {"accepted": accepted, "duplicates": duplicates, "format": fmt, "results": results}

    r.post("/api/v1/findings", post_findings, "api.peer", "grc", audit=True)

    def get_findings(ctx: Ctx):
        run_id = ctx.q("run_id")
        found = app.store.list("finding", exercise_run_id=run_id) if run_id else app.store.list("finding")
        asset_id = ctx.q("asset_id")
        if asset_id:
            found = [f for f in found if f["asset_id"] == asset_id]
        return {"count": len(found), "findings": sorted(found, key=lambda f: -f["cvss"]["base_score"])}

    r.get("/api/v1/findings", get_findings, "red.view", "grc")

    # ------------------------------------------------------------- API-04
    def post_incidents(ctx: Ctx):
        incident = ctx.body
        problems = validate_incident(incident)
        if not problems and not app.asset(incident["asset_id"]):
            problems = [f"asset_id: {incident['asset_id']} is not in the asset registry"]
        if problems:
            raise ApiError(422, "incident failed validation: nothing was stored", problems)
        key = f"incident:{incident['incident_id']}:{incident['sequence']}"
        state = app.store.seen_before(key, _digest(incident))
        if state == "conflict":
            raise ApiError(409, "a different update already uses this incident_id and sequence", [key])
        if state == "duplicate":
            return 200, {"incident_id": incident["incident_id"], "status": "duplicate_ignored"}
        current = app.store.get("incident", incident["incident_id"])
        late = bool(current and current["sequence"] > incident["sequence"])
        merged = merge_incident(current, incident)
        merged["received_utc"] = now_utc()
        app.store.put("incident", merged["incident_id"], merged)
        effect = app.grc.on_incident(merged) if getattr(app, "grc", None) else {}
        return 201, {"incident_id": merged["incident_id"], "status": "accepted_out_of_order" if late else "accepted",
                     "current_sequence": merged["sequence"], **effect}

    r.post("/api/v1/incidents", post_incidents, "api.peer", "grc", audit=True)

    def get_incidents(ctx: Ctx):
        run_id = ctx.q("run_id")
        found = app.store.list("incident", exercise_run_id=run_id) if run_id else app.store.list("incident")
        return {"count": len(found), "incidents": sorted(found, key=lambda i: i["timeline"]["detected_utc"], reverse=True)}

    r.get("/api/v1/incidents", get_incidents, "grc.view", "grc")


def merge_incident(current: dict | None, update: dict) -> dict:
    """Combine two versions of an incident so that arrival order does not matter.

    The version with the higher sequence supplies the descriptive fields. Timeline
    timestamps are merged field by field (earliest known value wins), so a late
    'detected' update can never erase a 'contained' time that arrived first.
    """
    if current is None:
        return dict(update)
    newer, older = (update, current) if update["sequence"] >= current["sequence"] else (current, update)
    merged = dict(newer)
    timeline = dict(older["timeline"])
    for field, value in newer["timeline"].items():
        if value and (not timeline.get(field) or value < timeline[field]):
            timeline[field] = value
    merged["timeline"] = timeline
    kpi = dict(older["kpi"])
    kpi.update({k: v for k, v in newer["kpi"].items() if v is not None})
    merged["kpi"] = kpi
    if older["containment"]["actions"] and not newer["containment"]["actions"]:
        merged["containment"] = older["containment"]
    return merged

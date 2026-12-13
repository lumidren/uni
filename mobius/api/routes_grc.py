"""Executive CISO and Compliance Portal API (CNC 419)."""
from __future__ import annotations

from ..config import PKG
from ..grc import controls as lib
from ..grc import governance, resilience, risk as isrm
from ..grc.knowledge import OBJECTIVES, SCOPES
from .server import ApiError, Ctx, Router

SAMPLES = PKG / "data" / "samples"


def register(r: Router, app) -> None:
    grc = app.grc

    def guard(fn):
        """Turn the engine's ValueError / KeyError into clean 422 / 404 answers."""
        def wrapped(ctx: Ctx):
            try:
                return fn(ctx)
            except KeyError as exc:
                raise ApiError(404, f"not found: {exc.args[0]}")
            except ValueError as exc:
                raise ApiError(422, str(exc))
        return wrapped

    # ---------------------------------------------------------------- overview
    def overview(ctx: Ctx):
        gaps = grc.gaps()
        conflicts = grc.conflicts()
        return {"organisation": app.company["organisation"], "posture": grc.posture(), "posture_history": grc.posture_history()[-80:],
                "coverage": gaps["by_framework"], "conflicts_pending": sum(c["status"] == "PENDING_LEGAL_REVIEW" for c in conflicts),
                "signoffs_pending": [s for s in grc.signoffs() if s["state"] == "PENDING_CISO_APPROVAL"],
                "clocks": grc.clocks(), "kpi_compliance": grc.kpi_compliance(), "top_risks": grc.register()[:8],
                "drift": grc.drift()}

    def assets(ctx: Ctx):
        return {"assets": sorted(app.assets(), key=lambda a: (a["criticality_tier"], a["hostname"])),
                "identities": app.store.list("identity"), "synthetic": True}

    # --------------------------------------------------------- knowledge / RAG
    def frameworks(ctx: Ctx):
        return {"frameworks": grc.frameworks(), "objectives": {k: {"name": v[0], "description": v[1]} for k, v in OBJECTIVES.items()},
                "scopes": SCOPES}

    def clauses(ctx: Ctx):
        return {"clauses": grc.clauses(ctx.q("framework"))}

    def ask(ctx: Ctx):
        (question,) = ctx.need("question")
        if len(str(question).strip()) < 3:
            raise ApiError(422, "ask a longer question")
        return grc.ask(str(question)[:500])

    def upload(ctx: Ctx):
        name = ctx.header("x-filename", "upload.pdf")
        if not ctx.raw:
            raise ApiError(422, "send the file bytes as the request body")
        if len(ctx.raw) > 15_000_000:
            raise ApiError(413, "file larger than 15 MB")
        return 201, grc.ingest_document(name[:120], ctx.raw, ctx.actor)

    def upload_sample(ctx: Ctx):
        path = SAMPLES / "unseen_regulation_cloud_circular.pdf"
        return 201, grc.ingest_document(path.name, path.read_bytes(), ctx.actor)

    def documents(ctx: Ctx):
        return {"documents": app.store.list("regdoc")}

    # ------------------------------------------------------------------ mapping
    def mapping(ctx: Ctx):
        a, b = ctx.q("a"), ctx.q("b")
        known = {f["key"] for f in grc.frameworks()}
        if a not in known or b not in known or a == b:
            raise ApiError(422, "choose two different frameworks with ?a= and ?b=", sorted(known))
        return {"a": a, "b": b, **grc.map(a, b)}

    def matrix(ctx: Ctx):
        return grc.matrix()

    def conflicts(ctx: Ctx):
        return {"conflicts": grc.conflicts()}

    def conflict_decision(ctx: Ctx):
        option, note = ctx.need("option", "note")
        conflict = next((c for c in grc.conflicts() if c["conflict_id"] == ctx.params["id"]), None)
        if not conflict:
            raise ApiError(404, "no such conflict")
        return grc.request_signoff("conflict_resolution", conflict["conflict_id"],
                                   f"Legal conflict: {conflict['left']['label']} vs {conflict['right']['label']}", ctx.actor,
                                   {"option": str(option)[:300], "note": str(note)[:600], "explanation": conflict["explanation"]})

    def gaps(ctx: Ctx):
        return grc.gaps(ctx.q("framework")) | {"drift": grc.drift()}

    def controls(ctx: Ctx):
        return {"controls": grc.controls()}

    def policies(ctx: Ctx):
        return {"policy_sets": app.store.list("policy_set"), "available_objectives": sorted(OBJECTIVES)}

    def policy_generate(ctx: Ctx):
        (objective,) = ctx.need("objective")
        if objective not in OBJECTIVES:
            raise ApiError(422, "unknown control objective", sorted(OBJECTIVES))
        return grc.policy(objective)

    def registry(ctx: Ctx):
        return {"models": governance.ai_registry(app), "routing": app.ai.routing_table(), "standard": "ISO/IEC 42001:2023, GDPR, Egypt PDPL"}

    def trace(ctx: Ctx):
        objective = ctx.q("objective")
        if objective not in OBJECTIVES:
            raise ApiError(422, "pass ?objective= with a control objective", sorted(OBJECTIVES))
        return grc.traceability(objective)

    # --------------------------------------------------------------------- risk
    def risks(ctx: Ctx):
        return {"method": grc.method(), "methods": {k: v[0] for k, v in isrm.METHODS.items()}, "posture": grc.posture(), "risks": grc.register()}

    def risk(ctx: Ctx):
        found = app.store.get("risk", ctx.params["id"])
        if not found:
            raise ApiError(404, "no such risk")
        return {"risk": found, "all_methods": grc.compare_methods(ctx.params["id"])["methods"],
                "findings": [f for f in app.store.list("finding") if f["finding_id"] in found["finding_ids"]],
                "incidents": [i for i in app.store.list("incident") if i["incident_id"] in found["incident_ids"]],
                "transfer_options": lib.TRANSFER_OPTIONS,
                "safeguards": [s for s in lib.SAFEGUARDS if found["objective"] in s["effects"]]}

    def method(ctx: Ctx):
        (name,) = ctx.need("method")
        return grc.set_method(str(name))

    def posture(ctx: Ctx):
        return {"posture": grc.posture(), "history": grc.posture_history()}

    def threat_model(ctx: Ctx):
        model = isrm.dependency_model(app.assets())
        return {**model, "stride": isrm.stride_model(app.assets(), app.store.list("finding"))}

    def safeguards(ctx: Ctx):
        return {"safeguards": lib.SAFEGUARDS, "transfer_options": lib.TRANSFER_OPTIONS,
                "latest_run": app.store.get("optimiser_run", "latest"),
                "annual_budget_usd": app.company["organisation"]["annual_security_budget_usd"]}

    def optimise(ctx: Ctx):
        (budget,) = ctx.need("budget")
        if not isinstance(budget, (int, float)) or isinstance(budget, bool) or budget < 0 or budget > 50_000_000:
            raise ApiError(422, "budget must be a number of USD between 0 and 50,000,000")
        return grc.optimise(float(budget))

    def treat(ctx: Ctx):
        (strategy,) = ctx.need("strategy")
        return grc.treat(ctx.params["id"], str(strategy), ctx.body, ctx.actor)

    def signoffs(ctx: Ctx):
        return {"signoffs": grc.signoffs()}

    def decide(ctx: Ctx):
        approve, rationale = ctx.need("approve", "rationale")
        return grc.decide_signoff(ctx.params["id"], ctx.user, bool(approve), str(rationale))

    def exception(ctx: Ctx):
        control_id, reason = ctx.need("control_id", "reason")
        if not app.store.exists("control", str(control_id)):
            raise ApiError(404, "no such control")
        if len(str(reason)) < 20:
            raise ApiError(422, "give a reason of at least 20 characters")
        return 201, grc.request_signoff("policy_exception", str(control_id), f"Policy exception for {control_id}", ctx.actor,
                                        {"justification": str(reason)[:600], "expires": ctx.body.get("expires")})

    # --------------------------------------------------------------- resilience
    def bia(ctx: Ctx):
        return grc.bia()

    def bia_validate(ctx: Ctx):
        rto, wrt, mtd, rpo = ctx.need("rto_minutes", "wrt_minutes", "mtd_minutes", "rpo_minutes")
        return resilience.validate_bia(rto, wrt, mtd, rpo, ctx.body.get("backup_interval_minutes"))

    def bia_update(ctx: Ctx):
        result = grc.update_bia(ctx.params["asset_id"], ctx.body if isinstance(ctx.body, dict) else {}, ctx.actor)
        if not result["saved"]:
            raise ApiError(422, "BIA values rejected: RTO + WRT must not exceed MTD", result["errors"])
        return result

    def site(ctx: Ctx):
        asset_id, budget = ctx.need("asset_id", "budget")
        primary = ctx.body.get("primary_site_cost", 400000)
        if not all(isinstance(v, (int, float)) and not isinstance(v, bool) and v >= 0 for v in (budget, primary)):
            raise ApiError(422, "budget and primary_site_cost must be non-negative numbers")
        return grc.site(str(asset_id), float(budget), float(primary))

    def sla_audit(ctx: Ctx):
        (text,) = ctx.need("text")
        asset = app.asset(str(ctx.body.get("asset_id", "")))
        return resilience.audit_sla(str(text)[:60000], asset["rto_minutes"] if asset else None)

    def sla_sample(ctx: Ctx):
        return {"text": (SAMPLES / "vendor_sla_cloudnile.txt").read_text(encoding="utf-8")}

    def csirt(ctx: Ctx):
        return {"roles": resilience.CSIRT_ROLES, "matrix": [{"activity": a, "assignments": row} for a, row in resilience.CSIRT_MATRIX],
                "legend": {"R": "Responsible (does the work)", "A": "Accountable (owns the outcome)", "C": "Consulted", "I": "Informed"},
                "sla_targets_minutes": app.company["sla_targets_minutes"]}

    def clocks(ctx: Ctx):
        return {"clocks": grc.clocks(), "incidents": [{"incident_id": i["incident_id"], "title": i["title"],
                                                      "asset": (app.asset(i["asset_id"]) or {}).get("hostname")} for i in app.store.list("incident")]}

    def clocks_start(ctx: Ctx):
        (incident_id,) = ctx.need("incident_id")
        return grc.start_clocks(str(incident_id), ctx.body.get("aware_utc"), ctx.actor)

    def clock_notified(ctx: Ctx):
        key, evidence = ctx.need("key", "evidence")
        if len(str(evidence)) < 5:
            raise ApiError(422, "record what was sent and to whom")
        return grc.notify_clock(ctx.params["incident_id"], str(key), str(evidence)[:400], ctx.actor)

    def aars(ctx: Ctx):
        return {"aars": sorted(app.store.list("aar"), key=lambda a: a["generated_utc"], reverse=True)}

    def aar_generate(ctx: Ctx):
        (incident_id,) = ctx.need("incident_id")
        return grc.aar(str(incident_id))

    def aar_submit(ctx: Ctx):
        aar = app.store.get("aar", ctx.params["incident_id"])
        if not aar:
            raise ApiError(404, "no such review")
        return grc.request_signoff("aar_signoff", aar["incident_id"], aar["title"], ctx.actor,
                                   {"sla_met": aar["sla_met"], "recommendations": len(aar["recommendations"])})

    V, E, S = "grc.view", "grc.edit", "grc.signoff"
    for method_, path, fn, perm in [
        ("GET", "/api/v1/grc/overview", overview, V), ("GET", "/api/v1/grc/assets", assets, V),
        ("GET", "/api/v1/grc/frameworks", frameworks, V), ("GET", "/api/v1/grc/clauses", clauses, V),
        ("POST", "/api/v1/grc/ask", ask, V), ("POST", "/api/v1/grc/documents", upload, E),
        ("POST", "/api/v1/grc/documents/sample", upload_sample, E), ("GET", "/api/v1/grc/documents", documents, V),
        ("GET", "/api/v1/grc/mapping", mapping, V), ("GET", "/api/v1/grc/mapping/matrix", matrix, V),
        ("GET", "/api/v1/grc/conflicts", conflicts, V), ("POST", "/api/v1/grc/conflicts/{id}/decision", conflict_decision, E),
        ("GET", "/api/v1/grc/gaps", gaps, V), ("GET", "/api/v1/grc/controls", controls, V),
        ("GET", "/api/v1/grc/policies", policies, V), ("POST", "/api/v1/grc/policies", policy_generate, E),
        ("GET", "/api/v1/grc/ai-registry", registry, V), ("GET", "/api/v1/grc/trace", trace, V),
        ("GET", "/api/v1/grc/risks", risks, V), ("GET", "/api/v1/grc/risks/{id}", risk, V),
        ("POST", "/api/v1/grc/risks/method", method, E), ("GET", "/api/v1/grc/posture", posture, V),
        ("GET", "/api/v1/grc/threat-model", threat_model, V), ("GET", "/api/v1/grc/safeguards", safeguards, V),
        ("POST", "/api/v1/grc/optimise", optimise, E), ("POST", "/api/v1/grc/risks/{id}/treatment", treat, E),
        ("GET", "/api/v1/grc/signoffs", signoffs, V), ("POST", "/api/v1/grc/signoffs/{id}/decision", decide, S),
        ("POST", "/api/v1/grc/exceptions", exception, E), ("GET", "/api/v1/grc/bia", bia, V),
        ("POST", "/api/v1/grc/bia/validate", bia_validate, V), ("POST", "/api/v1/grc/bia/{asset_id}", bia_update, E),
        ("POST", "/api/v1/grc/site", site, V), ("POST", "/api/v1/grc/sla/audit", sla_audit, V),
        ("GET", "/api/v1/grc/sla/sample", sla_sample, V), ("GET", "/api/v1/grc/csirt", csirt, V),
        ("GET", "/api/v1/grc/clocks", clocks, V), ("POST", "/api/v1/grc/clocks", clocks_start, E),
        ("POST", "/api/v1/grc/clocks/{incident_id}/notified", clock_notified, E),
        ("GET", "/api/v1/grc/aars", aars, V), ("POST", "/api/v1/grc/aars", aar_generate, E),
        ("POST", "/api/v1/grc/aars/{incident_id}/submit", aar_submit, E),
    ]:
        r.add(method_, path, guard(fn), perm, "grc", audit=(method_ != "GET" and fn not in (ask, bia_validate, site, sla_audit)))

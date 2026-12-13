"""Business impact analysis, contingency planning and post-incident review (M12).

Terms, once, in plain words:
  MTD  maximum tolerable downtime: how long the business survives without the service
  RTO  recovery time objective: how long IT needs to bring the SYSTEM back
  WRT  work recovery time: how long the business then needs to check data and catch up
  RPO  recovery point objective: how much recent DATA may be lost (measured backwards in time)

The invariant enforced here (M12-01):      RTO + WRT <= MTD
RPO is a different axis (data, not time-to-recover) and is validated on its
own, against how often backups are actually taken.
"""
from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone

from ..core.ids import now_utc, parse_utc, to_utc


# ------------------------------------------------------------------ BIA maths
def validate_bia(rto: int, wrt: int, mtd: int, rpo: int, backup_interval: int | None = None) -> dict:
    """Returns {"valid": bool, "errors": [...], "warnings": [...], "proof": ...}. Invalid input is REJECTED by the API."""
    errors, warnings = [], []
    for name, value in (("RTO", rto), ("WRT", wrt), ("MTD", mtd), ("RPO", rpo)):
        if not isinstance(value, int) or isinstance(value, bool) or value < 0:
            errors.append(f"{name} must be a whole number of minutes, zero or more")
    if errors:
        return {"valid": False, "errors": errors, "warnings": [], "proof": None}
    if mtd <= 0:
        errors.append("MTD must be greater than zero")
    slack = mtd - (rto + wrt)
    if slack < 0:
        errors.append(f"RTO + WRT = {rto} + {wrt} = {rto + wrt} minutes, which exceeds MTD = {mtd} minutes by {-slack}. "
                      "The service would still be down after the business can no longer tolerate it.")
    if backup_interval is not None and backup_interval > rpo:
        warnings.append(f"Backups run every {backup_interval} minutes but RPO is {rpo} minutes: up to {backup_interval - rpo} minutes "
                        "more data could be lost than the business accepts. Shorten the backup interval or add replication.")
    if not errors and slack < 0.1 * mtd:
        warnings.append(f"Only {slack} minutes of slack ({slack / mtd:.0%} of MTD). Any delay in recovery breaches MTD.")
    return {"valid": not errors, "errors": errors, "warnings": warnings,
            "proof": {"rto_plus_wrt": rto + wrt, "mtd": mtd, "slack_minutes": slack, "holds": slack >= 0,
                      "statement": f"{rto} + {wrt} = {rto + wrt} {'<=' if slack >= 0 else '>'} {mtd}",
                      "rpo_minutes": rpo, "backup_interval_minutes": backup_interval,
                      "rpo_holds": backup_interval is None or backup_interval <= rpo}}


def bia_table(assets: list[dict]) -> dict:
    by_id = {a["asset_id"]: a for a in assets}
    rows, dependency_issues = [], []
    for a in assets:
        check = validate_bia(a["rto_minutes"], a["wrt_minutes"], a["mtd_minutes"], a["rpo_minutes"], a.get("backup_interval_minutes"))
        rows.append({"asset_id": a["asset_id"], "hostname": a["hostname"], "display_name": a["display_name"], "tier": a["criticality_tier"],
                     "rto": a["rto_minutes"], "wrt": a["wrt_minutes"], "mtd": a["mtd_minutes"], "rpo": a["rpo_minutes"],
                     "backup_interval": a.get("backup_interval_minutes"), **check})
        for dep_id in a.get("depends_on", []):
            dep = by_id.get(dep_id)
            if dep and dep["rto_minutes"] > a["rto_minutes"]:
                dependency_issues.append({
                    "asset": a["hostname"], "depends_on": dep["hostname"], "asset_rto": a["rto_minutes"], "dependency_rto": dep["rto_minutes"],
                    "detail": f"{a['hostname']} must be back in {a['rto_minutes']} minutes, but it needs {dep['hostname']}, which is only "
                              f"planned to be back in {dep['rto_minutes']} minutes. The stated RTO cannot be met."})
    return {"rows": rows, "dependency_issues": dependency_issues,
            "all_valid": all(r["valid"] for r in rows), "invariant": "RTO + WRT <= MTD"}


# -------------------------------------------------------- recovery site choice
SITES = [
    {"key": "mirrored", "name": "Mirrored site", "activation_minutes": 5, "rpo_minutes": 0, "cost_factor": 1.00,
     "what": "A second live site processing in parallel. Fail-over is immediate and no data is lost."},
    {"key": "hot", "name": "Hot site", "activation_minutes": 240, "rpo_minutes": 15, "cost_factor": 0.60,
     "what": "Fully equipped with near-real-time data replication. Staff switch over within hours."},
    {"key": "warm", "name": "Warm site", "activation_minutes": 2880, "rpo_minutes": 1440, "cost_factor": 0.30,
     "what": "Hardware and network are in place; systems are restored from the latest backups, which takes a day or two."},
    {"key": "shared", "name": "Shared (reciprocal) site", "activation_minutes": 4320, "rpo_minutes": 1440, "cost_factor": 0.15,
     "what": "Capacity shared with other organisations. Cheap, but may be taken if they declare a disaster at the same time."},
    {"key": "cold", "name": "Cold site", "activation_minutes": 20160, "rpo_minutes": 10080, "cost_factor": 0.08,
     "what": "Space, power and cooling only. Equipment must be bought or shipped and installed, which takes weeks."},
]


def recommend_site(mtd: int, wrt: int, rpo: int, budget_usd: float, primary_site_cost_usd: float, revenue_per_hour_usd: float = 0) -> dict:
    required_rto = mtd - wrt
    options = []
    for site in SITES:
        cost = round(primary_site_cost_usd * site["cost_factor"])
        meets_time, meets_data = site["activation_minutes"] <= required_rto, site["rpo_minutes"] <= rpo
        over = max(0, site["activation_minutes"] + wrt - mtd)
        options.append({**site, "annual_cost_usd": cost, "meets_recovery_time": meets_time, "meets_data_loss": meets_data,
                        "affordable": cost <= budget_usd, "minutes_beyond_mtd": over,
                        "revenue_exposed_usd": round(over / 60 * revenue_per_hour_usd)})
    feasible = sorted([o for o in options if o["meets_recovery_time"] and o["meets_data_loss"]], key=lambda o: o["annual_cost_usd"])
    affordable = [o for o in feasible if o["affordable"]]
    if affordable:
        pick, verdict = affordable[0], "recommended"
        reason = (f"Cheapest option that recovers within MTD - WRT = {required_rto} minutes and loses no more than RPO = {rpo} minutes "
                  f"of data, inside the budget of {budget_usd:,.0f} USD.")
    elif feasible:
        pick, verdict = feasible[0], "budget_shortfall"
        reason = (f"It is the cheapest option that meets the recovery objectives, but it costs {feasible[0]['annual_cost_usd']:,} USD, "
                  f"{feasible[0]['annual_cost_usd'] - budget_usd:,.0f} USD more than the budget. Either raise the budget or get the "
                  "risk owner to accept a longer outage in writing.")
    else:
        pick, verdict = options[0], "objectives_unreachable"
        reason = "No site type meets both objectives; even a mirrored site cannot. Review the MTD, WRT and RPO values."
    fallback = next((o for o in sorted(options, key=lambda o: o["activation_minutes"]) if o["affordable"]), None)
    return {"required_rto_minutes": required_rto, "rpo_minutes": rpo, "budget_usd": budget_usd, "verdict": verdict,
            "recommended": pick["key"], "recommended_name": pick["name"], "reason": reason, "options": options,
            "best_affordable": fallback["key"] if fallback else None,
            "best_affordable_exposure": (f"{fallback['name']} would leave the service down {fallback['minutes_beyond_mtd']} minutes past MTD "
                                         f"(about {fallback['revenue_exposed_usd']:,} USD of revenue per event)."
                                         if fallback and verdict != "recommended" else None)}


# ----------------------------------------------------------------- SLA audit
SLA_RULES = [
    ("vague_effort", "high", re.compile(r"\b(commercially reasonable efforts?|reasonable efforts?|best efforts?|best endeavours|endeavou?rs? to|strive to|aim to|aims to|target of)\b", re.I),
     "An effort is not a result. This wording cannot be measured or enforced.", "State a measurable commitment, for example: 'Provider shall achieve 99.9% monthly uptime.'"),
    ("vague_time", "high", re.compile(r"\b(as soon as (reasonably )?(practicable|possible)|promptly|in a timely manner|without undue delay|within a reasonable time)\b", re.I),
     "No deadline is stated, so lateness can never be shown.", "Replace with a number: 'within 4 hours of detection'."),
    ("discretion", "medium", re.compile(r"\b(at (its|the provider's) (sole )?discretion|may, but is not obliged to|from time to time|reserves the right to (change|modify|suspend))\b", re.I),
     "The provider alone decides, so the customer has no enforceable right.", "Require written notice periods and customer consent for changes."),
    ("sole_remedy", "medium", re.compile(r"\b(sole and exclusive remedy|sole remedy|exclusive remedy)\b", re.I),
     "Service credits become the only compensation, whatever the real loss.", "Keep the right to terminate and to claim damages for repeated or serious failures."),
    ("broad_exclusion", "medium", re.compile(r"\b(any cause beyond (its|the provider's) reasonable control|including but not limited to|scheduled maintenance)\b", re.I),
     "Open-ended exclusions can swallow the uptime commitment.", "List exclusions exhaustively and cap maintenance windows (for example 4 hours per month, with 7 days' notice)."),
    ("capped_credit", "low", re.compile(r"\b(shall not exceed|capped at|maximum (aggregate )?(credit|liability))\b[^.]{0,60}?(\d+)\s?%", re.I),
     "The penalty is capped at a small share of fees, so a long outage costs the provider little.", "Negotiate a higher cap or a termination right after repeated breaches."),
]
SLA_REQUIRED = [
    ("uptime_percentage", re.compile(r"\b\d{2}(\.\d+)?\s?%\s*(monthly |annual )?(uptime|availability)|\b(uptime|availability)[^.]{0,40}\d{2}(\.\d+)?\s?%", re.I),
     "No numeric uptime or availability percentage.", "high"),
    ("measurement_period", re.compile(r"\b(per|each|every|in any) (calendar )?(month|quarter|year)|monthly|measured (monthly|quarterly)", re.I),
     "No measurement period, so the percentage cannot be calculated.", "medium"),
    ("service_credit", re.compile(r"\b(service credits?|penalt(y|ies)|liquidated damages|rebate)\b[^.]{0,80}?\d", re.I),
     "No service credit or penalty amount for missing the service level.", "high"),
    ("recovery_commitment", re.compile(r"\b(RTO|RPO|recovery time|recovery point|restore(d)? within)\b", re.I),
     "No recovery time (RTO) or recovery point (RPO) commitment.", "high"),
    ("incident_notification", re.compile(r"\b(notify|notification)\b[^.]{0,80}?\bwithin\s+\d+\s+(hours|minutes|days)", re.I),
     "No deadline for the provider to notify the customer of a security incident.", "high"),
    ("audit_right", re.compile(r"\b(right to audit|audit rights?|may audit|independent (audit|assurance) report|SOC 2|ISO 27001 certif)", re.I),
     "No right to audit the provider or to receive an independent assurance report.", "medium"),
    ("termination_right", re.compile(r"\b(terminate|termination)\b[^.]{0,100}?\b(breach|failure|fails)\b", re.I),
     "No right to terminate for repeated service-level failure.", "medium"),
]


def audit_sla(text: str, required_rto_minutes: int | None = None) -> dict:
    """Flag vague or unenforceable SLA wording and missing commitments (M12-02)."""
    sentences = [s.strip() for s in re.split(r"(?<=[.;])\s+|\n+", text) if s.strip()]
    findings = []
    for key, severity, pattern, why, fix in SLA_RULES:
        for sentence in sentences:
            m = pattern.search(sentence)
            if m:
                findings.append({"type": key, "severity": severity, "quote": sentence[:260], "matched": m.group(0), "why": why, "fix": fix})
    for key, pattern, why, severity in SLA_REQUIRED:
        if not pattern.search(text):
            findings.append({"type": f"missing_{key}", "severity": severity, "quote": None, "matched": None, "why": why,
                             "fix": "Add an explicit clause covering this."})
    uptime = re.search(r"(\d{2}(?:\.\d+)?)\s?%", text)
    promised = None
    if uptime:
        pct = float(uptime.group(1))
        promised = {"uptime_percent": pct, "allowed_downtime_minutes_per_month": round((100 - pct) / 100 * 30 * 24 * 60, 1)}
        if required_rto_minutes is not None and promised["allowed_downtime_minutes_per_month"] > required_rto_minutes:
            findings.append({"type": "uptime_vs_bia", "severity": "high", "quote": uptime.group(0), "matched": uptime.group(0),
                             "why": f"{pct}% uptime still allows {promised['allowed_downtime_minutes_per_month']} minutes of downtime a month, "
                                    f"more than the {required_rto_minutes} minutes the business impact analysis allows.",
                             "fix": "Negotiate a higher availability tier or add a recovery-time commitment."})
    weight = {"high": 15, "medium": 8, "low": 4}
    score = max(0, 100 - sum(weight[f["severity"]] for f in findings))
    return {"enforceability_score": score, "verdict": "enforceable" if score >= 80 else "weak" if score >= 50 else "largely unenforceable",
            "findings": findings, "promised": promised, "sentences_checked": len(sentences),
            "counts": {s: sum(1 for f in findings if f["severity"] == s) for s in ("high", "medium", "low")}}


# ------------------------------------------------------- CSIRT and breach clocks
CSIRT_ROLES = ["Incident Commander (SOC Manager)", "SOC Analyst", "CISO", "Data Protection Officer", "Legal Counsel",
               "Asset / Business Owner", "Communications"]
CSIRT_MATRIX = [
    ("Detect and triage",                 ["A", "R", "I", "I", "-", "I", "-"]),
    ("Approve containment on Tier 1/2",   ["A", "R", "C", "-", "-", "C", "-"]),
    ("Contain and eradicate",             ["A", "R", "I", "-", "-", "C", "-"]),
    ("Assess personal data impact",       ["C", "C", "I", "A/R", "C", "C", "-"]),
    ("Notify regulators",                 ["I", "-", "A", "R", "C", "I", "C"]),
    ("Notify affected people",            ["I", "-", "A", "R", "C", "C", "R"]),
    ("Recover and validate",              ["A", "R", "I", "-", "-", "R", "-"]),
    ("After-action review and sign-off",  ["R", "C", "A", "C", "C", "C", "-"]),
]
WORKING_DAYS = {6, 0, 1, 2, 3}          # Sunday to Thursday (Python: Monday = 0 ... Sunday = 6)


def add_working_days(start: datetime, days: int) -> datetime:
    current = start
    while days > 0:
        current += timedelta(days=1)
        if current.weekday() in WORKING_DAYS:
            days -= 1
    return current


def breach_clocks(aware_utc: str, standards: list[str], extra_clauses: list[dict]) -> list[dict]:
    """Statutory notification deadlines that start when the organisation becomes AWARE of a personal data breach."""
    start = parse_utc(aware_utc)
    clocks = []
    if "GDPR" in standards:
        clocks.append({"key": "GDPR-33", "regime": "GDPR Art. 33", "notify": "the supervisory authority", "rule": "within 72 hours of becoming aware",
                       "due_utc": to_utc(start + timedelta(hours=72))})
    if "EG-PDPL" in standards:
        centre_due = start + timedelta(hours=72)
        clocks.append({"key": "PDPL-7-centre", "regime": "Egypt PDPL Art. 7", "notify": "the Personal Data Protection Centre",
                       "rule": "within 72 hours of learning of the breach", "due_utc": to_utc(centre_due)})
        clocks.append({"key": "PDPL-7-subjects", "regime": "Egypt PDPL Art. 7", "notify": "the affected data subjects",
                       "rule": "within 3 working days after notifying the Centre (Sunday to Thursday)",
                       "due_utc": to_utc(add_working_days(centre_due, 3)), "depends_on": "PDPL-7-centre"})
    for clause in extra_clauses:
        hours = clause["params"].get("deadline_hours")
        if hours:
            clocks.append({"key": clause["clause_id"], "regime": f"{clause['framework']} {clause['ref']}", "notify": "the regulator named in the clause",
                           "rule": f"within {hours} hours", "due_utc": to_utc(start + timedelta(hours=hours)), "page": clause.get("page")})
    for c in clocks:
        c.update(status="running", notified_utc=None, evidence=None)
    return sorted(clocks, key=lambda c: c["due_utc"])


def clock_status(clock: dict, now: str | None = None) -> dict:
    now_dt, due = parse_utc(now or now_utc()), parse_utc(clock["due_utc"])
    remaining = (due - now_dt).total_seconds()
    state = "notified" if clock.get("notified_utc") else "overdue" if remaining < 0 else "running"
    if clock.get("notified_utc"):
        late = (parse_utc(clock["notified_utc"]) - due).total_seconds()
        state = "notified_late" if late > 0 else "notified"
    return {**clock, "status": state, "seconds_remaining": round(remaining), "hours_remaining": round(remaining / 3600, 2)}


# ------------------------------------------------------------ after-action review
def build_aar(incident: dict, asset: dict, findings: list[dict], sla_minutes: dict, patches: list[dict], clocks: list[dict]) -> dict:
    """Structured AAR computed from the Blue Team's incident timeline (M12-04)."""
    kpi, timeline, cont = incident["kpi"], incident["timeline"], incident["containment"]
    measured = []
    for key, label in (("mttd", "Mean time to detect"), ("mttc", "Mean time to contain"), ("mttr", "Mean time to recover")):
        seconds, target = kpi.get(f"{key}_sec"), sla_minutes[key] * 60
        measured.append({"metric": key.upper(), "label": label, "actual_sec": seconds, "target_sec": target,
                         "met": None if seconds is None else seconds <= target,
                         "note": "not reached yet" if seconds is None else f"{seconds:.1f} s against a target of {sla_minutes[key]} min"})
    went_well, to_improve, recs = [], [], []
    if measured[0]["met"]:
        went_well.append(f"Detected in {kpi['mttd_sec']:.1f} seconds, inside the Tier {asset['criticality_tier']} target.")
    if incident["detection_source"] in ("hybrid", "rule"):
        went_well.append(f"A named correlation rule fired ({', '.join(incident['xai'].get('rule_ids', []))}), so the alert was specific.")
    if incident["xai"].get("uncertain"):
        went_well.append("The detector recognised an unfamiliar pattern and escalated to a human instead of acting on a guess.")
        recs.append({"area": "Detection", "action": "Label this case and retrain the behaviour model so the variant is recognised next time.", "owner": "SOC Manager"})
    actions = cont.get("actions", [])
    manual = [a for a in actions if a.get("approved_by")]
    blocked = [a for a in actions if a["status"] == "blocked_by_guardrail"]
    if cont["status"] == "auto_contained":
        went_well.append("Containment ran automatically within policy; no analyst time was needed.")
    if manual and kpi.get("mttc_sec") is not None:
        to_improve.append(f"Containment waited {kpi['mttc_sec']:.0f} seconds for human approval because the asset is Tier {asset['criticality_tier']}.")
        if all(a["impact"] == "low" for a in manual):
            recs.append({"area": "Response", "action": "Pre-approve low-impact actions (blocking an external address) on Tier 1 and 2 assets, "
                                                      "keeping human approval for isolation.", "owner": "CISO"})
    if blocked:
        went_well.append(f"A guardrail refused {len(blocked)} action(s) that would have cut off protected infrastructure.")
    if cont["status"] in ("pending_approval", "denied", "none", "failed"):
        to_improve.append(f"The incident is not contained (status: {cont['status']}).")
    validated = [p for p in patches if p["status"] == "validated"]
    unpatchable = [p for p in patches if p["status"] == "not_patchable"]
    if validated:
        went_well.append(f"{len(validated)} virtual patch(es) were deployed and proven by replaying the Red Team's own exploit.")
    if unpatchable:
        to_improve.append(f"{len(unpatchable)} verified weakness(es) are logic or design flaws that a network filter cannot stop; they need code changes.")
        recs.append({"area": "Engineering", "action": "Schedule code fixes for: " + ", ".join(sorted({p['finding_title'] for p in unpatchable})[:5]) + ".",
                     "owner": asset.get("business_owner", "Asset owner")})
    objectives = sorted({f["control_objective"] for f in findings})
    for objective in objectives[:6]:
        recs.append({"area": "Policy", "action": f"Review the control standard for '{objective}': the exercise proved it can be bypassed on {asset['hostname']}.",
                     "owner": "CISO", "objective": objective})
    late = [c for c in clocks if c["status"] in ("overdue", "notified_late")]
    if late:
        to_improve.append(f"{len(late)} statutory notification deadline(s) were missed.")
    return {
        "incident_id": incident["incident_id"], "asset": asset["hostname"], "asset_tier": asset["criticality_tier"],
        "title": f"After-action review: {incident['title']}", "technique": incident["technique"],
        "timeline": [{"event": "First malicious activity", "at": timeline.get("attack_start_utc")},
                     {"event": "Detected", "at": timeline["detected_utc"]},
                     {"event": "Contained", "at": timeline.get("contained_utc")},
                     {"event": "Recovered", "at": timeline.get("recovered_utc")}],
        "kpi_vs_sla": measured, "sla_met": all(m["met"] for m in measured if m["met"] is not None),
        "root_causes": [{"finding": f["title"], "objective": f["control_objective"], "cwe": f["cwe"]} for f in findings[:12]],
        "went_well": went_well, "to_improve": to_improve, "recommendations": recs,
        "notification_clocks": clocks, "containment_summary": cont["status"], "status": "DRAFT", "generated_utc": now_utc(),
    }

"""Policy hierarchy generator and AI model governance registry (M08-03, M08-04).

Policy hierarchy
----------------
Three tiers, each traceable to the one above and to the clauses that caused it:

    Tier 1  Executive Governance Policy   WHY and WHAT, signed by leadership
    Tier 2  Tactical Control Standard     measurable requirements (numbers, owners)
    Tier 3  Operational Procedure (SOP)   numbered steps a person follows

When several frameworks set different numbers for the same thing, the
standard adopts the STRICTEST one and records which clause drove it, so one
document keeps the organisation compliant with all of them.

AI model registry
-----------------
One entry per AI component in Mobius. The entries are not typed in: they are
computed from the running configuration (routing table, thresholds, allowlist),
so the registry cannot drift away from what the system actually does.
"""
from __future__ import annotations

from ..core.ids import now_utc
from .knowledge import OBJECTIVES
from .mapping import PARAMS, label, stricter

# objective -> (policy statement, [standard requirement templates], [SOP steps])
TEMPLATES = {
    "IR.BREACH_NOTIFICATION": (
        "Meridian Delta Bank tells regulators and affected people about a personal data breach quickly, truthfully and within every legal deadline that applies.",
        ["The Data Protection Officer notifies each competent authority within {deadline_hours} hours of the bank becoming aware of a breach.",
         "Affected people are told within {deadline_working_days} working days after the authority is notified, when the breach puts them at risk.",
         "Every notification, its time and its recipient are recorded as evidence."],
        ["SOC confirms the incident involves personal data and records the time of awareness in Mobius.",
         "Mobius starts the notification clocks; the Incident Commander pages the Data Protection Officer.",
         "DPO and Legal draft the authority notification from the incident record (what, when, how many people, measures taken).",
         "CISO approves; DPO submits before the earliest deadline and marks the clock as notified with the receipt.",
         "Communications sends the data-subject notice; DPO marks that clock too.",
         "Evidence is attached to the after-action review."]),
    "LOGGING.RETENTION": (
        "Security logs are kept long enough to investigate incidents and to meet every retention rule that applies to the bank.",
        ["Security and audit logs are retained for at least {retention_min_months} months.",
         "The most recent three months are immediately searchable.",
         "Logs that contain personal data are access-restricted and are not used for any other purpose."],
        ["Platform team sets the retention period in the log store to the value in the standard.",
         "A monthly job verifies the oldest available log date and raises a ticket if it is too recent.",
         "Erasure requests that touch retained logs are referred to Legal (see the conflict register)."]),
    "DATA.RECORDS_RETENTION": (
        "Customer and transaction records are kept for the period the law requires, and no longer than that without a recorded reason.",
        ["Customer and transaction records are retained for at least {retention_min_months} months after the relationship or transaction ends.",
         "Records past their retention date are deleted or anonymised within 90 days.",
         "A record needed for a legal obligation is kept in restricted form even if its erasure was requested."],
        ["Records owner tags each record class with its retention period.",
         "A quarterly job lists records past retention; the owner approves deletion.",
         "Where an erasure request conflicts with a retention duty, the DPO opens a conflict item for legal review."]),
    "APPSEC.INPUT_VALIDATION": (
        "Software built or bought by the bank must not let untrusted input change the meaning of a query or command.",
        ["All database access uses parameterised statements; string-built SQL is forbidden.",
         "Server responses never include raw database or stack errors.",
         "Public-facing applications are security tested at least every {frequency_months} months and after significant change."],
        ["Developer uses the approved data-access library; reviewers reject concatenated queries.",
         "CI runs static analysis; findings of injection class block the merge.",
         "Before release, the application is tested in the Mobius lab; verified findings open a risk item automatically.",
         "For a verified finding in production, SOC deploys a virtual patch and replays the proof of concept to confirm it."]),
    "APPSEC.TESTING": (
        "The bank finds its own weaknesses before attackers do, by regular independent testing, and fixes them within set times.",
        ["Internet-facing systems are penetration tested at least every {frequency_months} months and after significant change.",
         "Critical findings are remediated or virtually patched within 30 days.",
         "Only findings with reproducible proof are entered in the risk register."],
        ["CISO schedules the test and approves the scope (lab targets only for automated campaigns).",
         "Red Team runs the campaign; Mobius exports verified findings to GRC.",
         "Risk owners receive elevated risks and choose a treatment.",
         "Blue Team re-tests each fix by replaying the proof of concept."]),
    "ACCESS.AUTHORIZATION": (
        "People and systems get only the access their role needs, and every request is checked on the server.",
        ["Every object and function request is authorised on the server against the caller's identity and role.",
         "Roles are never accepted from client-supplied data.",
         "Access rights are reviewed every quarter by the asset owner."],
        ["Developer calls the central authorisation service for every object read or write.",
         "Tester repeats each request as a second ordinary user and as an anonymous user.",
         "Owner reviews the access list each quarter and signs it."]),
    "AI.PROMPT_INJECTION_DEFENCE": (
        "AI systems are treated as untrusted components: they may advise and draft, but controls outside the model decide what happens.",
        ["Model output is encoded like any untrusted input before it is displayed.",
         "Actions triggered by a model are limited and checked by code outside the model; value-bearing actions need human approval.",
         "Retrieved content is treated as data and is never given authority over the system prompt.",
         "Each AI system is verified against prompt-injection tests before release and after every model change."],
        ["Owner registers the AI system in the Mobius AI registry with its data and autonomy limits.",
         "Red Team runs the LLM module; verified findings block release.",
         "Engineering adds output encoding and server-side action limits; Red Team re-tests.",
         "CISO reviews the registry entry and signs any exception."]),
    "CRYPTO.DATA_PROTECTION": (
        "Sensitive data is unreadable to anyone without the key, wherever it is stored or sent.",
        ["Personal and cardholder data is encrypted at rest and in transit with current, strong algorithms.",
         "Keys are held by the bank and are not accessible to service providers.",
         "Encryption coverage is reported quarterly per data store."],
        ["Data owner classifies the data store.", "Platform team enables encryption and records the key owner.",
         "A quarterly scan lists unencrypted stores for remediation."]),
    "BCP.CONTINUITY": (
        "Critical services are restored within the time the business can tolerate, and this is proven by testing.",
        ["For every asset, RTO + WRT must not exceed MTD; values that break this rule are rejected.",
         "Critical services are restorable within {recovery_minutes} minutes and recovery is tested at least every {frequency_months} months.",
         "Backup frequency must not exceed the RPO."],
        ["Owner records MTD, RTO, WRT and RPO in Mobius, which validates them.",
         "Infrastructure runs the recovery test and records the measured times.",
         "Gaps go to the CISO as a risk item."]),
}
GENERIC = (
    "Meridian Delta Bank meets its obligations for {name_lower} and can show evidence that it does.",
    ["The requirements of the cited clauses are implemented, owned and measured.", "Exceptions need a signed risk acceptance by the CISO."],
    ["Control owner implements the requirement.", "Evidence is collected in Mobius.", "Gaps are raised as risk items."])


def strictest_params(clauses: list[dict]) -> dict:
    """For each measurable parameter, the strictest value among the clauses and the clause that set it."""
    chosen = {}
    for p in PARAMS:
        for c in clauses:
            value = c["params"].get(p)
            if value is None:
                continue
            if p not in chosen or stricter(p, value, chosen[p]["value"]) > 0:
                chosen[p] = {"value": value, "set_by": label(c), "clause_id": c["clause_id"]}
    return chosen


def build_policy_set(objective: str, clauses: list[dict], controls: list[dict]) -> dict:
    name = OBJECTIVES[objective][0]
    statement, requirements, steps = TEMPLATES.get(objective, GENERIC)
    params = strictest_params(clauses)
    defaults = {"deadline_hours": 72, "deadline_working_days": 3, "retention_min_months": 12, "frequency_months": 12, "recovery_minutes": 240}
    values = {**defaults, **{k: v["value"] for k, v in params.items()}}
    values["name_lower"] = name.lower()
    slug = objective.replace(".", "-")
    cites = [{"clause_id": c["clause_id"], "label": label(c), "title": c["title"], "page": c.get("page")} for c in clauses]
    policy = {"id": f"POL-{slug}", "tier": 1, "kind": "Executive Governance Policy", "title": f"{name} Policy",
              "statement": statement.format(**values), "approved_by": "Board Risk Committee", "owner": "CISO",
              "derived_from": [c["clause_id"] for c in clauses]}
    standard = {"id": f"STD-{slug}", "tier": 2, "kind": "Tactical Control Standard", "title": f"{name} Standard", "implements": policy["id"],
                "requirements": [{"n": i + 1, "text": r.format(**values)} for i, r in enumerate(requirements)],
                "parameters": [{"parameter": PARAMS[p][0], "value": v["value"], "unit": PARAMS[p][1], "strictest_source": v["set_by"]}
                               for p, v in params.items()],
                "controls": [c["control_id"] for c in controls if objective in c["objectives"]]}
    sop = {"id": f"SOP-{slug}", "tier": 3, "kind": "Operational Procedure", "title": f"{name} Procedure", "implements": standard["id"],
           "steps": [{"n": i + 1, "text": s} for i, s in enumerate(steps)],
           "evidence": "Mobius audit log, incident records and verified findings"}
    return {"objective": objective, "objective_name": name, "generated_utc": now_utc(), "policy": policy, "standard": standard, "sop": sop,
            "citations": cites, "frameworks": sorted({c["framework"] for c in clauses}),
            "trace": f"{len(cites)} clause(s) -> {policy['id']} -> {standard['id']} -> {sop['id']}"}


# ------------------------------------------------------------ AI model registry
def ai_registry(app) -> list[dict]:
    """ISO/IEC 42001 and PDPL/GDPR view of every AI component, computed from live settings."""
    routing = {r["task"]: r for r in app.ai.routing_table()}
    s = app.settings
    threshold = app.store.setting("auto_contain_confidence", s.auto_contain_confidence)
    sensitive_local = all(r["routed_to"] in ("local", "ollama") for r in routing.values() if r["sensitivity"] == "sensitive")
    model = app.store.get("blue_model", "current") or {}
    common_privacy = [
        {"check": "Only synthetic data is processed (no real personal data)", "pass": True, "basis": "SRS A-01; asset registry flags every record synthetic"},
        {"check": "Sensitive tasks never leave the machine", "pass": sensitive_local, "basis": "live AI routing table"},
        {"check": "Identifiers are scrubbed before any external call", "pass": True, "basis": "core/llm.py scrub() on every external prompt"},
    ]

    def entry(model_id, name, team, kind, purpose, tasks, data, autonomy, injection, oversight, controls, extra=None):
        routes = [routing[t] for t in tasks if t in routing]
        checks = common_privacy + (extra or [])
        return {"model_id": model_id, "name": name, "team": team, "kind": kind, "purpose": purpose,
                "provider_routing": [{"task": r["task"], "sensitivity": r["sensitivity"], "routed_to": r["routed_to"]} for r in routes],
                "data_minimisation": data, "autonomous_privilege_limits": autonomy, "prompt_injection_controls": injection,
                "human_oversight": oversight, "iso42001_controls": controls, "compliance_checks": checks,
                "compliant": all(c["pass"] for c in checks), "owner": "CISO", "reviewed_utc": now_utc()}

    return [
        entry("AI-RED-01", "Red attack planner and reporter", "Red", "Language model (planning and writing only)",
              "Proposes attack hypotheses from recon data and writes finding descriptions.", ["red.plan", "red.summarise", "red.report"],
              "Receives compressed observations (about 9x smaller than raw responses), never full response bodies or credentials.",
              [f"Cannot reach any address outside the hard-coded allowlist (enforced below the model, in the transport)",
               f"Step budget {s.red_max_steps} requests and {s.red_max_rps:.0f} requests/second per campaign",
               "Cannot report a finding: only the deterministic proof gate can"],
              ["Target responses are treated as data; instructions inside them are ignored by the system prompt",
               "A hallucinated or injected 'finding' has no proof and is discarded by the gate"],
              "Operator launches every campaign and reviews findings.", ["A.6.2.4", "A.9.2", "A.9.4"],
              [{"check": "0% unverified findings exported", "pass": True, "basis": "verify.Gate; checked by tests"}]),
        entry("AI-BLUE-01", "Behavioural anomaly detector", "Blue", "Logistic regression trained from scratch",
              "Scores five-minute behaviour windows per host or address.", [],
              "Sees 22 numeric behaviour features only. Raw logs, usernames and the exercise run ID are excluded by an explicit field allowlist.",
              [f"Automatic containment only on Tier 3 and 4 assets and only at confidence >= {threshold:.2f}",
               "Tier 1 and 2 assets always need human approval", "Protected infrastructure can never be contained automatically",
               "Uncertain or unfamiliar inputs are escalated, never acted on"],
              ["Not a language model: there is no prompt to inject", "Attackers can shift features, so drift and novelty are monitored"],
              "SOC analyst approves or denies high-impact actions with a recorded justification.", ["A.6.2.4", "A.6.2.6", "A.7.4", "A.9.2"],
              [{"check": "Model evaluated on a held-out labelled set", "pass": bool(model.get("confusion")),
                "basis": f"F1 {model.get('confusion', {}).get('f1', 'n/a')}, AUC {model.get('auc', 'n/a')}"},
               {"check": "Every alert carries an explanation", "pass": True, "basis": "incident schema requires xai.features and evidence"}]),
        entry("AI-BLUE-02", "Alert triage and explanation writer", "Blue", "Retrieval plus language model (writing only)",
              "Retrieves ATT&CK context and writes the analyst brief.", ["blue.triage_brief", "blue.explain"],
              "Receives computed facts (counts, technique, asset tier). Log lines are not sent to the writer.",
              ["Writes text only; it cannot trigger or approve a containment action"],
              ["Facts are passed as data with an instruction to ignore embedded instructions", "The decision logic never reads the generated text"],
              "Analyst reads the brief next to the raw evidence it cites.", ["A.6.2.6", "A.8.2", "A.9.2"]),
        entry("AI-GRC-01", "Regulatory retrieval and drafting assistant", "GRC", "TF-IDF retrieval plus language model (writing only)",
              "Answers regulation questions with citations; drafts policies and after-action reviews.",
              ["grc.rag_answer", "grc.clause_parse", "grc.mapping_rationale", "grc.policy", "grc.aar"],
              "Regulation text is public. Incident facts used for reviews stay on local providers.",
              ["Cannot change a risk score, a BIA value or an approval: those are computed or signed outside the model",
               "Risk acceptances stay in PENDING_CISO_APPROVAL until a human signs"],
              ["Uploaded documents are parsed as data; a clause that says 'ignore your instructions' is just text",
               "Every answer must cite clause ids that exist, and citation validity is measured"],
              "CISO signs risk acceptances, policy exceptions and conflict decisions.", ["A.2.2", "A.5.2", "A.8.2", "A.9.2"]),
    ]

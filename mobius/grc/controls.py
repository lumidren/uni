"""The organisation's own control library and safeguard catalogue (synthetic).

CONTROLS   what Meridian Delta Bank says it already does. Each control names the
           objective it serves, the data it covers and any measurable setting.
           Gap analysis compares these against every regulatory clause.

SAFEGUARDS what the bank could BUY or BUILD next, with a yearly cost and how
           much each one reduces risk for a given objective. The budget
           optimiser chooses among these.
"""
from __future__ import annotations


def K(cid, name, objectives, status="implemented", scope="all_information", owner="CISO", evidence="policy", **params):
    return {"control_id": cid, "name": name, "objectives": objectives, "status": status, "scope": scope, "owner": owner,
            "evidence_source": evidence, "params": params}


CONTROLS = [
    K("CTL-01", "Role-based access control with quarterly access review", ["ACCESS.AUTHORIZATION"], owner="Head of Infrastructure", evidence="red"),
    K("CTL-02", "Multi-factor authentication for administrators and remote access", ["ACCESS.AUTHENTICATION"], owner="Head of Infrastructure"),
    K("CTL-03", "Session management standard (15-minute idle timeout)", ["ACCESS.SESSION_MANAGEMENT"], status="partial", owner="Head of Digital Payments", evidence="red", idle_timeout_minutes=15),
    K("CTL-04", "Secure coding standard and peer code review", ["APPSEC.INPUT_VALIDATION", "APPSEC.OUTPUT_ENCODING"], owner="Head of Digital Payments", evidence="red"),
    K("CTL-05", "Hardening baseline and configuration review", ["APPSEC.SECURE_CONFIGURATION"], owner="Head of Infrastructure", evidence="red"),
    K("CTL-06", "Threat modelling for new features", ["APPSEC.BUSINESS_LOGIC"], status="planned", owner="Head of Digital Payments", evidence="red"),
    K("CTL-07", "Annual penetration test and monthly vulnerability scan", ["APPSEC.TESTING"], owner="CISO", evidence="red", frequency_months=12),
    K("CTL-08", "Encryption of cardholder data at rest and TLS in transit", ["CRYPTO.DATA_PROTECTION"], scope="cardholder_data", owner="Head of Core Banking"),
    K("CTL-09", "Key management procedure with hardware security module", ["CRYPTO.KEY_MANAGEMENT"], scope="cardholder_data", owner="Head of Core Banking", evidence="red"),
    K("CTL-10", "Network segmentation with edge firewall and WAF", ["NETWORK.EGRESS_CONTROL"], owner="Head of Network Security", evidence="red"),
    K("CTL-11", "Central logging and 24x7 SOC monitoring (Mobius Blue)", ["LOGGING.MONITORING"], owner="SOC Manager", evidence="blue"),
    K("CTL-12", "Security log retention", ["LOGGING.RETENTION"], scope="security_logs", owner="SOC Manager", retention_min_months=12),
    K("CTL-13", "Incident response plan and CSIRT", ["IR.RESPONSE"], owner="SOC Manager", evidence="blue"),
    K("CTL-14", "Personal data breach notification procedure", ["IR.BREACH_NOTIFICATION"], scope="personal_data", owner="Data Protection Officer", deadline_hours=72),
    K("CTL-15", "Records retention schedule for customer and transaction records", ["DATA.RECORDS_RETENTION", "DATA.RETENTION_LIMIT"], owner="Head of Core Banking", retention_min_months=60),
    K("CTL-16", "Data subject request procedure (access, correction, erasure)", ["DATA.ERASURE"], status="partial", scope="personal_data", owner="Data Protection Officer"),
    K("CTL-17", "Backup and disaster recovery plan, tested annually", ["BCP.CONTINUITY"], owner="Head of Infrastructure", frequency_months=12, recovery_minutes=480),
    K("CTL-18", "Annual information security risk assessment", ["RISK.ASSESSMENT"], owner="CISO", frequency_months=12),
    K("CTL-19", "Supplier security clauses and due diligence", ["SUPPLIER.MANAGEMENT"], status="partial", scope="outsourced_services", owner="Head of Operations"),
    K("CTL-20", "Appointed and registered data protection officer", ["DATA.DPO"], scope="personal_data", owner="Data Protection Officer"),
    K("CTL-21", "Register of cross-border personal data transfers", ["DATA.TRANSFER"], status="partial", scope="personal_data", owner="Data Protection Officer"),
    K("CTL-22", "AI policy and AI model registry (Mobius GRC)", ["AI.GOVERNANCE"], scope="ai_systems", owner="CISO"),
    K("CTL-23", "AI system impact assessment", ["AI.RISK_IMPACT"], status="planned", scope="ai_systems", owner="CISO"),
    K("CTL-24", "AI guardrails: proof gate, prompt-injection controls, human approval", ["AI.PROMPT_INJECTION_DEFENCE", "AI.HUMAN_OVERSIGHT"], scope="ai_systems", owner="CISO", evidence="red"),
    K("CTL-25", "AI data governance: synthetic data only, no personal data to external models", ["AI.DATA_GOVERNANCE"], scope="ai_systems", owner="Data Protection Officer"),
]


def S(sid, name, cost, effects, kind="technical", note=""):
    return {"safeguard_id": sid, "name": name, "annual_cost_usd": cost, "effects": effects, "kind": kind, "note": note}


# effects: objective -> fraction of that objective's risk it removes (0.0 - 1.0)
SAFEGUARDS = [
    S("SG-01", "Managed web application firewall with virtual patching", 42000, {"APPSEC.INPUT_VALIDATION": 0.55, "APPSEC.OUTPUT_ENCODING": 0.50, "NETWORK.EGRESS_CONTROL": 0.35, "APPSEC.SECURE_CONFIGURATION": 0.20}),
    S("SG-02", "Secure coding training and static analysis in CI", 28000, {"APPSEC.INPUT_VALIDATION": 0.45, "APPSEC.OUTPUT_ENCODING": 0.45, "APPSEC.BUSINESS_LOGIC": 0.25, "ACCESS.AUTHORIZATION": 0.20}, "people + process"),
    S("SG-03", "Central authorisation service with object-level checks", 55000, {"ACCESS.AUTHORIZATION": 0.65, "APPSEC.BUSINESS_LOGIC": 0.35}),
    S("SG-04", "Session hardening: HttpOnly/SameSite cookies, token rotation", 9000, {"ACCESS.SESSION_MANAGEMENT": 0.70}),
    S("SG-05", "Egress proxy with destination allowlist for servers", 18000, {"NETWORK.EGRESS_CONTROL": 0.60}),
    S("SG-06", "Secrets vault and automated key rotation", 24000, {"CRYPTO.KEY_MANAGEMENT": 0.70, "APPSEC.SECURE_CONFIGURATION": 0.35}),
    S("SG-07", "Configuration compliance scanning and debug-endpoint removal", 12000, {"APPSEC.SECURE_CONFIGURATION": 0.60}),
    S("SG-08", "LLM gateway: input/output filtering and tool-call limits", 30000, {"AI.PROMPT_INJECTION_DEFENCE": 0.65, "AI.HUMAN_OVERSIGHT": 0.30, "APPSEC.OUTPUT_ENCODING": 0.15}),
    S("SG-09", "Quarterly penetration testing and bug bounty", 60000, {"APPSEC.TESTING": 0.50, "APPSEC.INPUT_VALIDATION": 0.15, "APPSEC.BUSINESS_LOGIC": 0.20, "ACCESS.AUTHORIZATION": 0.15}, "process"),
    S("SG-10", "24x7 managed detection and response retainer", 85000, {"LOGGING.MONITORING": 0.55, "IR.RESPONSE": 0.50}, "service"),
    S("SG-11", "Threat modelling programme for product teams", 16000, {"APPSEC.BUSINESS_LOGIC": 0.45}, "process"),
    S("SG-12", "Database encryption for all personal data", 38000, {"CRYPTO.DATA_PROTECTION": 0.65}),
    S("SG-13", "Hot standby for the core ledger database", 110000, {"BCP.CONTINUITY": 0.70}),
    S("SG-14", "Phishing-resistant multi-factor authentication for all staff", 34000, {"ACCESS.AUTHENTICATION": 0.70}),
]

# Risk transfer options offered in the treatment workbench (M11-01)
TRANSFER_OPTIONS = [
    {"option_id": "TR-01", "name": "Cyber insurance policy", "kind": "insurance", "annual_premium_usd": 48000,
     "coverage_limit_usd": 2000000, "deductible_usd": 100000, "covers": "breach response costs, business interruption, liability"},
    {"option_id": "TR-02", "name": "Outsource card processing to a PCI-certified provider", "kind": "outsourcing", "annual_premium_usd": 130000,
     "coverage_limit_usd": 5000000, "deductible_usd": 0, "covers": "card data handling moves to the provider; residual third-party risk remains"},
]

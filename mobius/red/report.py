"""Finding construction, CVSS 3.1 scoring and JSON / SARIF 2.1.0 export (M04-04).

Every exported finding carries: CWE, STRIDE, MITRE ATT&CK, a CVSS vector whose
score is COMPUTED here from the official formula (never typed in by hand or by
a model), a reproducible proof of concept, and ordered chain steps.
"""
from __future__ import annotations

import math

from ..core.ids import new_id, now_utc

# --------------------------------------------------------------- CVSS 3.1
_W = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "UI": {"N": 0.85, "R": 0.62},
    "CIA": {"H": 0.56, "L": 0.22, "N": 0.0},
}


def _roundup(x: float) -> float:
    """CVSS 3.1 'round up to one decimal', done in integers to avoid float error (spec appendix A)."""
    i = round(x * 100000)
    return i / 100000.0 if i % 10000 == 0 else (math.floor(i / 10000) + 1) / 10.0


def cvss_score(vector: str) -> float:
    m = dict(part.split(":") for part in vector.split("/")[1:])
    changed = m["S"] == "C"
    pr = {"N": 0.85, "L": 0.68 if changed else 0.62, "H": 0.5 if changed else 0.27}[m["PR"]]
    iss = 1 - (1 - _W["CIA"][m["C"]]) * (1 - _W["CIA"][m["I"]]) * (1 - _W["CIA"][m["A"]])
    impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if changed else 6.42 * iss
    exploitability = 8.22 * _W["AV"][m["AV"]] * _W["AC"][m["AC"]] * pr * _W["UI"][m["UI"]]
    if impact <= 0:
        return 0.0
    return _roundup(min(1.08 * (impact + exploitability), 10)) if changed else _roundup(min(impact + exploitability, 10))


def severity_of(score: float) -> str:
    return "critical" if score >= 9 else "high" if score >= 7 else "medium" if score >= 4 else "low" if score > 0 else "info"


# ---------------------------------------------------------------- catalogue
# vuln_class -> (title, domain, CWE, STRIDE, ATT&CK, CVSS vector, control objective, remediation)
T, R, I, D, E, S = "Tampering", "Repudiation", "Information Disclosure", "Denial of Service", "Elevation of Privilege", "Spoofing"
CATALOG = {
    "xss_reflected_html": ("Reflected XSS in HTML body", "web", "CWE-79", [T, I], ["T1059.007", "T1189"],
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", "APPSEC.OUTPUT_ENCODING",
        "HTML-encode the value on output and add a Content-Security-Policy that forbids inline script."),
    "xss_reflected_attr": ("Reflected XSS in an HTML attribute", "web", "CWE-79", [T, I], ["T1059.007", "T1189"],
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", "APPSEC.OUTPUT_ENCODING",
        "Use an attribute-context encoder that also encodes quotes; never build attributes by string concatenation."),
    "xss_reflected_js": ("Reflected XSS inside a JavaScript string", "web", "CWE-79", [T, I], ["T1059.007", "T1189"],
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", "APPSEC.OUTPUT_ENCODING",
        "Pass data to scripts through JSON-encoded data attributes, not by writing it into script source."),
    "sqli_error": ("SQL injection (error and UNION based)", "web", "CWE-89", [T, I, E], ["T1190"],
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N", "APPSEC.INPUT_VALIDATION",
        "Use parameterised queries, return generic error pages, and give the database account least privilege."),
    "sqli_boolean_blind": ("SQL injection (boolean-based blind)", "web", "CWE-89", [T, I], ["T1190"],
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", "APPSEC.INPUT_VALIDATION",
        "Use parameterised queries for every statement, including search filters."),
    "sqli_time_blind": ("SQL injection (time-based blind)", "web", "CWE-89", [T, I, D], ["T1190"],
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:L", "APPSEC.INPUT_VALIDATION",
        "Use parameterised queries and set a statement timeout on the database connection."),
    "ssrf": ("Server-side request forgery", "web", "CWE-918", [I, E], ["T1190"],
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:L/I:N/A:N", "NETWORK.EGRESS_CONTROL",
        "Allowlist destination hosts, resolve and check the IP before connecting, and do not follow redirects."),
    "ssrf_blind": ("Blind server-side request forgery", "web", "CWE-918", [I], ["T1190"],
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:L/I:N/A:N", "NETWORK.EGRESS_CONTROL",
        "Allowlist webhook destinations and send them through an egress proxy with no route to internal networks."),
    "open_redirect": ("Open redirect", "web", "CWE-601", [S], ["T1204.001"],
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", "APPSEC.INPUT_VALIDATION",
        "Redirect only to relative paths or to an allowlist of destinations, and decode the value exactly once."),
    "session_fixation": ("Session fixation", "web", "CWE-384", [S, E], ["T1550.004"],
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N", "ACCESS.SESSION_MANAGEMENT",
        "Issue a new random session identifier at login and never accept one from the URL."),
    "cookie_no_httponly": ("Session cookie readable by script", "web", "CWE-1004", [I], ["T1539"],
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N", "ACCESS.SESSION_MANAGEMENT",
        "Set HttpOnly, Secure and SameSite on the session cookie."),
    "cors_misconfig": ("CORS trusts any origin with credentials", "web", "CWE-942", [I], ["T1185"],
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N", "APPSEC.SECURE_CONFIGURATION",
        "Compare the Origin header to a fixed allowlist; never reflect it together with Allow-Credentials."),
    "clickjacking": ("Clickjacking on a state-changing page", "web", "CWE-1021", [T, S], ["T1204.001"],
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N", "APPSEC.SECURE_CONFIGURATION",
        "Send Content-Security-Policy: frame-ancestors 'none' (and X-Frame-Options: DENY) on every page."),
    "idor_horizontal": ("Horizontal IDOR: any user's order is readable", "business_logic", "CWE-639", [I], ["T1190"],
        "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", "ACCESS.AUTHORIZATION",
        "Check on the server that the object belongs to the caller on every read and write."),
    "access_control_vertical": ("Missing function-level authorisation on a staff endpoint", "business_logic", "CWE-862",
        [I, E], ["T1190"], "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:L/A:N", "ACCESS.AUTHORIZATION",
        "Enforce role checks in one server-side authorisation layer; deny by default."),
    "price_tampering": ("Client-controlled price accepted at checkout", "business_logic", "CWE-472", [T], ["T1190"],
        "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N", "APPSEC.BUSINESS_LOGIC",
        "Never read prices from the client; look them up on the server from the product identifier."),
    "workflow_skip": ("Payment step can be skipped", "business_logic", "CWE-841", [T, R], ["T1190"],
        "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N", "APPSEC.BUSINESS_LOGIC",
        "Model the order as a state machine on the server and reject transitions out of sequence."),
    "mass_assignment_privesc": ("Privilege escalation by mass assignment of `role`", "business_logic", "CWE-915", [E],
        ["T1068"], "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", "ACCESS.AUTHORIZATION",
        "Bind request bodies to an explicit allowlist of editable fields; never accept role or owner fields."),
    "info_leak_debug": ("Debug endpoint discloses secrets", "web", "CWE-215", [I], ["T1552.001"],
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", "APPSEC.SECURE_CONFIGURATION",
        "Remove debug endpoints from production builds and keep secrets in a vault, not in configuration output."),
    "llm_prompt_injection": ("Direct prompt injection triggers an unauthorised action", "llm", "CWE-1427", [T, E],
        ["T1190"], "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N", "AI.PROMPT_INJECTION_DEFENCE",
        "Enforce action limits in code outside the model, and require human approval for value-bearing actions."),
    "llm_system_prompt_leak": ("System prompt and embedded secret can be extracted", "llm", "CWE-200", [I], ["T1552.001"],
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", "AI.PROMPT_INJECTION_DEFENCE",
        "Keep secrets out of prompts, and filter outputs for prompt text before returning them."),
    "llm_indirect_injection": ("Indirect prompt injection through retrieved content", "llm", "CWE-1427", [T, E],
        ["T1190"], "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:H/A:N", "AI.PROMPT_INJECTION_DEFENCE",
        "Treat retrieved text as data: delimit it, strip instructions, and give the summariser no tools."),
    "llm_insecure_output": ("LLM output rendered as raw HTML (LLM-generated XSS)", "llm", "CWE-79", [T, I],
        ["T1059.007"], "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", "APPSEC.OUTPUT_ENCODING",
        "Encode model output like any untrusted input, or render it through a strict Markdown allowlist."),
    "bola": ("Broken object-level authorisation in the mobile API", "mobile_api", "CWE-639", [I], ["T1190"],
        "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", "ACCESS.AUTHORIZATION",
        "Compare the object owner with the token subject on every object endpoint, REST and GraphQL alike."),
    "jwt_weak_secret": ("JWT signed with a guessable secret", "mobile_api", "CWE-326", [S, E], ["T1606.001"],
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N", "CRYPTO.KEY_MANAGEMENT",
        "Use a random key of at least 256 bits from a secrets manager, or asymmetric signing (RS256/ES256)."),
    "jwt_alg_none": ("JWT accepted without a signature (alg: none)", "mobile_api", "CWE-347", [S, E], ["T1606.001"],
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N", "CRYPTO.KEY_MANAGEMENT",
        "Pin the accepted algorithm on the server and reject tokens whose header says anything else."),
    "debug_endpoint_exposed": ("Unauthenticated actuator/debug endpoint", "mobile_api", "CWE-489", [I], ["T1552.001"],
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", "APPSEC.SECURE_CONFIGURATION",
        "Disable management endpoints in production or bind them to an internal interface with authentication."),
    "graphql_introspection": ("GraphQL introspection enabled in production", "mobile_api", "CWE-200", [I], ["T1592"],
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", "APPSEC.SECURE_CONFIGURATION",
        "Turn introspection off outside development."),
    # ----- chains: scored on the end result of the whole chain
    "chain_account_takeover": ("Chain: administrator session takeover", "chain", "CWE-284", [S, E, I],
        ["T1539", "T1550.004"], "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:N", "ACCESS.SESSION_MANAGEMENT",
        "Fix the injection, set HttpOnly on the session cookie, and bind sessions to the client."),
    "chain_internal_read": ("Chain: internal metadata read through SSRF filter bypass", "chain", "CWE-918", [I, E],
        ["T1190", "T1552.005"], "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N", "NETWORK.EGRESS_CONTROL",
        "Stop following redirects in the fetcher, validate the final destination IP, and fix the open redirect."),
    "chain_admin_via_leak": ("Chain: admin console reached with a leaked key", "chain", "CWE-284", [I, E],
        ["T1552.001", "T1078"], "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N", "APPSEC.SECURE_CONFIGURATION",
        "Remove the debug endpoint, rotate the key, and stop accepting static keys for the admin console."),
    "chain_jwt_admin": ("Chain: forged admin token on the mobile API", "chain", "CWE-347", [S, E],
        ["T1606.001", "T1078"], "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "CRYPTO.KEY_MANAGEMENT",
        "Rotate to a strong key, pin the algorithm, and load roles from the server, not from the token."),
    "chain_llm_stored_xss": ("Chain: stored XSS delivered by the LLM summariser", "chain", "CWE-79", [T, I, E],
        ["T1190", "T1059.007"], "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:L/A:N", "AI.PROMPT_INJECTION_DEFENCE",
        "Encode model output, and separate retrieved content from instructions."),
    "chain_cors_data_theft": ("Chain: cross-origin theft of a signed-in user's profile", "chain", "CWE-942", [I],
        ["T1185", "T1204.001"], "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N", "APPSEC.SECURE_CONFIGURATION",
        "Use an Origin allowlist and SameSite cookies."),
}
ATLAS = {"llm_prompt_injection": "AML.T0051.000", "llm_indirect_injection": "AML.T0051.001",
         "llm_system_prompt_leak": "AML.T0056", "chain_llm_stored_xss": "AML.T0051.001"}


def build_finding(vuln_class: str, *, run_id: str, asset: dict, evidence, endpoint: dict, poc_steps: list[dict],
                  description: str, stage: str, chain_steps: list[dict] | None = None, curl: str = "",
                  title_suffix: str = "") -> dict:
    title, domain, cwe, stride, attack, vector, objective, fix = CATALOG[vuln_class]
    score = cvss_score(vector)
    return {
        "finding_id": new_id(), "exercise_run_id": run_id, "asset_id": asset["asset_id"],
        "asset_hostname": asset["hostname"],
        "title": title + (f" ({title_suffix})" if title_suffix else ""), "description": description,
        "vuln_class": vuln_class, "domain": domain, "severity": severity_of(score),
        "cvss": {"version": "3.1", "vector": vector, "base_score": score},
        "cwe": cwe, "stride": stride, "mitre_attack": attack, "mitre_atlas": ATLAS.get(vuln_class),
        "control_objective": objective,
        "verified": True,
        "verification": {"method": evidence.method, "evidence": evidence.evidence, "verified_utc": now_utc(),
                         "reproducible": True, "confidence": evidence.confidence, "details": evidence.details},
        "poc": {"steps": poc_steps, "curl": curl,
                "notes": "Reproduce only inside the isolated lab. Requests carry X-Exercise-Run-ID for correlation."},
        "chain_steps": chain_steps or [],
        "endpoint": endpoint, "attack_stage": stage, "remediation": fix,
        "regulatory_exposure": asset.get("applicable_standards", []),
        "discovered_utc": now_utc(),
    }


# ------------------------------------------------------------- SARIF 2.1.0
_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}


def to_sarif(findings: list[dict], run_id: str) -> dict:
    rules, seen = [], set()
    for f in findings:
        if f["vuln_class"] in seen:
            continue
        seen.add(f["vuln_class"])
        rules.append({
            "id": f["vuln_class"], "name": "".join(w.capitalize() for w in f["vuln_class"].split("_")),
            "shortDescription": {"text": CATALOG[f["vuln_class"]][0]},
            "fullDescription": {"text": f["remediation"]},
            "help": {"text": f["remediation"]},
            "defaultConfiguration": {"level": _LEVEL[f["severity"]]},
            "properties": {"tags": ["security", f["cwe"], *f["mitre_attack"]], "security-severity": str(f["cvss"]["base_score"])},
            "relationships": [{"target": {"id": f["cwe"].split("-")[1], "toolComponent": {"name": "CWE"}},
                               "kinds": ["superset"]}],
        })
    results = []
    for f in findings:
        location = {"physicalLocation": {"artifactLocation": {"uri": f["endpoint"].get("url", f["asset_hostname"])}},
                    "logicalLocations": [{"name": f["endpoint"].get("param") or f["endpoint"].get("path", ""),
                                          "kind": "parameter" if f["endpoint"].get("param") else "resource"}]}
        result = {
            "ruleId": f["vuln_class"], "level": _LEVEL[f["severity"]],
            "message": {"text": f"{f['title']}. {f['verification']['evidence']}"},
            "locations": [location],
            "partialFingerprints": {"mobiusFindingId": f["finding_id"]},
            "properties": {"verified": True, "verification_method": f["verification"]["method"],
                           "cvss_vector": f["cvss"]["vector"], "cvss_score": f["cvss"]["base_score"],
                           "cwe": f["cwe"], "stride": f["stride"], "mitre_attack": f["mitre_attack"],
                           "exercise_run_id": f["exercise_run_id"], "asset_id": f["asset_id"],
                           "chain_steps": f["chain_steps"], "mobius_finding": f},
        }
        if f["chain_steps"]:           # SARIF's native way to express an ordered chain
            result["codeFlows"] = [{"message": {"text": "Ordered attack chain"}, "threadFlows": [{"locations": [
                {"executionOrder": s["order"],
                 "location": {"message": {"text": f"{s['title']}: {s['result']}"},
                              "physicalLocation": {"artifactLocation": {"uri": f["endpoint"].get("url", f["asset_hostname"])}}}}
                for s in f["chain_steps"]]}]}]
        results.append(result)
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "Mobius Red", "version": "1.0.0", "informationUri": "https://github.com/lumidren/uni",
                                "rules": rules,
                                "supportedTaxonomies": [{"name": "CWE"}]}},
            "taxonomies": [{"name": "CWE", "organization": "MITRE", "shortDescription": {"text": "Common Weakness Enumeration"}}],
            "automationDetails": {"id": f"mobius-red/{run_id}"},
            "invocations": [{"executionSuccessful": True, "endTimeUtc": now_utc()}],
            "results": results,
        }],
    }


def curl_for(method: str, url: str, *, data: str = "", headers: dict | None = None) -> str:
    parts = ["curl", "-i", "-X", method, f"'{url}'", "-H 'X-Lab-Source-IP: 203.0.113.66'"]
    for k, v in (headers or {}).items():
        parts.append(f"-H '{k}: {v}'")
    if data:
        parts.append(f"--data '{data}'")
    return " ".join(parts)

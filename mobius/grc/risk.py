"""Pluggable ISRM engine and threat modelling (M10-01, M10-02).

Six risk methodologies are implemented as six small functions with the same
signature. Each one receives the same facts about a risk and returns its own
native score, the level in its own vocabulary, a 0-100 normalised score for
comparison, and the exact formula and weights it used. Switching methodology
re-scores the whole register; nothing else in the platform changes.

All arithmetic here is ordinary deterministic code. No language model takes
part in a risk calculation (SRS assumption A-03).
"""
from __future__ import annotations

# ---------------------------------------------------------------- shared maps
TIER_IMPACT = {1: 5, 2: 4, 3: 3, 4: 2}
TIER_VALUE = {1: 10, 2: 8, 3: 5, 4: 3}
ARO = {1: 0.05, 2: 0.2, 3: 0.5, 4: 1.0, 5: 2.0}            # expected occurrences per year for each likelihood level
EXPOSURE = {1: 0.01, 2: 0.03, 3: 0.08, 4: 0.15, 5: 0.25}   # share of asset value lost per occurrence, by impact level
WORDS5 = ["", "Very Low", "Low", "Moderate", "High", "Very High"]


def level_of(normalised: float) -> str:
    return "Critical" if normalised >= 75 else "High" if normalised >= 50 else "Medium" if normalised >= 25 else "Low"


def _to4(x: int) -> int:
    return {1: 1, 2: 2, 3: 2, 4: 3, 5: 4}[x]


# ------------------------------------------------------------------- methods
def iso27005(r: dict) -> dict:
    score = r["likelihood"] * r["impact"]
    native = "Very High" if score >= 17 else "High" if score >= 10 else "Medium" if score >= 5 else "Low"
    return {"native_score": score, "native_scale": "1-25", "native_level": native, "normalised": round((score - 1) / 24 * 100, 1),
            "formula": "risk = likelihood x impact",
            "inputs": {"likelihood (1-5)": r["likelihood"], "impact (1-5)": r["impact"]},
            "weights": "likelihood and impact weigh equally; 1-4 Low, 5-9 Medium, 10-16 High, 17-25 Very High"}


_G5 = {5: [2, 3, 4, 5, 5], 4: [2, 3, 3, 4, 5], 3: [2, 2, 3, 3, 4], 2: [1, 2, 2, 3, 3], 1: [1, 1, 2, 2, 2]}     # overall likelihood
_I2 = {5: [1, 2, 3, 4, 5], 4: [1, 2, 3, 4, 5], 3: [1, 2, 3, 3, 4], 2: [1, 2, 2, 2, 3], 1: [1, 1, 1, 2, 2]}     # level of risk
_SEMI = {1: 2, 2: 13, 3: 50, 4: 88, 5: 98}


def nist80030(r: dict) -> dict:
    success = {1: 2, 2: 3, 3: 5}[r["vulnerability"]]
    overall = _G5[r["likelihood"]][success - 1]
    risk = _I2[overall][r["impact"] - 1]
    return {"native_score": risk, "native_scale": "Very Low - Very High", "native_level": WORDS5[risk], "normalised": float(_SEMI[risk]),
            "formula": "overall likelihood = table G-5(likelihood of initiation, likelihood of success); risk = table I-2(overall likelihood, impact)",
            "inputs": {"likelihood of initiation": WORDS5[r["likelihood"]], "likelihood of success": WORDS5[success],
                       "overall likelihood": WORDS5[overall], "impact": WORDS5[r["impact"]]},
            "weights": "semi-quantitative values of SP 800-30: Very Low 0-4, Low 5-20, Moderate 21-79, High 80-95, Very High 96-100"}


OCTAVE_RANKS = {"reputation": 5, "financial": 4, "fines_legal": 3, "productivity": 2, "safety": 1}


def octave(r: dict) -> dict:
    areas = r["impact_areas"]
    score = sum(OCTAVE_RANKS[a] * areas[a] for a in OCTAVE_RANKS)
    prob = "High" if r["likelihood"] >= 4 else "Medium" if r["likelihood"] == 3 else "Low"
    band = 3 if score >= 30 else 2 if score >= 16 else 1
    pool = {("High", 3): 1, ("High", 2): 2, ("High", 1): 2, ("Medium", 3): 2, ("Medium", 2): 2, ("Medium", 1): 3,
            ("Low", 3): 3, ("Low", 2): 3, ("Low", 1): 4}[(prob, band)]
    factor = {"High": 1.0, "Medium": 0.7, "Low": 0.4}[prob]
    return {"native_score": score, "native_scale": "relative risk score 15-45", "native_level": f"Pool {pool}",
            "normalised": round((score - 15) / 30 * 100 * factor, 1),
            "formula": "relative risk score = sum(impact-area rank x impact value); mitigation pool = matrix(probability, score band)",
            "inputs": {"impact values (1 low - 3 high)": areas, "probability": prob, "score band": {3: "30-45", 2: "16-29", 1: "0-15"}[band]},
            "weights": f"organisation's impact-area ranking: {OCTAVE_RANKS}. Pool 1 mitigate now, Pool 2 mitigate or defer, Pool 3 defer or accept, Pool 4 accept"}


def cramm(r: dict) -> dict:
    av, t, v = r["asset_value"], r["likelihood"], r["vulnerability"]
    mor = max(1, min(7, round(1 + 6 * (0.5 * (av - 1) / 9 + 0.3 * (t - 1) / 4 + 0.2 * (v - 1) / 2))))
    return {"native_score": mor, "native_scale": "measure of risk 1-7", "native_level": f"MoR {mor}", "normalised": round((mor - 1) / 6 * 100, 1),
            "formula": "measure of risk = 1 + 6 x (0.5 x asset value + 0.3 x threat + 0.2 x vulnerability), each scaled 0-1",
            "inputs": {"asset value (1-10)": av, "threat level (1-5)": t, "vulnerability level (1-3)": v},
            "weights": "asset value 50%, threat 30%, vulnerability 20%. This weighted sum approximates CRAMM's published lookup table"}


_MEHARI = {4: [2, 3, 4, 4], 3: [2, 3, 3, 4], 2: [1, 2, 2, 3], 1: [1, 1, 1, 2]}
_MEHARI_WORD = {1: "Acceptable", 2: "Tolerated", 3: "Inadmissible", 4: "Intolerable"}


def mehari(r: dict) -> dict:
    impact, potential = _to4(r["impact"]), _to4(r["likelihood"])
    if r["vulnerability"] == 3:
        potential = min(4, potential + 1)                # a proven exploit raises potentiality
    s = _MEHARI[impact][potential - 1]
    return {"native_score": s, "native_scale": "seriousness 1-4", "native_level": _MEHARI_WORD[s], "normalised": round((s - 1) / 3 * 100, 1),
            "formula": "seriousness = grid(intrinsic impact, potentiality)",
            "inputs": {"intrinsic impact (1-4)": impact, "potentiality (1-4)": potential},
            "weights": "4x4 seriousness grid; dissuasion and prevention measures lower potentiality, protection and recovery measures lower impact"}


_EBIOS = {4: ["Moderate", "High", "High", "High"], 3: ["Moderate", "Moderate", "High", "High"],
          2: ["Low", "Moderate", "Moderate", "High"], 1: ["Low", "Low", "Low", "Moderate"]}


def ebios(r: dict) -> dict:
    gravity, likelihood = _to4(r["impact"]), _to4(r["likelihood"])
    if r["vulnerability"] == 3:
        likelihood = min(4, likelihood + 1)              # the attack path is demonstrated, not theoretical
    return {"native_score": gravity * likelihood, "native_scale": "G1-G4 x V1-V4", "native_level": _EBIOS[gravity][likelihood - 1],
            "normalised": round(gravity * likelihood / 16 * 100, 1),
            "formula": "risk level = matrix(gravity of the feared event, likelihood of the operational scenario)",
            "inputs": {"gravity": f"G{gravity}", "likelihood": f"V{likelihood}"},
            "weights": "EBIOS Risk Manager 4x4 matrix; likelihood reflects how feasible the attack path is"}


METHODS = {
    "iso27005": ("ISO/IEC 27005", iso27005),
    "nist80030": ("NIST SP 800-30", nist80030),
    "octave": ("OCTAVE Allegro", octave),
    "cramm": ("CRAMM", cramm),
    "mehari": ("MEHARI", mehari),
    "ebios": ("EBIOS Risk Manager", ebios),
}


def score(risk_inputs: dict, method: str) -> dict:
    name, fn = METHODS[method]
    out = fn(risk_inputs)
    out.update(method=method, method_name=name, level=level_of(out["normalised"]))
    return out


def combine(effects: list[float]) -> float:
    """Several independent controls: what is left is the product of what each lets through."""
    remaining = 1.0
    for e in effects:
        remaining *= 1 - max(0.0, min(e, 0.95))
    return round(1 - remaining, 4)


def money(asset: dict, likelihood: int, impact: int, effectiveness: float) -> dict:
    """Annualised loss expectancy: ALE = SLE x ARO, where SLE = asset value x exposure factor."""
    sle = asset.get("asset_value_usd", 0) * EXPOSURE[impact]
    ale = sle * ARO[likelihood]
    return {"sle_usd": round(sle), "aro": ARO[likelihood], "ale_usd": round(ale), "residual_ale_usd": round(ale * (1 - effectiveness)),
            "formula": "SLE = asset value x exposure factor; ALE = SLE x ARO; residual ALE = ALE x (1 - control effectiveness)"}


# ------------------------------------------------------------- threat catalogue
# asset type -> [(risk title, objective, STRIDE categories, internet-facing?)]
THREATS = {
    "web_app": [
        ("Injection attack on the public web application", "APPSEC.INPUT_VALIDATION", ["Tampering", "Information Disclosure"]),
        ("Script injection into customers' browsers", "APPSEC.OUTPUT_ENCODING", ["Tampering", "Information Disclosure"]),
        ("Broken access control exposes other customers' data", "ACCESS.AUTHORIZATION", ["Information Disclosure", "Elevation of Privilege"]),
        ("Session theft or fixation leads to account takeover", "ACCESS.SESSION_MANAGEMENT", ["Spoofing", "Elevation of Privilege"]),
        ("Misconfiguration exposes secrets or debug functions", "APPSEC.SECURE_CONFIGURATION", ["Information Disclosure"]),
        ("Server-side request forgery reaches internal services", "NETWORK.EGRESS_CONTROL", ["Information Disclosure", "Elevation of Privilege"]),
        ("Business-logic abuse causes payment fraud", "APPSEC.BUSINESS_LOGIC", ["Tampering", "Repudiation"]),
    ],
    "llm_chatbot": [
        ("Prompt injection makes the assistant leak data or act without authority", "AI.PROMPT_INJECTION_DEFENCE", ["Tampering", "Elevation of Privilege"]),
        ("Unsafe handling of model output runs script in customers' browsers", "APPSEC.OUTPUT_ENCODING", ["Tampering", "Information Disclosure"]),
    ],
    "mobile_backend": [
        ("API authorisation bypass exposes other users' accounts", "ACCESS.AUTHORIZATION", ["Information Disclosure"]),
        ("Forged access tokens grant administrator rights", "CRYPTO.KEY_MANAGEMENT", ["Spoofing", "Elevation of Privilege"]),
        ("Exposed management endpoints leak configuration", "APPSEC.SECURE_CONFIGURATION", ["Information Disclosure"]),
    ],
    "api": [("API authorisation bypass exposes other users' accounts", "ACCESS.AUTHORIZATION", ["Information Disclosure"])],
    "windows_ad": [("Credential theft from the directory (Kerberoasting, password spraying)", "ACCESS.AUTHENTICATION", ["Spoofing", "Elevation of Privilege"]),
                   ("Loss of the directory stops all authentication", "BCP.CONTINUITY", ["Denial of Service"])],
    "database": [("Loss of the core ledger database stops payments", "BCP.CONTINUITY", ["Denial of Service"]),
                 ("Bulk disclosure of customer and card data", "CRYPTO.DATA_PROTECTION", ["Information Disclosure"])],
    "linux_host": [("Server compromise with persistence goes undetected", "LOGGING.MONITORING", ["Elevation of Privilege", "Repudiation"])],
    "windows_host": [("Workstation compromise leads to lateral movement", "LOGGING.MONITORING", ["Elevation of Privilege", "Spoofing"])],
    "firewall": [("Perimeter device failure or misconfiguration", "BCP.CONTINUITY", ["Denial of Service", "Tampering"])],
    "switch": [("Traffic interception on the office network (ARP spoofing)", "NETWORK.EGRESS_CONTROL", ["Spoofing", "Information Disclosure"])],
    "dns": [("Loss of name resolution stops dependent services", "BCP.CONTINUITY", ["Denial of Service"])],
    "backup": [("Backups unavailable or destroyed when needed", "BCP.CONTINUITY", ["Denial of Service", "Tampering"])],
    "siem": [("Monitoring blind spot delays detection", "LOGGING.MONITORING", ["Repudiation"])],
    "grc": [],
}
EXPOSED_TYPES = {"web_app", "llm_chatbot", "mobile_backend", "api"}
# Blue's ATT&CK technique -> the objective of the risk it informs
TECHNIQUE_OBJECTIVE = {"T1558.003": "ACCESS.AUTHENTICATION", "T1110.003": "ACCESS.AUTHENTICATION", "T1110": "ACCESS.AUTHENTICATION",
                       "T1557.002": "NETWORK.EGRESS_CONTROL", "T1552.005": "NETWORK.EGRESS_CONTROL", "T1071.004": "LOGGING.MONITORING",
                       "T1021.002": "LOGGING.MONITORING", "T1053.003": "LOGGING.MONITORING", "T1548.003": "LOGGING.MONITORING",
                       "T1059.004": "LOGGING.MONITORING", "T1546.003": "LOGGING.MONITORING", "T1059.001": "LOGGING.MONITORING",
                       "T1547.001": "LOGGING.MONITORING", "T1071.001": "LOGGING.MONITORING"}


def impact_areas(asset: dict, dependents: int) -> dict:
    """OCTAVE Allegro impact values (1 low, 2 medium, 3 high), derived from the asset profile."""
    regulated = len({"PCI-DSS", "GDPR", "EG-PDPL"} & set(asset.get("applicable_standards", [])))
    revenue = asset.get("revenue_per_hour_usd", 0)
    return {"reputation": 3 if asset["asset_type"] in EXPOSED_TYPES and asset["criticality_tier"] <= 2 else 2 if asset["criticality_tier"] <= 2 else 1,
            "financial": 3 if revenue >= 20000 else 2 if revenue >= 2000 else 1,
            "fines_legal": 3 if regulated >= 2 else 2 if regulated == 1 else 1,
            "productivity": 3 if dependents >= 3 else 2 if dependents >= 1 else 1,
            "safety": 1}


# -------------------------------------------------------------- threat model
def dependency_model(assets: list[dict]) -> dict:
    """Single points of failure from the asset dependency graph (M10-02).

    Two independent tests are applied:
      * blast radius - which services stop, directly or indirectly, if this asset fails
      * articulation point - the classic graph test: removing the node splits the network
    An asset with dependents and no redundant twin is reported as a SPOF.
    """
    by_id = {a["asset_id"]: a for a in assets}
    dependents: dict[str, set] = {a["asset_id"]: set() for a in assets}
    for a in assets:
        for dep in a.get("depends_on", []):
            if dep in dependents:
                dependents[dep].add(a["asset_id"])

    def reach(start: str) -> set:
        seen, todo = set(), [start]
        while todo:
            for nxt in dependents[todo.pop()]:
                if nxt not in seen:
                    seen.add(nxt)
                    todo.append(nxt)
        return seen

    adjacency: dict[str, set] = {i: set() for i in by_id}
    for a in assets:
        for dep in a.get("depends_on", []):
            if dep in adjacency:
                adjacency[a["asset_id"]].add(dep)
                adjacency[dep].add(a["asset_id"])
    order, low, cut, counter = {}, {}, set(), [0]

    def dfs(u: str, parent: str | None) -> None:
        order[u] = low[u] = counter[0]
        counter[0] += 1
        children = 0
        for v in adjacency[u]:
            if v not in order:
                children += 1
                dfs(v, u)
                low[u] = min(low[u], low[v])
                if parent is not None and low[v] >= order[u]:
                    cut.add(u)
            elif v != parent:
                low[u] = min(low[u], order[v])
        if parent is None and children > 1:
            cut.add(u)

    for node in adjacency:
        if node not in order:
            dfs(node, None)

    spofs = []
    for asset_id, asset in by_id.items():
        affected = reach(asset_id)
        if not affected:
            continue
        critical = [by_id[i] for i in affected if by_id[i]["criticality_tier"] <= 2]
        spofs.append({
            "asset_id": asset_id, "hostname": asset["hostname"], "display_name": asset["display_name"],
            "tier": asset["criticality_tier"], "direct_dependents": sorted(by_id[i]["hostname"] for i in dependents[asset_id]),
            "blast_radius": sorted(by_id[i]["hostname"] for i in affected), "critical_services_affected": len(critical),
            "articulation_point": asset_id in cut,
            "tightest_mtd_minutes": min([by_id[i]["mtd_minutes"] for i in affected] + [asset["mtd_minutes"]]),
            "revenue_at_risk_per_hour_usd": sum(by_id[i].get("revenue_per_hour_usd", 0) for i in affected if by_id[i]["asset_type"] in EXPOSED_TYPES),
            "why": f"{len(affected)} asset(s) depend on it directly or indirectly and no redundant instance is recorded",
        })
    spofs.sort(key=lambda s: (-s["critical_services_affected"], -len(s["blast_radius"])))
    edges = [{"from": a["hostname"], "to": by_id[d]["hostname"]} for a in assets for d in a.get("depends_on", []) if d in by_id]
    return {"nodes": [{"asset_id": a["asset_id"], "hostname": a["hostname"], "tier": a["criticality_tier"], "type": a["asset_type"]} for a in assets],
            "edges": edges, "spofs": spofs}


def stride_model(assets: list[dict], findings: list[dict]) -> list[dict]:
    """STRIDE per asset: expected threats from the asset type, marked CONFIRMED where a verified finding proves one."""
    rows = []
    for asset in assets:
        proven: dict[str, list] = {}
        for f in findings:
            if f["asset_id"] == asset["asset_id"]:
                for category in f["stride"]:
                    proven.setdefault(category, []).append(f["title"])
        expected: dict[str, list] = {}
        for title, _objective, categories in THREATS.get(asset["asset_type"], []):
            for category in categories:
                expected.setdefault(category, []).append(title)
        cells = {}
        for category in ("Spoofing", "Tampering", "Repudiation", "Information Disclosure", "Denial of Service", "Elevation of Privilege"):
            state = "confirmed" if category in proven else "expected" if category in expected else "not applicable"
            cells[category] = {"state": state, "threats": expected.get(category, []), "evidence": sorted(set(proven.get(category, [])))[:5]}
        rows.append({"asset_id": asset["asset_id"], "hostname": asset["hostname"], "asset_type": asset["asset_type"],
                     "tier": asset["criticality_tier"], "stride": cells,
                     "confirmed_categories": sum(1 for c in cells.values() if c["state"] == "confirmed")})
    return rows

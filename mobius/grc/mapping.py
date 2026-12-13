"""Cross-framework compliance intelligence (M09-01, M09-02, M09-03, E03).

How two clauses are compared
----------------------------
Not by how similar their wording is. Each clause has structure (objectives,
scope, obligation, measurable parameters), and the relationship is decided by
comparing that structure:

  Equivalent            same objective, same scope, no measurable difference.
                        One control satisfies both.
  Overlapping           same objective and strength, but the scopes differ
                        (for example "all information" versus "cardholder data").
  Partially Overlapping same objective, but one clause demands something
                        measurable that the other does not (a shorter deadline,
                        a longer retention period), or covers extra ground.
  Framework-Specific    no clause in the other framework shares the objective.

Every mapping carries a written rationale built from those facts, and quotes
both clauses. Text similarity is computed too, but shown only as a supporting
signal; it never decides a relationship.
"""
from __future__ import annotations

import hashlib

from .knowledge import OBJECTIVES, SCOPE_CONTAINS, SCOPES

# parameter -> (label, unit, "lower" or "higher" is the stricter direction)
PARAMS = {
    "deadline_hours": ("notification deadline", "hours", "lower"),
    "deadline_working_days": ("deadline", "working days", "lower"),
    "subject_deadline_working_days": ("deadline to inform the affected people", "working days", "lower"),
    "retention_min_months": ("minimum retention", "months", "higher"),
    "frequency_months": ("test or review interval", "months", "lower"),
    "idle_timeout_minutes": ("idle timeout", "minutes", "lower"),
    "recovery_minutes": ("recovery time", "minutes", "lower"),
}
# Data sets that are different names for overlapping records.
INTERSECTING = [{"financial_records", "personal_data"}, {"security_logs", "personal_data"}, {"cardholder_data", "personal_data"},
                {"financial_records", "security_logs"}, {"outsourced_services", "personal_data"}]


def covers(wide: str, narrow: str) -> bool:
    return wide == narrow or narrow in SCOPE_CONTAINS.get(wide, set())


def scopes_touch(a: str, b: str) -> bool:
    return covers(a, b) or covers(b, a) or {a, b} in INTERSECTING


def stricter(param: str, a, b) -> int:
    """+1 if a is stricter than b, -1 if b is stricter, 0 if equal."""
    if a == b:
        return 0
    lower_is_stricter = PARAMS[param][2] == "lower"
    return 1 if (a < b) == lower_is_stricter else -1


def label(clause: dict) -> str:
    return f"{clause['framework']} {clause['ref']}"


def relate(a: dict, b: dict, similarity: float | None = None) -> dict | None:
    shared = [o for o in a["objectives"] if o in b["objectives"]]
    if not shared:
        return None
    a_extra = [o for o in a["objectives"] if o not in shared]
    b_extra = [o for o in b["objectives"] if o not in shared]
    same_scope = a["scope"] == b["scope"]
    a_wider, b_wider = covers(a["scope"], b["scope"]) and not same_scope, covers(b["scope"], a["scope"]) and not same_scope
    diffs = []
    for p, (name, unit, _dir) in PARAMS.items():
        av, bv = a["params"].get(p), b["params"].get(p)
        if av is None and bv is None:
            continue
        if av is not None and bv is not None:
            s = stricter(p, av, bv)
            if s:
                diffs.append({"param": p, "name": name, "unit": unit, "a": av, "b": bv, "stricter": "a" if s > 0 else "b"})
        else:
            diffs.append({"param": p, "name": name, "unit": unit, "a": av, "b": bv, "stricter": "a" if av is not None else "b"})

    if diffs or (a_extra and b_extra):
        relationship = "Partially Overlapping"
    elif same_scope and not a_extra and not b_extra:
        relationship = "Equivalent"
    elif same_scope:
        relationship = "Partially Overlapping"
    else:
        relationship = "Overlapping"

    goal = " and ".join(OBJECTIVES[o][0].lower() for o in shared)
    why = [f"Both clauses aim at {goal}: {OBJECTIVES[shared[0]][1]}"]
    if same_scope:
        why.append(f"Both apply to {SCOPES[a['scope']]}.")
    elif a_wider:
        why.append(f"{label(a)} applies to {SCOPES[a['scope']]}, which includes the narrower scope of {label(b)} ({SCOPES[b['scope']]}).")
    elif b_wider:
        why.append(f"{label(b)} applies to {SCOPES[b['scope']]}, which includes the narrower scope of {label(a)} ({SCOPES[a['scope']]}).")
    else:
        why.append(f"Their scopes differ: {label(a)} covers {SCOPES[a['scope']]}, {label(b)} covers {SCOPES[b['scope']]}.")
    for d in diffs:
        strict, loose = (a, b) if d["stricter"] == "a" else (b, a)
        sv, lv = (d["a"], d["b"]) if d["stricter"] == "a" else (d["b"], d["a"])
        if lv is None:
            why.append(f"{label(strict)} sets a measurable {d['name']} of {sv} {d['unit']}; {label(loose)} sets none.")
        else:
            why.append(f"{label(strict)} is stricter on {d['name']}: {sv} {d['unit']} against {lv} {d['unit']}.")
    if a_extra:
        why.append(f"{label(a)} also requires {', '.join(OBJECTIVES[o][0].lower() for o in a_extra)}, which {label(b)} does not address.")
    if b_extra:
        why.append(f"{label(b)} also requires {', '.join(OBJECTIVES[o][0].lower() for o in b_extra)}, which {label(a)} does not address.")

    a_meets_b = (same_scope or a_wider) and not b_extra and all(d["stricter"] == "a" for d in diffs)
    b_meets_a = (same_scope or b_wider) and not a_extra and all(d["stricter"] == "b" for d in diffs)
    if relationship == "Equivalent":
        why.append("Consequence: one control, evidenced once, satisfies both.")
    elif a_meets_b and not b_meets_a:
        why.append(f"Consequence: a control built to meet {label(a)} also meets {label(b)}, but not the other way round.")
    elif b_meets_a and not a_meets_b:
        why.append(f"Consequence: a control built to meet {label(b)} also meets {label(a)}, but not the other way round.")
    else:
        why.append("Consequence: neither clause is fully satisfied by a control designed only for the other; the control must be widened.")
    return {
        "a": a["clause_id"], "b": b["clause_id"], "a_label": label(a), "b_label": label(b), "relationship": relationship,
        "shared_objectives": shared, "rationale": " ".join(why), "parameter_differences": diffs,
        "a_satisfies_b": a_meets_b, "b_satisfies_a": b_meets_a,
        "evidence": {"a_text": a["text"], "b_text": b["text"], "a_page": a.get("page"), "b_page": b.get("page"),
                     "a_scope": a["scope"], "b_scope": b["scope"]},
        "text_similarity": similarity,
        "text_similarity_note": "supporting signal only; the relationship is decided by objective, scope and parameters",
    }


def map_frameworks(clauses_a: list[dict], clauses_b: list[dict], index=None) -> dict:
    """Every mapping from framework A to framework B, plus A's clauses that have no counterpart."""
    mappings, specific = [], []
    for a in clauses_a:
        found = False
        for b in clauses_b:
            sim = index.similarity(a["text"], b["text"]) if index else None
            rel = relate(a, b, sim)
            if rel:
                mappings.append(rel)
                found = True
        if not found:
            specific.append({"a": a["clause_id"], "a_label": label(a), "relationship": "Framework-Specific",
                             "rationale": f"No clause in the other framework addresses "
                                          f"{', '.join(OBJECTIVES[o][0].lower() for o in a['objectives']) or 'this topic'}. "
                                          "It needs its own control.", "evidence": {"a_text": a["text"], "a_page": a.get("page")}})
    counts = {"Equivalent": 0, "Overlapping": 0, "Partially Overlapping": 0, "Framework-Specific": len(specific)}
    for m in mappings:
        counts[m["relationship"]] += 1
    fan_out: dict = {}
    fan_in: dict = {}
    for m in mappings:
        fan_out[m["a"]] = fan_out.get(m["a"], 0) + 1
        fan_in[m["b"]] = fan_in.get(m["b"], 0) + 1
    return {"mappings": mappings, "framework_specific": specific, "counts": counts,
            "one_to_many": sum(1 for v in fan_out.values() if v > 1), "many_to_one": sum(1 for v in fan_in.values() if v > 1)}


# ------------------------------------------------------------------ conflicts
def find_conflicts(clauses: list[dict]) -> list[dict]:
    """Genuine legal conflicts (E03): obligations that cannot both be fully obeyed for the same data."""
    found = []
    retain = [c for c in clauses if c["obligation"] == "retain" and c["params"].get("retention_min_months")]
    erase = [c for c in clauses if c["obligation"] == "erase" and c["scope"] == "personal_data"]
    for r in retain:
        for e in erase:
            if r["framework"] == e["framework"] or not scopes_touch(r["scope"], e["scope"]):
                continue
            years = r["params"]["retention_min_months"] / 12
            exemption = ("The erasure clause contains an exemption for processing required by a legal obligation. Whether a "
                         "retention duty under a different jurisdiction's law qualifies for that exemption is a legal question."
                         if e["params"].get("has_legal_obligation_exemption") else
                         "The erasure clause states no explicit exemption for statutory retention.")
            found.append(_conflict("retention_vs_erasure", r, e,
                f"{label(r)} obliges the organisation to KEEP {SCOPES[r['scope']]} for at least {years:g} year(s). {label(e)} gives a person "
                f"the right to have their {SCOPES[e['scope']]} ERASED on request. The two data sets overlap (a transaction record or a "
                f"log line identifies a person), so for that data the organisation cannot fully do both. {exemption}",
                ["Retain the minimum record the retention law requires, restrict its processing, and erase everything else",
                 "Refuse the erasure request citing the legal obligation, and tell the person why and for how long",
                 "Pseudonymise the retained record so the retention duty is met without holding directly identifying data"]))
    localise = [c for c in clauses if c["params"].get("localisation")]
    transfer = [c for c in clauses if c["obligation"] == "transfer"]
    for loc in localise:
        for t in transfer:
            if loc["framework"] == t["framework"]:
                continue
            found.append(_conflict("localisation_vs_transfer", loc, t,
                f"{label(loc)} requires {SCOPES[loc['scope']]} to stay inside the country and forbids transfer abroad without prior approval. "
                f"{label(t)} permits transfer abroad once its own conditions are met ({t['params'].get('transfer', 'conditions apply')}). "
                "An arrangement that is lawful under the second rule can still breach the first, for example an overseas cloud region or "
                "a foreign processor.",
                ["Keep the affected data in-country and stop the overseas processing",
                 "Apply for the regulator's prior approval for the specific transfer",
                 "Split the data so that only data outside the localisation rule's scope is transferred"]))
    seen, unique = set(), []
    for c in found:
        if c["conflict_id"] not in seen:
            seen.add(c["conflict_id"])
            unique.append(c)
    return unique


def _conflict(kind: str, x: dict, y: dict, explanation: str, options: list[str]) -> dict:
    cid = "CF-" + hashlib.sha256(f"{kind}|{x['clause_id']}|{y['clause_id']}".encode()).hexdigest()[:10]
    cite = lambda c: {"clause_id": c["clause_id"], "label": label(c), "title": c["title"], "text": c["text"], "page": c.get("page"),
                      "source": c.get("source"), "obligation": c["obligation"], "params": c["params"], "scope": SCOPES[c["scope"]]}
    return {"conflict_id": cid, "kind": kind, "left": cite(x), "right": cite(y), "explanation": explanation,
            "resolution_options": options, "status": "PENDING_LEGAL_REVIEW", "decision": None,
            "note": "The platform does not choose. A human with legal authority records the decision."}


# ----------------------------------------------------------------------- gaps
def clause_gaps(clause: dict, controls: list[dict], drift: dict) -> list[dict]:
    """Why (if at all) the organisation's controls fall short of one clause (M09-03)."""
    gaps = []
    for objective in clause["objectives"]:
        candidates = [c for c in controls if objective in c["objectives"]]
        name = OBJECTIVES[objective][0]
        if not candidates:
            gaps.append({"type": "missing_control", "objective": objective, "control_id": None,
                         "detail": f"No control addresses '{name}'."})
            continue
        best = max(candidates, key=lambda c: (covers(c["scope"], clause["scope"]), c["status"] == "implemented"))
        if best["status"] != "implemented":
            gaps.append({"type": "not_implemented", "objective": objective, "control_id": best["control_id"],
                         "detail": f"{best['control_id']} '{best['name']}' is only {best['status']}."})
        if not covers(best["scope"], clause["scope"]):
            gaps.append({"type": "scope", "objective": objective, "control_id": best["control_id"],
                         "detail": f"{best['control_id']} covers {SCOPES[best['scope']]}, but this clause applies to {SCOPES[clause['scope']]}. "
                                   "The control satisfies another framework and misses this one."})
        for p, (pname, unit, _dir) in PARAMS.items():
            need, have = clause["params"].get(p), best["params"].get(p)
            if need is None:
                continue
            if have is None:
                gaps.append({"type": "unmeasured", "objective": objective, "control_id": best["control_id"],
                             "detail": f"The clause sets a {pname} of {need} {unit}; {best['control_id']} defines none."})
            elif stricter(p, need, have) > 0:
                gaps.append({"type": "weaker_parameter", "objective": objective, "control_id": best["control_id"],
                             "detail": f"The clause requires a {pname} of {need} {unit}; {best['control_id']} is set to {have} {unit}."})
        failing = drift.get(objective)
        if failing and failing["open"]:
            gaps.append({"type": "drift", "objective": objective, "control_id": best["control_id"],
                         "detail": f"{best['control_id']} exists on paper, but {failing['open']} verified Red Team finding(s) show '{name}' "
                                   f"failing in practice ({', '.join(failing['titles'][:3])})."})
    return gaps


def gap_report(clauses: list[dict], controls: list[dict], drift: dict) -> dict:
    rows, by_framework = [], {}
    for clause in clauses:
        gaps = clause_gaps(clause, controls, drift)
        status = "compliant" if not gaps else ("drift" if any(g["type"] == "drift" for g in gaps) and all(g["type"] == "drift" for g in gaps) else "gap")
        rows.append({"clause_id": clause["clause_id"], "label": label(clause), "framework": clause["framework"], "title": clause["title"],
                     "status": status, "gaps": gaps, "page": clause.get("page")})
        f = by_framework.setdefault(clause["framework"], {"clauses": 0, "compliant": 0, "gap": 0, "drift": 0})
        f["clauses"] += 1
        f[status] += 1
    for f in by_framework.values():
        f["coverage_percent"] = round(100 * f["compliant"] / f["clauses"], 1) if f["clauses"] else 0.0
    return {"rows": rows, "by_framework": by_framework}

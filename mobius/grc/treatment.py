"""Budget-constrained risk treatment optimiser (M11-02).

The question a CISO actually asks: "I have this much money. Which safeguards
remove the most risk?"

Model
  * each risk has an annualised loss expectancy (ALE, in USD per year)
  * each safeguard has a yearly cost and removes a fraction of the risk for
    the control objectives it addresses
  * two safeguards on the same risk do not simply add up: what remains is
    the product of what each one lets through (1 - a) x (1 - b)
  * pick the set of safeguards with the largest total ALE reduction whose
    total cost fits the budget

This is a 0/1 knapsack with interacting items, so the classic dynamic
programme does not apply directly. It is solved EXACTLY by branch and bound:
depth-first search over include/exclude decisions, cutting any branch whose
best possible outcome cannot beat the best portfolio found so far. The bound
is valid because a safeguard never helps more inside a portfolio than it
does alone (diminishing returns).

A greedy "best ratio first" answer is computed as well, so the report can
show whether exact optimisation found something greedy would miss.
"""
from __future__ import annotations


def portfolio_value(risks: list[dict], chosen: list[dict]) -> tuple[float, list[dict]]:
    total, rows = 0.0, []
    for r in risks:
        remaining = 1.0
        used = []
        for s in chosen:
            effect = s["effects"].get(r["objective"], 0.0)
            if effect:
                remaining *= 1 - effect
                used.append(s["safeguard_id"])
        reduction = r["ale_usd"] * (1 - remaining)
        total += reduction
        if used:
            rows.append({"risk_id": r["risk_id"], "title": r["title"], "asset": r["hostname"], "ale_before_usd": round(r["ale_usd"]),
                         "ale_after_usd": round(r["ale_usd"] - reduction), "reduction_usd": round(reduction), "safeguards": used})
    return total, rows


def greedy(risks: list[dict], safeguards: list[dict], budget: float) -> list[dict]:
    chosen, left = [], budget
    pool = list(safeguards)
    while True:
        base, _ = portfolio_value(risks, chosen)
        best, best_ratio = None, 0.0
        for s in pool:
            if s["annual_cost_usd"] > left:
                continue
            gain = portfolio_value(risks, chosen + [s])[0] - base
            if gain / s["annual_cost_usd"] > best_ratio:
                best, best_ratio = s, gain / s["annual_cost_usd"]
        if best is None or best_ratio <= 0:
            return chosen
        chosen.append(best)
        pool.remove(best)
        left -= best["annual_cost_usd"]


def optimise(risks: list[dict], safeguards: list[dict], budget: float) -> dict:
    """Exact maximum-risk-reduction portfolio within `budget` (branch and bound)."""
    alone = {s["safeguard_id"]: portfolio_value(risks, [s])[0] for s in safeguards}
    items = sorted([s for s in safeguards if alone[s["safeguard_id"]] > 0],
                   key=lambda s: -alone[s["safeguard_id"]] / s["annual_cost_usd"])
    # suffix[i] = the most the items from i onwards could ever add (each counted at its standalone value)
    suffix = [0.0] * (len(items) + 1)
    for i in range(len(items) - 1, -1, -1):
        suffix[i] = suffix[i + 1] + alone[items[i]["safeguard_id"]]
    best = {"value": 0.0, "set": []}
    explored = [0]

    def search(i: int, chosen: list[dict], cost: float, value: float) -> None:
        explored[0] += 1
        if value > best["value"]:
            best["value"], best["set"] = value, list(chosen)
        if i == len(items) or value + suffix[i] <= best["value"]:
            return                                              # bound: this branch cannot win
        item = items[i]
        if cost + item["annual_cost_usd"] <= budget:
            with_item = chosen + [item]
            search(i + 1, with_item, cost + item["annual_cost_usd"], portfolio_value(risks, with_item)[0])
        search(i + 1, chosen, cost, value)

    search(0, [], 0.0, 0.0)
    value, rows = portfolio_value(risks, best["set"])
    cost = sum(s["annual_cost_usd"] for s in best["set"])
    total_ale = sum(r["ale_usd"] for r in risks)
    g = greedy(risks, items, budget)
    g_value = portfolio_value(risks, g)[0]
    chosen_ids = {s["safeguard_id"] for s in best["set"]}
    return {
        "budget_usd": budget, "method": "exact branch and bound over include/exclude decisions",
        "selected": [{"safeguard_id": s["safeguard_id"], "name": s["name"], "annual_cost_usd": s["annual_cost_usd"],
                      "standalone_reduction_usd": round(alone[s["safeguard_id"]]), "addresses": sorted(s["effects"])} for s in best["set"]],
        "not_selected": [{"safeguard_id": s["safeguard_id"], "name": s["name"], "annual_cost_usd": s["annual_cost_usd"],
                          "standalone_reduction_usd": round(alone.get(s["safeguard_id"], 0)),
                          "reason": "does not reduce any open risk" if alone.get(s["safeguard_id"], 0) <= 0
                                    else "costs more than the whole budget" if s["annual_cost_usd"] > budget
                                    else "a different combination removes more risk for the money"}
                         for s in safeguards if s["safeguard_id"] not in chosen_ids],
        "total_cost_usd": cost, "unspent_usd": round(budget - cost),
        "ale_before_usd": round(total_ale), "ale_after_usd": round(total_ale - value), "risk_reduction_usd": round(value),
        "risk_reduction_percent": round(100 * value / total_ale, 1) if total_ale else 0.0,
        "rosi": round((value - cost) / cost, 2) if cost else 0.0,
        "rosi_formula": "(annual risk reduction - annual cost) / annual cost",
        "per_risk": sorted(rows, key=lambda r: -r["reduction_usd"]),
        "search": {"safeguards_considered": len(items), "nodes_explored": explored[0], "all_combinations": 2 ** len(items)},
        "greedy_baseline": {"selected": [s["safeguard_id"] for s in g], "risk_reduction_usd": round(g_value),
                            "cost_usd": sum(s["annual_cost_usd"] for s in g),
                            "exact_beats_greedy_by_usd": round(value - g_value)},
    }


def transfer_effect(risk_ale: float, sle: float, option: dict) -> dict:
    """What a risk-transfer option leaves the organisation carrying (M11-01)."""
    covered_per_event = max(0.0, min(sle, option["coverage_limit_usd"]) - option["deductible_usd"])
    share = covered_per_event / sle if sle else 0.0
    return {"option_id": option["option_id"], "name": option["name"], "annual_premium_usd": option["annual_premium_usd"],
            "loss_per_event_usd": round(sle), "transferred_per_event_usd": round(covered_per_event),
            "retained_per_event_usd": round(sle - covered_per_event), "retained_ale_usd": round(risk_ale * (1 - share)),
            "transferred_share": round(share, 3),
            "note": "Transfer moves the financial loss, not the accountability or the reputational damage."}

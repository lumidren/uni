"""Deterministic proof-of-exploitation (M04-02) and the anti-hallucination gate (M04-03).

A hypothesis ("this parameter might be injectable") is worth nothing. It only
becomes a finding when one of these verifiers returns `ok=True` together with
evidence a second person could reproduce. No verifier asks a language model
for an opinion; each one measures something:

    browser_xss      a real browser ran our script and called the OOB listener
    oob_callback     the server itself called the OOB listener (blind SSRF)
    sql_computed     the database computed a value that was never in our request
    sql_boolean      TRUE and FALSE conditions flip the page, repeatedly
    sql_timing       injected delays move response time; checked statistically
    state_change     server state changed in a way only the flaw allows
    differential     the same request differs only by the attacker's privilege

The Gate at the bottom is the single door to the report: evidence or discard.
"""
from __future__ import annotations

import math
import re
import statistics
from dataclasses import dataclass, field
from html.parser import HTMLParser

from ..lab import browser
from .oob import OOBListener, describe_hit


@dataclass
class Evidence:
    ok: bool
    method: str
    evidence: str
    confidence: str = "proven"       # proven | strong
    details: dict = field(default_factory=dict)

    @staticmethod
    def no(method: str, why: str) -> "Evidence":
        return Evidence(False, method, why)


# ------------------------------------------------------------------- XSS proof
class _ExecutableContext(HTMLParser):
    """Fallback when no browser exists: confirm the token sits in an executable position."""

    def __init__(self, token: str) -> None:
        super().__init__(convert_charrefs=True)
        self.token, self.hit, self._in_script = token, "", False

    def handle_starttag(self, tag, attrs):
        if tag == "script":
            self._in_script = True
        for name, value in attrs:
            if name.startswith("on") and value and self.token in value:
                self.hit = f"event handler {name} on <{tag}>"

    def handle_endtag(self, tag):
        if tag == "script":
            self._in_script = False

    def handle_data(self, data):
        if self._in_script and self.token in data and re.search(r"(fetch|Image\(\)\.src|\\u0066etch|\[.fe.\+.tch.\])", data):
            self.hit = "script element body"


def browser_xss(oob: OOBListener, url: str, token: str, body_text: str = "") -> Evidence:
    """Load the URL in a headless browser and wait for the injected script to call home."""
    if browser.find_browser():
        result = browser.visit(url, budget_ms=3500)
        hits = oob.wait(token, timeout=4.0)
        if hits:
            return Evidence(True, "headless_browser_dom_execution",
                            f"Injected script executed in {result.get('browser', 'a headless browser')} and called the "
                            f"OOB listener: {describe_hit(hits[0])}", details={"callback": hits[0]})
        return Evidence.no("headless_browser_dom_execution",
                           "page loaded in a real browser but the injected script never called back")
    parser = _ExecutableContext(token)
    try:
        parser.feed(body_text)
    except Exception:
        pass
    if parser.hit:
        return Evidence(True, "html_parser_context_proof",
                        f"No browser available. A standards HTML parser places the payload in an executable position "
                        f"({parser.hit}), unencoded.", confidence="strong")
    return Evidence.no("html_parser_context_proof", "payload is not in an executable position")


def oob_callback(oob: OOBListener, token: str, what: str, timeout: float = 5.0) -> Evidence:
    hits = oob.wait(token, timeout)
    if hits:
        return Evidence(True, "out_of_band_callback", f"{what}: {describe_hit(hits[0])}", details={"callback": hits[0]})
    return Evidence.no("out_of_band_callback", "no callback reached the OOB listener")


# ------------------------------------------------------------------ SQL proofs
def sql_computed(response_text: str, payload: str, marker: str) -> Evidence:
    """The marker is the RESULT of an expression; it must be in the response and not in the payload."""
    if marker in payload:
        return Evidence.no("sql_computed_marker", "marker is present in the payload itself, so a reflection could fake it")
    if marker in response_text:
        return Evidence(True, "sql_computed_marker",
                        f"The response contains {marker!r}, which appears nowhere in the request. The database computed "
                        f"it from 'mob'||'ius'||(7*191), proving the injected UNION SELECT ran.")
    return Evidence.no("sql_computed_marker", "computed marker absent from the response")


def page_signature(text: str) -> tuple:
    """A stable fingerprint of a page that ignores the echoed input."""
    count = re.search(r"(\d+)\s+(?:product|result|row|item)\(?s?\)?", text)
    return (int(count.group(1)) if count else -1, len(re.findall(r"<li\b", text)), len(re.findall(r"<tr\b", text)))


def sql_boolean(fetch, true_payload: str, false_payload: str, baseline_text: str, rounds: int = 3) -> Evidence:
    """TRUE must look like the baseline, FALSE must differ, and both must repeat."""
    base = page_signature(baseline_text)
    seen = []
    for _ in range(rounds):
        t, f = page_signature(fetch(true_payload)), page_signature(fetch(false_payload))
        seen.append((t, f))
        if t != base or f == base:
            return Evidence.no("sql_boolean_differential",
                               f"no consistent TRUE/FALSE split (baseline {base}, true {t}, false {f})")
    return Evidence(True, "sql_boolean_differential",
                    f"Across {rounds} rounds the TRUE condition returned the baseline page {base} and the FALSE "
                    f"condition returned {seen[0][1]} every time. The injected condition is evaluated by the database.",
                    details={"baseline": base, "rounds": seen})


def welch_t(a: list[float], b: list[float]) -> float:
    va, vb = statistics.variance(a), statistics.variance(b)
    denom = math.sqrt(va / len(a) + vb / len(b)) or 1e-9
    return (statistics.mean(b) - statistics.mean(a)) / denom


def sql_timing(timed, delay_ms: int = 350, samples: int = 4) -> Evidence:
    """Interleave zero-delay and delayed payloads and test the difference (Welch's t-test)."""
    control, delayed = [], []
    for _ in range(samples):
        control.append(timed(0))
        delayed.append(timed(delay_ms))
    diff = statistics.mean(delayed) - statistics.mean(control)
    t = welch_t(control, delayed)
    separated = min(delayed) > max(control) + delay_ms * 0.5
    stats = {"control_ms": [round(x) for x in control], "delayed_ms": [round(x) for x in delayed],
             "mean_difference_ms": round(diff), "requested_delay_ms": delay_ms, "welch_t": round(t, 1)}
    if diff >= delay_ms * 0.7 and separated and t > 6:
        return Evidence(True, "sql_timing_statistical",
                        f"Requests carrying sleep({delay_ms}) took {round(diff)} ms longer on average than identical "
                        f"requests carrying sleep(0) ({samples} interleaved samples each, Welch t = {t:.1f}, and every "
                        f"delayed sample was slower than every control sample).", details=stats)
    return Evidence.no("sql_timing_statistical", f"timing difference not significant: {stats}")


# ------------------------------------------------------------- generic proofs
def differential(description: str, condition: bool, **details) -> Evidence:
    if condition:
        return Evidence(True, "differential_response", description, details=details)
    return Evidence.no("differential_response", "responses did not differ in the way the flaw predicts")


def state_change(description: str, condition: bool, **details) -> Evidence:
    if condition:
        return Evidence(True, "server_state_change", description, details=details)
    return Evidence.no("server_state_change", "server state did not change")


# ----------------------------------------------------------------- the gate
@dataclass
class Hypothesis:
    vuln_class: str
    target: str               # "METHOD /path param"
    rationale: str            # why the planner suspected it
    source: str = "planner"


class Gate:
    """M04-03. Findings pass only with passing Evidence. Everything else is discarded and counted."""

    def __init__(self) -> None:
        self.accepted: list[dict] = []
        self.discarded: list[dict] = []

    def decide(self, hyp: Hypothesis, evidence: Evidence | None) -> bool:
        if evidence is not None and evidence.ok and len(evidence.evidence) >= 8:
            self.accepted.append({"vuln_class": hyp.vuln_class, "target": hyp.target, "method": evidence.method})
            return True
        self.discarded.append({"vuln_class": hyp.vuln_class, "target": hyp.target, "rationale": hyp.rationale,
                               "reason": evidence.evidence if evidence else "no verifier could be run"})
        return False

    def stats(self) -> dict:
        total = len(self.accepted) + len(self.discarded)
        return {"hypotheses": total, "verified": len(self.accepted), "discarded": len(self.discarded),
                "unverified_exported": 0,
                "discard_rate": round(len(self.discarded) / total, 3) if total else 0.0}

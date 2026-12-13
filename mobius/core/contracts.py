"""Contract validation for the cross-course APIs (M01, DEP-01).

A small JSON Schema validator written with the standard library, so the
platform has no dependencies. It covers the keywords our frozen schemas use:
type, required, properties, enum, const, pattern, format (uuid, date-time),
minimum, maximum, minLength, minItems, items.

A payload that fails validation is answered with HTTP 422 and the exact list
of problems, which is what the chaos tests (E08) check.
"""
from __future__ import annotations

import json
import re
from functools import lru_cache
from pathlib import Path

from .ids import UTC_RE, UUID_RE

SCHEMA_DIR = Path(__file__).parent / "schemas"

_TYPES = {
    "object": dict, "array": list, "string": str, "boolean": bool, "null": type(None),
}


@lru_cache(maxsize=None)
def schema(name: str) -> dict:
    return json.loads((SCHEMA_DIR / f"{name}.schema.json").read_text(encoding="utf-8"))


def _type_ok(value, expected: str) -> bool:
    if expected == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if expected == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    return isinstance(value, _TYPES[expected])


def _check(value, rules: dict, path: str, errors: list[str]) -> None:
    expected = rules.get("type")
    if expected is not None:
        allowed = expected if isinstance(expected, list) else [expected]
        if not any(_type_ok(value, t) for t in allowed):
            errors.append(f"{path or '$'}: expected {' or '.join(allowed)}, got {type(value).__name__}")
            return
    if value is None:
        return
    if "const" in rules and value != rules["const"]:
        errors.append(f"{path}: must be {json.dumps(rules['const'])}")
    if "enum" in rules and value not in rules["enum"]:
        errors.append(f"{path}: {value!r} is not one of {rules['enum']}")
    if isinstance(value, str):
        if len(value) < rules.get("minLength", 0):
            errors.append(f"{path}: shorter than {rules['minLength']} characters")
        if "pattern" in rules and not re.search(rules["pattern"], value):
            errors.append(f"{path}: {value!r} does not match the required pattern")
        fmt = rules.get("format")
        if fmt == "uuid" and not UUID_RE.match(value):
            errors.append(f"{path}: {value!r} is not a UUID")
        if fmt == "date-time" and not UTC_RE.match(value):
            errors.append(f"{path}: {value!r} is not a UTC timestamp like 2026-12-13T10:15:30.123Z")
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        if "minimum" in rules and value < rules["minimum"]:
            errors.append(f"{path}: {value} is below the minimum {rules['minimum']}")
        if "maximum" in rules and value > rules["maximum"]:
            errors.append(f"{path}: {value} is above the maximum {rules['maximum']}")
    if isinstance(value, list):
        if len(value) < rules.get("minItems", 0):
            errors.append(f"{path}: needs at least {rules['minItems']} item(s)")
        if "items" in rules:
            for i, item in enumerate(value):
                _check(item, rules["items"], f"{path}[{i}]", errors)
    if isinstance(value, dict):
        for name in rules.get("required", []):
            if name not in value:
                errors.append(f"{path + '.' if path else ''}{name}: required field is missing")
        for name, sub in rules.get("properties", {}).items():
            if name in value:
                _check(value[name], sub, f"{path + '.' if path else ''}{name}", errors)


def validate(name: str, payload) -> list[str]:
    """Returns a list of problems. An empty list means the payload is valid."""
    errors: list[str] = []
    _check(payload, schema(name), "", errors)
    return errors


def validate_finding(payload) -> list[str]:
    """Schema check plus the anti-hallucination rule: no proof, no entry (M01-04, M04-03)."""
    errors = validate("finding", payload)
    if isinstance(payload, dict) and not errors:
        if payload.get("verified") is not True:
            errors.append("verified: only verified findings are accepted")
        if payload["domain"] == "chain" and len(payload["chain_steps"]) < 2:
            errors.append("chain_steps: a chain needs at least two ordered steps")
        orders = [s["order"] for s in payload["chain_steps"]]
        if orders != sorted(orders) or len(set(orders)) != len(orders):
            errors.append("chain_steps: steps must be ordered 1, 2, 3 ... with no repeats")
    return errors


def validate_incident(payload) -> list[str]:
    errors = validate("incident", payload)
    if isinstance(payload, dict) and not errors:
        t = payload["timeline"]
        order = [t.get("attack_start_utc"), t["detected_utc"], t.get("contained_utc"), t.get("recovered_utc")]
        known = [x for x in order if x]
        if known != sorted(known):
            errors.append("timeline: attack_start <= detected <= contained <= recovered must hold")
    return errors


# ---------------------------------------------------------------- SARIF 2.1.0
def validate_sarif(doc) -> list[str]:
    """Structural check of the SARIF 2.1.0 fields that consumers rely on."""
    errors: list[str] = []
    if not isinstance(doc, dict):
        return ["$: SARIF document must be a JSON object"]
    if doc.get("version") != "2.1.0":
        errors.append("version: must be \"2.1.0\"")
    runs = doc.get("runs")
    if not isinstance(runs, list) or not runs:
        return errors + ["runs: must be a non-empty array"]
    for r, run in enumerate(runs):
        driver = (run.get("tool") or {}).get("driver") or {}
        if not driver.get("name"):
            errors.append(f"runs[{r}].tool.driver.name: required")
        rule_ids = {rule.get("id") for rule in driver.get("rules", [])}
        results = run.get("results")
        if not isinstance(results, list):
            errors.append(f"runs[{r}].results: must be an array")
            continue
        for i, res in enumerate(results):
            where = f"runs[{r}].results[{i}]"
            if not (res.get("message") or {}).get("text"):
                errors.append(f"{where}.message.text: required")
            if not res.get("ruleId"):
                errors.append(f"{where}.ruleId: required")
            elif rule_ids and res["ruleId"] not in rule_ids:
                errors.append(f"{where}.ruleId: {res['ruleId']!r} is not declared in tool.driver.rules")
            if res.get("level") not in ("error", "warning", "note", "none"):
                errors.append(f"{where}.level: must be error, warning, note or none")
            if not res.get("locations"):
                errors.append(f"{where}.locations: at least one location is required")
            props = res.get("properties") or {}
            if props.get("verified") is not True:
                errors.append(f"{where}.properties.verified: only verified results are accepted")
    return errors


def sarif_to_findings(doc: dict) -> list[dict]:
    """Mobius embeds the full finding in each SARIF result, so ingestion is lossless."""
    out = []
    for run in doc.get("runs", []):
        for res in run.get("results", []):
            finding = (res.get("properties") or {}).get("mobius_finding")
            if finding:
                out.append(finding)
    return out

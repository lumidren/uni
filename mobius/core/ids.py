"""Identifiers and timestamps used by every subsystem (DEP-01 schema freeze).

Rules that never change:
  * every record id is a UUID string
  * every timestamp is UTC, ISO 8601, millisecond precision, ending in "Z"
  * one exercise is tied together by one `exercise_run_id`
"""
from __future__ import annotations

import re
import secrets
import uuid
from datetime import datetime, timedelta, timezone

NAMESPACE = uuid.UUID("6d6f6269-7573-4d6f-8269-757300000001")  # fixed, so seeded ids are stable

UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,6})?Z$")
RUN_RE = re.compile(r"^run-\d{8}-[a-z0-9]{6}$")


def new_id() -> str:
    return str(uuid.uuid4())


def stable_id(name: str) -> str:
    """Same name always gives the same UUID (used for the seeded company)."""
    return str(uuid.uuid5(NAMESPACE, name))


def now() -> datetime:
    return datetime.now(timezone.utc)


def to_utc(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond // 1000:03d}Z"


def now_utc() -> str:
    return to_utc(now())


def parse_utc(text: str) -> datetime:
    if not isinstance(text, str) or not UTC_RE.match(text):
        raise ValueError(f"not a UTC timestamp: {text!r}")
    body = text[:-1]
    if "." in body:
        head, frac = body.split(".")
        body = f"{head}.{frac[:6].ljust(6, '0')}"
        return datetime.strptime(body, "%Y-%m-%dT%H:%M:%S.%f").replace(tzinfo=timezone.utc)
    return datetime.strptime(body, "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)


def seconds_between(start_utc: str, end_utc: str) -> float:
    return round((parse_utc(end_utc) - parse_utc(start_utc)).total_seconds(), 3)


def plus_seconds(utc: str, seconds: float) -> str:
    return to_utc(parse_utc(utc) + timedelta(seconds=seconds))


def new_run_id() -> str:
    alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
    tail = "".join(secrets.choice(alphabet) for _ in range(6))
    return f"run-{now().strftime('%Y%m%d')}-{tail}"


def is_uuid(text: object) -> bool:
    return isinstance(text, str) and bool(UUID_RE.match(text))

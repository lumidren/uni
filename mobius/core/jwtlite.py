"""Minimal JSON Web Token helpers (HS256 and the dangerous "none"), standard library only.

Shared by the lab's mobile API (which uses them badly, on purpose) and by the
Red engine (which forges tokens to prove the weakness).
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def unb64url(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def encode(claims: dict, secret: str, alg: str = "HS256") -> str:
    head = b64url(json.dumps({"alg": alg, "typ": "JWT"}, separators=(",", ":")).encode())
    body = b64url(json.dumps(claims, separators=(",", ":")).encode())
    if alg.lower() == "none":
        return f"{head}.{body}."
    sig = b64url(hmac.new(secret.encode(), f"{head}.{body}".encode(), hashlib.sha256).digest())
    return f"{head}.{body}.{sig}"


def decode_unverified(token: str) -> tuple[dict, dict]:
    head, body, _sig = token.split(".")
    return json.loads(unb64url(head)), json.loads(unb64url(body))


def signature_ok(token: str, secret: str) -> bool:
    try:
        head, body, sig = token.split(".")
        want = b64url(hmac.new(secret.encode(), f"{head}.{body}".encode(), hashlib.sha256).digest())
        return hmac.compare_digest(want, sig)
    except ValueError:
        return False

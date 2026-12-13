"""The Red agent's working memory (M03-01) and context compression (OQ-02).

A multi-step attack only works if step 4 remembers what step 1 learned. The
memory keeps:
  * endpoints    every route and parameter discovered so far
  * sessions     cookies, JWTs and accounts the agent created
  * secrets      keys and tokens leaked by the target
  * capabilities attack primitives that have been PROVEN (the chain planner's input)
  * failures     payloads that did not work, so they are never tried again
  * notes        a bounded log of compressed observations

Compression: a 40 KB HTML page is never stored. `summarise()` keeps the dozen
facts that matter (status, size, title, forms, error text, security headers),
which is about 60 tokens. The note log is capped, and older notes are folded
into counters, so the "context window" cannot grow without limit.
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import asdict, dataclass, field

from ..core.llm import estimate_tokens

MAX_NOTES = 120
ERROR_SIGNS = re.compile(r"(SQLITE_ERROR|SQL syntax|syntax error|ORA-\d+|Traceback|Exception|stack trace|unterminated)", re.I)


@dataclass
class Param:
    name: str
    location: str            # query | form | json | path | header
    example: str = ""


@dataclass
class Endpoint:
    method: str
    path: str
    params: list = field(default_factory=list)
    source: str = "crawl"    # crawl | form | script | openapi | capture | wordlist | robots
    needs_auth: bool | None = None
    content: str = "query"   # query | form | json
    note: str = ""

    @property
    def key(self) -> str:
        return f"{self.method} {self.path}"

    def param(self, name: str) -> Param | None:
        return next((p for p in self.params if p.name == name), None)


def summarise(resp) -> str:
    """Turn a full HTTP response into one short line for the agent's notes."""
    text = resp.text
    title = re.search(r"<title>(.*?)</title>", text, re.I | re.S)
    error = ERROR_SIGNS.search(text)
    forms = len(re.findall(r"<form\b", text, re.I))
    hdr = resp.headers
    flags = []
    if "x-frame-options" not in hdr and "frame-ancestors" not in hdr.get("content-security-policy", ""):
        flags.append("no-frame-protection")
    if hdr.get("access-control-allow-origin"):
        flags.append(f"acao={hdr['access-control-allow-origin'][:30]}")
    for cookie in resp.set_cookies:
        attrs = cookie.lower()
        flags.append(f"cookie:{cookie.split('=')[0]}" + ("" if "httponly" in attrs else ":no-httponly"))
    parts = [f"{resp.status}", f"{len(resp.body)}b", f"{resp.elapsed_ms:.0f}ms"]
    if title:
        parts.append(f"title={title.group(1).strip()[:40]!r}")
    if forms:
        parts.append(f"forms={forms}")
    if error:
        parts.append(f"error={error.group(1)}")
    if resp.blocked_by:
        parts.append(f"blocked={resp.blocked_by}")
    return " ".join(parts + flags)


class Memory:
    def __init__(self) -> None:
        self.endpoints: dict[str, Endpoint] = {}
        self.sessions: dict[str, dict] = {}
        self.secrets: dict[str, dict] = {}
        self.capabilities: dict[str, dict] = {}
        self.failed: dict[str, dict] = {}
        self.notes: list[str] = []
        self.folded_notes = 0
        self.raw_bytes_seen = 0

    # -- endpoints ----------------------------------------------------------
    def add_endpoint(self, ep: Endpoint) -> Endpoint:
        known = self.endpoints.get(ep.key)
        if known is None:
            self.endpoints[ep.key] = ep
            return ep
        for p in ep.params:                     # merge newly seen parameters and better example values
            old = known.param(p.name)
            if not old:
                known.params.append(p)
            elif p.example and not old.example:
                old.example = p.example
        if known.needs_auth is None:
            known.needs_auth = ep.needs_auth
        return known

    def find(self, *, has_param: str | None = None, path_like: str | None = None) -> list[Endpoint]:
        out = []
        for ep in self.endpoints.values():
            if has_param and not ep.param(has_param):
                continue
            if path_like and not re.search(path_like, ep.path, re.I):
                continue
            out.append(ep)
        return out

    # -- observations -------------------------------------------------------
    def observe(self, label: str, resp) -> str:
        self.raw_bytes_seen += len(resp.body)
        line = f"{label}: {summarise(resp)}"
        self.notes.append(line)
        if len(self.notes) > MAX_NOTES:
            drop = len(self.notes) - MAX_NOTES
            self.folded_notes += drop
            self.notes = self.notes[drop:]
        return line

    def note(self, text: str) -> None:
        self.notes.append(text[:300])

    # -- failures (loop prevention, M03-04) ----------------------------------
    @staticmethod
    def _hash(target: str, payload: str) -> str:
        return hashlib.sha256(f"{target}|{payload}".encode()).hexdigest()[:16]

    def failed_before(self, target: str, payload: str) -> bool:
        return self._hash(target, payload) in self.failed

    def remember_failure(self, target: str, payload: str, reason: str) -> None:
        self.failed[self._hash(target, payload)] = {"target": target, "payload": payload[:120], "reason": reason}

    # -- capabilities (inputs of the chain planner) ---------------------------
    def grant(self, capability: str, /, **details) -> None:
        self.capabilities.setdefault(capability, {}).update(details)

    def has(self, *names: str) -> bool:
        return all(n in self.capabilities for n in names)

    # -- export -------------------------------------------------------------
    def snapshot(self) -> dict:
        notes_tokens = estimate_tokens("\n".join(self.notes))
        raw_tokens = max(1, self.raw_bytes_seen // 4)
        return {
            "endpoints": [asdict(e) for e in self.endpoints.values()],
            "sessions": {name: {k: (v if k not in ("password",) else "***") for k, v in s.items()}
                         for name, s in self.sessions.items()},
            "secrets": {k: {"source": v["source"], "preview": str(v["value"])[:6] + "..."} for k, v in self.secrets.items()},
            "capabilities": self.capabilities,
            "failed_payloads": list(self.failed.values())[-40:],
            "failed_count": len(self.failed),
            "notes": self.notes[-40:],
            "context": {"notes_kept": len(self.notes), "notes_folded_away": self.folded_notes,
                        "notes_tokens": notes_tokens, "raw_tokens_if_uncompressed": raw_tokens,
                        "compression_ratio": round(raw_tokens / notes_tokens, 1) if notes_tokens else 0},
        }

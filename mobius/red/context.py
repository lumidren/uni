"""Reflection and parser-context inspector (M03-02).

Sending `<script>alert(1)</script>` everywhere is what a thin scanner does.
This module answers two questions first:

  1. WHERE did my input land?   HTML text, an attribute value, a JavaScript
                                string, a comment, or nowhere.
  2. WHICH characters survived? The server may encode < > but forget the
                                quote, or escape nothing inside a script.

Only then is a payload built for exactly that context (see payloads.py).
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

PROBE_CHARS = ["<", ">", '"', "'", "\\", "`"]


@dataclass
class Sink:
    kind: str                 # html_text | html_attr | js_string | js_code | html_comment
    quote: str = ""           # the quote character that encloses the value, if any
    tag: str = ""
    attr: str = ""
    survives: dict = field(default_factory=dict)   # char -> True if it came back unmodified

    def describe(self) -> str:
        where = {"html_text": "HTML body text", "html_attr": f"attribute {self.attr or '?'} of <{self.tag or '?'}>",
                 "js_string": f"JavaScript string delimited by {self.quote}", "js_code": "JavaScript code",
                 "html_comment": "HTML comment"}[self.kind]
        raw = "".join(c for c, ok in self.survives.items() if ok) or "none"
        return f"{where}; unmodified special characters: {raw}"


def _js_string_state(js: str) -> str:
    """Walk JavaScript and return the open quote at the end ('' if not inside a string)."""
    quote, i = "", 0
    while i < len(js):
        ch = js[i]
        if quote:
            if ch == "\\":
                i += 2
                continue
            if ch == quote:
                quote = ""
        elif ch in "'\"`":
            quote = ch
        elif js.startswith("//", i):
            nl = js.find("\n", i)
            i = len(js) if nl == -1 else nl
            continue
        i += 1
    return quote


def classify(body: str, pos: int) -> Sink:
    before = body[:pos]
    low = before.lower()
    open_script, close_script = low.rfind("<script"), low.rfind("</script")
    if open_script > close_script:
        tag_end = body.find(">", open_script)
        if tag_end != -1 and tag_end < pos:
            quote = _js_string_state(body[tag_end + 1:pos])
            return Sink("js_string", quote) if quote else Sink("js_code")
    if before.rfind("<!--") > before.rfind("-->"):
        return Sink("html_comment")
    lt, gt = before.rfind("<"), before.rfind(">")
    if lt > gt:                                         # inside a tag: find the attribute and its quote
        tag_text = before[lt:]
        tag = re.match(r"<\s*([a-zA-Z0-9]+)", tag_text)
        quote, attr = "", ""
        for m in re.finditer(r"([\w:-]+)\s*=\s*(\"[^\"]*$|'[^']*$|[^\s\"'>]*$)", tag_text):
            attr = m.group(1)
            quote = m.group(2)[0] if m.group(2)[:1] in "\"'" else ""
        return Sink("html_attr", quote, tag.group(1).lower() if tag else "", attr.lower())
    return Sink("html_text")


def find_sinks(body: str, marker: str) -> list[Sink]:
    return [classify(body, m.start()) for m in re.finditer(re.escape(marker), body)]


def measure_survival(body: str, start_marker: str, end_marker: str, sink_index: int = 0) -> dict:
    """Given a reflected `start + probe chars + end`, report which characters survived raw."""
    spans = [m for m in re.finditer(re.escape(start_marker) + r"(.*?)" + re.escape(end_marker), body, re.S)]
    if not spans:
        return {}
    got = spans[min(sink_index, len(spans) - 1)].group(1)
    return {ch: ch in got for ch in PROBE_CHARS}


def sql_context(error_text: str) -> str | None:
    """Recognise a SQL engine from an error message (used to pick dialect-correct payloads)."""
    if re.search(r"SQLITE_ERROR|sqlite3?\.|near \".*\": syntax error|unrecognized token", error_text, re.I):
        return "sqlite"
    if re.search(r"You have an error in your SQL syntax|MySQL", error_text, re.I):
        return "mysql"
    if re.search(r"PostgreSQL|pg_query|syntax error at or near", error_text, re.I):
        return "postgres"
    if re.search(r"ORA-\d{5}", error_text):
        return "oracle"
    return None

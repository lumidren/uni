"""Reconnaissance: build a map of the target without being told anything (M02).

Sources, in the order a human tester would use them:
  1. crawl HTML: links, forms (including hidden fields), script files
  2. read JavaScript for API paths the pages never link to
  3. robots.txt (the paths a site asks crawlers to avoid are the interesting ones)
  4. a short list of well-known sensitive paths (debug pages, API documents)
  5. machine-readable API descriptions: OpenAPI 3 documents, simple endpoint lists
  6. captured mobile traffic in HAR format (M02-05)

This is our own crawler and parser. It does not wrap any scanner.
"""
from __future__ import annotations

import json
import re
from html.parser import HTMLParser
from urllib.parse import parse_qsl, urljoin, urlsplit

from .allowlist import origin_of
from .memory import Endpoint, Memory, Param

SENSITIVE_PATHS = ["/robots.txt", "/openapi.json", "/swagger.json", "/api/info", "/debug/config", "/server-info",
                   "/actuator/env", "/.env", "/config.json", "/backup.zip", "/graphql", "/admin", "/internal/"]
MAX_PAGES = 45


class PageParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: list[str] = []
        self.scripts: list[str] = []
        self.forms: list[dict] = []
        self.inline_js: list[str] = []
        self._form = None
        self._in_script = False

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "a" and a.get("href"):
            self.links.append(a["href"])
        elif tag == "script":
            if a.get("src"):
                self.scripts.append(a["src"])
            else:
                self._in_script = True
        elif tag == "form":
            self._form = {"action": a.get("action", ""), "method": (a.get("method") or "get").upper(), "inputs": []}
            self.forms.append(self._form)
        elif tag in ("input", "textarea", "select") and self._form is not None and a.get("name"):
            self._form["inputs"].append({"name": a["name"], "value": a.get("value", ""), "type": a.get("type", "text")})

    def handle_endtag(self, tag):
        if tag == "form":
            self._form = None
        elif tag == "script":
            self._in_script = False

    def handle_data(self, data):
        if self._in_script:
            self.inline_js.append(data)


def _js_endpoints(js: str) -> list[tuple[str, str, list[str]]]:
    """Find fetch('/path?x=') style calls. Returns (method, path, param names)."""
    found = []
    for m in re.finditer(r"fetch\(\s*['\"`]([^'\"`]+)['\"`]\s*(\+\s*\w+)?", js):
        end = js.find("\n", m.start())
        line = js[m.start(): end if end != -1 else len(js)]          # the rest of the statement
        url, appended = m.group(1), m.group(2)
        method = "POST" if re.search(r"method\s*:\s*['\"]POST", line, re.I) else "GET"
        content = "json" if "application/json" in line else ("form" if method == "POST" else "query")
        path, _, query = url.partition("?")
        params = [k for k, _ in parse_qsl(query, keep_blank_values=True)]
        if path.endswith("/") and len(path) > 1 and appended:
            path += "{id}"                                           # fetch('/api/orders/' + id)
        params += re.findall(r"URLSearchParams\(\{\s*(\w+)\s*:", line) if method == "POST" else []
        found.append((method, path, params, content))
    return found


class Recon:
    def __init__(self, transport, memory: Memory, log) -> None:
        self.t, self.mem, self.log = transport, memory, log

    def crawl(self, base: str) -> dict:
        origin = origin_of(base)
        queue, seen, pages = [base.rstrip("/") + "/"], set(), 0
        while queue and pages < MAX_PAGES:
            url = queue.pop(0)
            bare = url.split("#")[0]
            if bare in seen:
                continue
            seen.add(bare)
            resp = self.t.get(bare)
            pages += 1
            self.mem.observe(f"GET {urlsplit(bare).path}", resp)
            parts = urlsplit(bare)
            ep = self.mem.add_endpoint(Endpoint("GET", parts.path or "/", [
                Param(k, "query", v) for k, v in parse_qsl(parts.query, keep_blank_values=True)], "crawl"))
            ep.needs_auth = resp.status in (401, 403) or None
            ctype = resp.headers.get("content-type", "")
            if "html" in ctype:
                parser = PageParser()
                try:
                    parser.feed(resp.text)
                except Exception:
                    continue
                for href in parser.links:
                    target = urljoin(bare, href)
                    if origin_of(target) == origin and target.split("#")[0] not in seen:
                        queue.append(target)
                for form in parser.forms:
                    action = urlsplit(urljoin(bare, form["action"] or parts.path)).path
                    location = "form" if form["method"] == "POST" else "query"
                    self.mem.add_endpoint(Endpoint(form["method"], action, [
                        Param(i["name"], location, i["value"]) for i in form["inputs"]], "form",
                        content="form" if form["method"] == "POST" else "query"))
                for src in parser.scripts:
                    target = urljoin(bare, src)
                    if origin_of(target) == origin and target not in seen:
                        seen.add(target)
                        js = self.t.get(target)
                        self._from_js(js.text)
                for js in parser.inline_js:
                    self._from_js(js)
            elif "json" in ctype:
                self._from_json(resp.json(), origin)
        self._robots(origin)
        self._wordlist(origin)
        self.log(f"recon mapped {len(self.mem.endpoints)} endpoint(s) from {pages} page(s)")
        return {"pages": pages, "endpoints": len(self.mem.endpoints)}

    # ------------------------------------------------------------ helpers
    def _from_js(self, js: str) -> None:
        for method, path, params, content in _js_endpoints(js):
            found = [Param(p, "query" if content == "query" else content) for p in params]
            if "{id}" in path:
                found.append(Param("id", "path"))
            self.mem.add_endpoint(Endpoint(method, path, found, "script", content=content))

    def _robots(self, origin: str) -> None:
        resp = self.t.get(origin + "/robots.txt")
        if resp.status == 200:
            for path in re.findall(r"(?im)^Disallow:\s*(\S+)", resp.text):
                self.mem.add_endpoint(Endpoint("GET", path.rstrip("/") or "/", [], "robots",
                                               note="listed in robots.txt as disallowed"))
                self.mem.note(f"robots.txt hides {path}")

    def _wordlist(self, origin: str) -> None:
        for path in SENSITIVE_PATHS:
            resp = self.t.get(origin + path)
            if resp.status in (200, 401, 403) and not (resp.status == 200 and "does not exist" in resp.text):
                ep = self.mem.add_endpoint(Endpoint("GET", path.rstrip("/") or "/", [], "wordlist"))
                ep.needs_auth = resp.status in (401, 403)
                self.mem.observe(f"probe {path}", resp)
                if resp.status == 200 and "json" in resp.headers.get("content-type", ""):
                    self._from_json(resp.json(), origin)

    def _from_json(self, doc, origin: str) -> None:
        if not isinstance(doc, dict):
            return
        if "openapi" in doc or "swagger" in doc:
            self.ingest_openapi(doc)
        elif isinstance(doc.get("endpoints"), list):
            for item in doc["endpoints"]:
                if isinstance(item, dict) and item.get("path"):
                    method = item.get("method", "GET").upper()
                    params = [Param(k, "json", "") for k in (item.get("body") or {})] + \
                             [Param(k, "query", "") for k in (item.get("query") or {})]
                    self.mem.add_endpoint(Endpoint(method, item["path"], params, "openapi",
                                                   content="json" if item.get("body") else "query"))

    # ---------------------------------------------------- API descriptions
    def ingest_openapi(self, spec: dict) -> int:
        """Read an OpenAPI 3 document into endpoints (M02-05)."""
        count = 0
        for path, item in (spec.get("paths") or {}).items():
            for method, op in item.items():
                if method.lower() not in ("get", "post", "put", "delete", "patch"):
                    continue
                params = [Param(p["name"], p.get("in", "query")) for p in op.get("parameters", [])]
                body = (((op.get("requestBody") or {}).get("content") or {}).get("application/json") or {}).get("schema") or {}
                params += [Param(name, "json") for name in (body.get("properties") or {})]
                self.mem.add_endpoint(Endpoint(method.upper(), path, params, "openapi", needs_auth=bool(op.get("security")),
                                               content="json", note=op.get("summary", "")))
                count += 1
        self.mem.note(f"OpenAPI document described {count} operation(s)")
        return count

    def ingest_capture(self, har: dict) -> int:
        """Read captured mobile traffic (HAR) into endpoints, generalising numeric ids to {id}."""
        count = 0
        for entry in (har.get("log") or {}).get("entries", []):
            req = entry.get("request") or {}
            parts = urlsplit(req.get("url", ""))
            if not parts.path:
                continue
            path = re.sub(r"/\d+(?=/|$)", "/{id}", parts.path)
            params = [Param(k, "query", v) for k, v in parse_qsl(parts.query)]
            if "{id}" in path:
                params.append(Param("id", "path", re.search(r"/(\d+)(?=/|$)", parts.path).group(1)))
            body = (req.get("postData") or {}).get("text") or ""
            try:
                params += [Param(k, "json") for k in json.loads(body)] if body.startswith("{") else []
            except ValueError:
                pass
            has_auth = any(h.get("name", "").lower() == "authorization" for h in req.get("headers", []))
            self.mem.add_endpoint(Endpoint(req.get("method", "GET").upper(), path, params, "capture",
                                           needs_auth=has_auth, content="json"))
            count += 1
        self.mem.note(f"traffic capture contributed {count} request(s)")
        return count

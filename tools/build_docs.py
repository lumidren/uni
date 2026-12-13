"""Build the explanation PDFs from the plain HTML sources in docs/src.

    py tools/build_docs.py            build every document
    py tools/build_docs.py red        build only the sources whose file name contains "red"

Each source is an HTML fragment that starts with one comment line:

    <!-- file: Mobius-1-Platform-Guide | title: ... | subtitle: ... -->

The script adds the shared plain style and the title block, fills in the tables that are generated
from project data (so the documents cannot drift away from the code), and prints the page to
docs/pdf with the Edge or Chrome that is already installed.
"""
from __future__ import annotations

import ast
import html
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
from html2pdf import html_to_pdf  # noqa: E402

SRC, OUT = ROOT / "docs" / "src", ROOT / "docs" / "pdf"

STYLE = """
@page { size: A4; margin: 2cm 2.1cm 2cm 2.1cm; @bottom-center { content: counter(page); font-family: Calibri, Arial, sans-serif; font-size: 9pt; color: #555; } }
* { box-sizing: border-box; }
body { font-family: Calibri, Carlito, Arial, sans-serif; font-size: 11pt; line-height: 1.42; color: #111; margin: 0; }
.title { font-size: 26pt; font-weight: 700; line-height: 1.15; margin: 0 0 4pt; }
.subtitle { font-size: 13pt; color: #333; margin: 0 0 10pt; }
.meta { font-size: 10.5pt; color: #333; margin: 0 0 18pt; padding-bottom: 10pt; border-bottom: 1px solid #999; }
h1 { font-size: 17pt; margin: 22pt 0 6pt; page-break-after: avoid; }
h2 { font-size: 13.5pt; margin: 16pt 0 4pt; page-break-after: avoid; }
h3 { font-size: 11.5pt; margin: 12pt 0 3pt; page-break-after: avoid; }
h1.newpage { page-break-before: always; margin-top: 0; }
p { margin: 0 0 7pt; }
ul, ol { margin: 0 0 8pt; padding-left: 20pt; }
li { margin-bottom: 3pt; }
code, .mono { font-family: Consolas, "Courier New", monospace; font-size: 9.5pt; }
pre { font-family: Consolas, "Courier New", monospace; font-size: 9pt; background: #f3f3f3; border: 1px solid #ccc; padding: 6pt 8pt; margin: 0 0 9pt;
      white-space: pre-wrap; word-break: break-word; page-break-inside: avoid; }
table { border-collapse: collapse; width: 100%; margin: 4pt 0 10pt; font-size: 9.5pt; }
th, td { border: 1px solid #888; padding: 3pt 5pt; text-align: left; vertical-align: top; }
th { background: #e9e9e9; }
tr { page-break-inside: avoid; }
td.n, th.n { text-align: right; white-space: nowrap; }
figure { margin: 8pt 0 12pt; page-break-inside: avoid; }
figure img { width: 100%; border: 1px solid #777; display: block; }
figcaption { font-size: 9.5pt; color: #333; margin-top: 3pt; }
.q { font-weight: 700; margin: 10pt 0 2pt; page-break-after: avoid; }
.a { margin: 0 0 6pt; }
.say { border-left: 3px solid #777; padding: 2pt 0 2pt 9pt; margin: 4pt 0 9pt; color: #222; }
.box { border: 1px solid #888; padding: 6pt 9pt; margin: 6pt 0 10pt; page-break-inside: avoid; }
.small { font-size: 9.5pt; color: #333; }
.toc p { margin: 0 0 2pt; }
h2.mod { font-size: 13pt; margin: 18pt 0 6pt; padding-bottom: 3pt; border-bottom: 1px solid #999; page-break-after: avoid; }
.feat { border: 1px solid #c8c8c8; padding: 7pt 10pt 4pt; margin: 0 0 9pt; page-break-inside: avoid; }
.feat h3 { margin: 0 0 4pt; font-size: 11.5pt; }
.feat .fid { font-family: Consolas, "Courier New", monospace; font-size: 9.5pt; background: #e8e8e8; padding: 1pt 4pt; margin-right: 3pt; }
.feat .pri { float: right; font-size: 8.5pt; color: #555; font-weight: 400; }
.feat .lbl { font-weight: 700; font-size: 9.5pt; margin: 4pt 0 1pt; }
.feat ol { margin: 0 0 5pt; } .feat li { margin-bottom: 1pt; }
.feat .where { font-size: 9pt; color: #333; margin-bottom: 4pt; }
.feat .q { margin: 4pt 0 1pt; } .feat .a { margin: 0 0 4pt; }
.codehead { font-family: Consolas, "Courier New", monospace; font-size: 8pt; color: #444; background: #e4e4e4; border: 1px solid #bbb; border-bottom: none; padding: 2pt 6pt; margin-top: 6pt; page-break-after: avoid; }
pre.code { font-size: 7.6pt; line-height: 1.32; margin-top: 0; page-break-inside: auto; }
.cmd { font-family: Consolas, "Courier New", monospace; font-size: 9pt; background: #f3f3f3; border: 1px solid #ccc; padding: 5pt 8pt; margin: 0 0 8pt; white-space: pre-wrap; word-break: break-word; }
"""


def srs_table() -> str:
    data = json.loads((ROOT / "mobius" / "data" / "srs_traceability.json").read_text(encoding="utf-8"))
    rows = "".join(
        f"<tr><td class='mono'>{f['id']}</td><td>{html.escape(f['name'])}</td><td>{f['priority']}</td>"
        f"<td class='mono'>{html.escape(f['code'])}</td><td class='mono'>{html.escape(f['test'])}</td><td>{html.escape(f['ui'])}</td></tr>"
        for f in data["features"])
    return ("<table><tr><th>ID</th><th>Feature</th><th>Pri.</th><th>Where the code is</th><th>Test that proves it</th>"
            f"<th>Where to see it</th></tr>{rows}</table>")


def srs_rows(prefixes: str) -> str:
    wanted = tuple(p.strip() for p in prefixes.split(","))
    data = json.loads((ROOT / "mobius" / "data" / "srs_traceability.json").read_text(encoding="utf-8"))
    rows = "".join(
        f"<tr><td class='mono'>{f['id']}</td><td>{html.escape(f['name'])}</td><td class='mono'>{html.escape(f['test'])}</td>"
        f"<td>{html.escape(f['ui'])}</td></tr>" for f in data["features"] if f["id"].startswith(wanted))
    return f"<table><tr><th>ID</th><th>Feature</th><th>Test that proves it</th><th>Where to see it</th></tr>{rows}</table>"


def code(spec: str) -> str:
    """{{CODE:path#Name}} or {{CODE:path#Class.method}}: the exact source of that function, class or constant,
    read from the repository at build time, so an excerpt can never drift away from the code."""
    path, _, name = spec.strip().partition("#")
    source = (ROOT / path).read_text(encoding="utf-8")
    lines = source.splitlines()
    first, last = 1, len(lines)
    if name:
        scope = ast.parse(source).body
        node = None
        for part in name.split("."):
            node = next((n for n in scope if getattr(n, "name", None) == part
                         or (isinstance(n, (ast.Assign, ast.AnnAssign)) and part in [getattr(t, "id", None) for t in (n.targets if isinstance(n, ast.Assign) else [n.target])])), None)
            if node is None:
                raise SystemExit(f"{{{{CODE:{spec}}}}}: {part} not found")
            scope = getattr(node, "body", [])
        first = min([node.lineno] + [d.lineno for d in getattr(node, "decorator_list", [])])
        last = node.end_lineno
    body = "\n".join(lines[first - 1:last])
    label = f"{path}  ·  lines {first}-{last}"
    return f"<div class='codehead'>{html.escape(label)}</div><pre class='code'>{html.escape(body)}</pre>"


def files(folder: str) -> str:
    """{{FILES:folder}}: every Python file in that folder with its size and the first line of its docstring."""
    rows = []
    for path in sorted((ROOT / folder.strip()).glob("*.py")):
        text = path.read_text(encoding="utf-8")
        doc = (ast.get_docstring(ast.parse(text)) or "").split("\n")[0]
        if path.name == "__init__.py" and not doc:
            continue
        rows.append(f"<tr><td class='mono'>{path.name}</td><td class='n'>{len(text.splitlines())}</td><td>{html.escape(doc)}</td></tr>")
    return f"<table><tr><th>File</th><th class='n'>Lines</th><th>What it is</th></tr>{''.join(rows)}</table>"


def features() -> str:
    """{{FEATURES}}: every SRS feature with what it is, how it works in steps, where to show it, and the likely question."""
    data = json.loads((ROOT / "mobius" / "data" / "srs_traceability.json").read_text(encoding="utf-8"))["features"]
    notes = json.loads((SRC / "feature-notes.json").read_text(encoding="utf-8"))
    missing = [f["id"] for f in data if f["id"] not in notes]
    if missing:
        raise SystemExit(f"feature notes missing for {missing}")
    out, module = [], None
    for f in data:
        n = notes[f["id"]]
        if f["module"] != module:
            module = f["module"]
            out.append(f"<h2 class='mod'>{html.escape(module)}</h2>")
        steps = "".join(f"<li>{html.escape(x)}</li>" for x in n["steps"])
        out.append(
            f"<div class='feat'><h3><span class='fid'>{f['id']}</span> {html.escape(f['name'])} <span class='pri'>{f['priority']}</span></h3>"
            f"<p>{html.escape(n['what'])}</p><p class='lbl'>How it works</p><ol>{steps}</ol>"
            f"<p class='where'><b>Show it:</b> {html.escape(n['show'])}<br><b>Code:</b> <span class='mono'>{html.escape(f['code'])}</span>"
            f" &nbsp;·&nbsp; <b>Proven by:</b> <span class='mono'>{html.escape(f['test'])}</span></p>"
            f"<p class='q'>Likely question: {html.escape(n['q'])}</p><p class='a'>{html.escape(n['a'])}</p></div>")
    return "".join(out)


def figure(name: str, caption: str) -> str:
    ext = "png" if (ROOT / "docs" / "img" / f"{name}.png").exists() else "jpg"
    return f"<figure><img src='../img/{name}.{ext}' alt=''><figcaption>{caption}</figcaption></figure>"


def build(source: Path) -> bool:
    text = source.read_text(encoding="utf-8")
    head = re.match(r"\s*<!--(.*?)-->", text, re.S)
    meta = dict(part.strip().split(":", 1) for part in head.group(1).split("|"))
    meta = {k.strip(): v.strip() for k, v in meta.items()}
    body = text[head.end():]
    body = body.replace("{{SRS_TABLE}}", srs_table())
    if "{{FEATURES}}" in body:
        body = body.replace("{{FEATURES}}", features())
    body = re.sub(r"\{\{SRS:([^}]+)\}\}", lambda m: srs_rows(m.group(1)), body)
    body = re.sub(r"\{\{FIG:([^|}]+)\|([^}]+)\}\}", lambda m: figure(m.group(1).strip(), m.group(2).strip()), body)
    body = re.sub(r"\{\{CODE:([^}]+)\}\}", lambda m: code(m.group(1)), body)
    body = re.sub(r"\{\{FILES:([^}]+)\}\}", lambda m: files(m.group(1)), body)
    page = (f"<!doctype html><html lang='en'><head><meta charset='utf-8'><title>{html.escape(meta['title'])}</title><style>{STYLE}</style></head><body>"
            f"<p class='title'>{meta['title']}</p><p class='subtitle'>{meta.get('subtitle', '')}</p>"
            f"<p class='meta'>Prepared by lumidren &nbsp;|&nbsp; {meta.get('course', 'CNC 418, CNC 411, CNC 419')} &nbsp;|&nbsp; Fall 2026</p>"
            f"{body}</body></html>")
    left = re.findall(r"\{\{[^}]*\}\}", page)
    if left:
        print(f"  unresolved tokens in {source.name}: {left[:3]}")
        return False
    temp = SRC / f"_{source.stem}.build.html"
    temp.write_text(page, encoding="utf-8")
    try:
        ok = html_to_pdf(temp, OUT / f"{meta['file']}.pdf")
    finally:
        temp.unlink(missing_ok=True)
    print(("  wrote " if ok else "  FAILED ") + f"docs/pdf/{meta['file']}.pdf")
    return ok


if __name__ == "__main__":
    only = sys.argv[1] if len(sys.argv) > 1 else ""
    sources = [s for s in sorted(SRC.glob("*.html")) if only in s.name and not s.name.startswith("_")]
    results = [build(s) for s in sources]
    sys.exit(0 if results and all(results) else 1)

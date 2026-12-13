"""Turn CI failures into GitHub annotations, so the reason is visible on the run page.

    python tools/ci_annotate.py tests test.log          failed unittest cases, with their tracebacks
    python tools/ci_annotate.py gitleaks report.json    one line per finding (values are already redacted)

Exits 1 when it reported something, 0 otherwise.
"""
import json
import re
import sys


def emit(title: str, message: str, **where) -> None:
    props = ",".join(f"{k}={v}" for k, v in {"title": title[:120], **where}.items() if v)
    body = message.strip()[-3500:].replace("%", "%25").replace("\r", "").replace("\n", "%0A")
    print(f"::error {props}::{body}")


def tests(path: str) -> int:
    text = open(path, encoding="utf-8", errors="replace").read()
    blocks = re.split(r"^={60,}$", text, flags=re.M)[1:]
    count = 0
    for block in blocks[:9]:
        head, _, rest = block.strip().partition("\n")
        if head.startswith(("ERROR:", "FAIL:")):
            emit(head, rest.split("\n----------------------------------------------------------------------\nRan")[0])
            count += 1
    if not count and "OK" not in text[-200:]:
        emit("test run did not finish", text[-3000:])
        count = 1
    return 1 if count else 0


def gitleaks(path: str) -> int:
    try:
        findings = json.load(open(path, encoding="utf-8"))
    except (OSError, ValueError):
        emit("gitleaks produced no report", "the scan did not run")
        return 1
    for f in findings[:9]:
        emit(f"gitleaks: {f.get('RuleID')}", f"{f.get('File')}:{f.get('StartLine')} in commit {str(f.get('Commit'))[:8]} ({f.get('Description')})")
    if len(findings) > 9:
        emit("gitleaks", f"{len(findings)} findings in total; rules: {sorted({f.get('RuleID') for f in findings})}; "
                         f"files: {sorted({f.get('File') for f in findings})[:40]}")
    print(f"{len(findings)} finding(s)")
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit({"tests": tests, "gitleaks": gitleaks}[sys.argv[1]](sys.argv[2]))

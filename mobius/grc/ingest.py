"""Dynamic ingestion of an unseen regulation (M08-02).

Upload any PDF or text file and, within a second, it is:

  1. read page by page                      (pdftext.py for PDFs)
  2. split into clauses at its own headings (Article 4, Section 2.1, 5.3 ...)
  3. turned into structured obligations     who must do what, by when, for how long
  4. classified into the shared control-objective vocabulary
  5. indexed for retrieval, with page and article kept for citation

After step 5 the new clauses take part in mapping, gap analysis and conflict
detection exactly like the pre-loaded frameworks.

Classification is explainable: each objective is assigned because named
keywords were found, and the nearest pre-loaded clause is shown as a second
opinion. Nothing is assigned on a similarity score alone.
"""
from __future__ import annotations

import re
import unicodedata

from .knowledge import OBJECTIVES
from .pdftext import PDFError, extract_pages

HEADING = re.compile(
    r"^\s*(?:(Article|Art\.|Section|Sec\.|Clause|Requirement|Req\.|Rule|Chapter|Principle)\s+([0-9]+(?:[.\-][0-9]+)*[A-Za-z]?(?:\([0-9a-z]+\))?)"
    r"|([0-9]+(?:\.[0-9]+){0,3})[.)]?(?=\s+[A-Z]))\s*[:.\-]?\s*(.*)$")
PREFIX = {"article": "Art.", "art": "Art.", "section": "Sec.", "sec": "Sec.", "clause": "Clause", "requirement": "Req.",
          "req": "Req.", "rule": "Rule", "chapter": "Ch.", "principle": "Principle"}
MONTH = re.compile(r"^(January|February|March|April|May|June|July|August|September|October|November|December)\b", re.I)
MODAL = re.compile(r"\b(shall not|must not|may not|shall|must|is required to|are required to|is prohibited|are prohibited)\b", re.I)
WORD_NUM = {"one": 1, "two": 2, "three": 3, "four": 4, "five": 5, "six": 6, "seven": 7, "ten": 10, "twelve": 12,
            "twenty-four": 24, "twenty four": 24, "thirty": 30, "forty-eight": 48, "seventy-two": 72, "ninety": 90}
NUM = r"(\d+|" + "|".join(WORD_NUM) + r")"
DEADLINE = re.compile(rf"\bwithin\s+{NUM}\s+(working\s+days|business\s+days|hours|days|months)", re.I)
RETENTION = re.compile(rf"\b(retain|retained|keep|kept|maintain|preserve|store)\b[^.]{{0,120}}?\b(not less than|at least|a minimum of|minimum of|for)\s+{NUM}\s+(years|year|months|month)", re.I)
FREQUENCY = re.compile(rf"\b(?:at least\s+)?(?:every\s+{NUM}\s+(months|years)|(annually|annual|quarterly|semi-annually|monthly))", re.I)
RECOVERY = re.compile(rf"\b(restored|recovered|resumed)\b[^.]{{0,60}}?\bwithin\s+{NUM}\s+(hours|minutes|days)", re.I)
LOCALISE = re.compile(r"(within the national territory|located within|hosted in|inside the country|within egypt|shall not be transferred outside|not be transferred outside)", re.I)
ERASE = re.compile(r"\b(erase|erasure|delete|deletion|destroy)\b", re.I)


def _n(text: str) -> int:
    return int(text) if text.isdigit() else WORD_NUM[text.lower()]


def read_document(filename: str, data: bytes) -> tuple[list[str], str]:
    """Returns (pages, kind). Raises ValueError with a clear reason if nothing can be read."""
    if filename.lower().endswith(".pdf") or data.lstrip()[:4] == b"%PDF":
        try:
            pages = extract_pages(data)
        except PDFError as exc:
            raise ValueError(f"could not read the PDF: {exc}") from exc
        if not any(p.strip() for p in pages):
            raise ValueError("the PDF contains no text layer (it is probably a scan). Upload a text PDF or a .txt file.")
        return [unicodedata.normalize("NFKC", p) for p in pages], "pdf"
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        text = data.decode("cp1252", "replace")
    return [unicodedata.normalize("NFKC", p) for p in text.split("\f")], "text"


def split_clauses(pages: list[str]) -> list[dict]:
    clauses: list[dict] = []
    current = None
    for page_no, page in enumerate(pages, 1):
        for line in page.splitlines():
            m = HEADING.match(line)
            looks_like_heading = bool(m) and len(line) < 140 and not line.rstrip().endswith((",", ";"))
            if looks_like_heading and m.group(3):          # a bare number: make sure it is not a date or a sentence
                rest = m.group(4).strip()
                looks_like_heading = not MONTH.match(rest) and not rest.endswith(".") and len(rest.split()) <= 12
            if looks_like_heading:
                label, number, bare, title = m.group(1), m.group(2), m.group(3), m.group(4).strip()
                ref = f"{PREFIX[label.lower().rstrip('.')]} {number}" if label else bare
                current = {"ref": ref, "title": title[:120] or f"Clause {number or bare}", "lines": [], "page": page_no}
                clauses.append(current)
            elif current is not None and line.strip():
                current["lines"].append(line.strip())
    out = []
    for c in clauses:
        text = " ".join(c["lines"]).strip()
        if len(text) >= 25:                         # skip table-of-contents style headings with no body
            out.append({"ref": c["ref"], "title": c["title"], "text": text, "page": c["page"]})
    return out


def extract_params(text: str) -> tuple[str, dict, list[dict]]:
    """Find the measurable parts of a clause. Returns (obligation type, params, human-readable obligations)."""
    params: dict = {}
    obligations = []
    for sentence in re.split(r"(?<=[.;])\s+", text):
        modal = MODAL.search(sentence)
        if modal:
            obligations.append({"text": sentence.strip(), "modal": modal.group(1).lower(),
                                "prohibition": modal.group(1).lower() in ("shall not", "must not", "may not", "is prohibited", "are prohibited")})
    recovery = RECOVERY.search(text)
    if recovery:
        unit = {"minutes": 1, "hours": 60, "days": 1440}[recovery.group(3).lower()]
        params["recovery_minutes"] = _n(recovery.group(2)) * unit
    deadline = next((m for m in DEADLINE.finditer(text) if not (recovery and recovery.start() <= m.start() <= recovery.end())
                     and re.search(r"(notif|report|inform)", text[max(0, m.start() - 90):m.start()], re.I)), None)
    if deadline:
        n, unit = _n(deadline.group(1)), deadline.group(2).lower()
        if "working" in unit or "business" in unit:
            params["deadline_working_days"] = n
        else:
            params["deadline_hours"] = n * {"hours": 1, "days": 24, "months": 720}[unit]
    retention = RETENTION.search(text)
    if retention:
        months = _n(retention.group(3)) * (12 if retention.group(4).lower().startswith("year") else 1)
        params["retention_min_months"] = months
    freq = FREQUENCY.search(text)
    if freq and re.search(r"(test|review|audit|assess|exercise)", text, re.I):
        if freq.group(1):
            params["frequency_months"] = _n(freq.group(1)) * (12 if freq.group(2).lower().startswith("year") else 1)
        else:
            params["frequency_months"] = {"annually": 12, "annual": 12, "quarterly": 3, "semi-annually": 6, "monthly": 1}[freq.group(3).lower()]
    if LOCALISE.search(text):
        params["localisation"] = "data must stay in the country"
    lowered = text.lower()
    if "retention_min_months" in params:
        obligation = "retain"
    elif "localisation" in params:
        obligation = "localise"
    elif "deadline_hours" in params or "deadline_working_days" in params:
        obligation = "notify"
    elif ERASE.search(text) and "retain" not in lowered:
        obligation = "erase"
    elif re.search(r"(penetration test|security test|audit the provider)", lowered):
        obligation = "test"
    elif re.search(r"(policy|accountab|approve)", lowered):
        obligation = "govern"
    else:
        obligation = "protect"
    return obligation, params, obligations


def classify(title: str, text: str, obligation: str, params: dict) -> tuple[list[str], dict]:
    """Assign control objectives from keyword evidence. Returns (objectives, why)."""
    body = f"{title}. {text}".lower()
    scored = []
    for key, (_name, _desc, words) in OBJECTIVES.items():
        hits = [w for w in words if w in body]
        if hits:
            in_title = sum(1 for w in hits if w in title.lower())
            phrases = sum(1 for w in hits if " " in w or "-" in w)      # a multi-word phrase is stronger evidence than one word
            scored.append((len(hits) + phrases + 2 * in_title, key, hits))
    scored.sort(reverse=True)
    chosen = [k for score, k, _ in scored if score >= max(2, scored[0][0] * 0.5)][:3] if scored else []
    # Measurable parameters are stronger evidence than vocabulary, so they can add or correct an objective.
    forced = []
    if "retention_min_months" in params:
        forced += ["DATA.RECORDS_RETENTION"] + (["LOGGING.RETENTION"] if "log" in body else [])
    if "localisation" in params:
        forced += ["DATA.LOCALISATION", "DATA.TRANSFER"]
    if obligation == "notify":
        forced.append("IR.BREACH_NOTIFICATION")
    if "recovery_minutes" in params:
        forced.append("BCP.CONTINUITY")
    if "frequency_months" in params and "penetration" in body:
        forced.append("APPSEC.TESTING")
    objectives = list(dict.fromkeys(forced + [c for c in chosen if not (forced and c in ("DATA.RETENTION_LIMIT",) and "retention_min_months" in params)]))[:4]
    why = {key: hits for _score, key, hits in scored if key in objectives}
    for key in forced:
        why.setdefault(key, []).append("measured parameter in the clause")
    return objectives, why


def scope_of(text: str) -> str:
    low = text.lower()
    if "cardholder" in low or "account number" in low:
        return "cardholder_data"
    if "artificial intelligence" in low or re.search(r"\bai\b", low):
        return "ai_systems"
    if "transaction record" in low and "personal data" not in low and "customer data" not in low:
        return "financial_records"
    if "cloud service provider" in low or "outsourc" in low or "service provider" in low:
        return "outsourced_services" if "customer data" not in low and "personal data" not in low else "personal_data"
    if "personal data" in low or "customer data" in low or "data subject" in low:
        return "personal_data"
    if "audit log" in low or "log" in low.split():
        return "security_logs"
    return "all_information"


def build_clauses(framework_key: str, pages: list[str]) -> list[dict]:
    built = []
    for c in split_clauses(pages):
        obligation, params, obligations = extract_params(c["text"])
        objectives, why = classify(c["title"], c["text"], obligation, params)
        built.append({
            "clause_id": f"{framework_key}:{c['ref']}", "framework": framework_key, "ref": c["ref"], "title": c["title"],
            "text": c["text"], "objectives": objectives, "scope": scope_of(c["title"] + " " + c["text"]),
            "obligation": obligation, "params": params, "obligations": obligations, "classification_evidence": why,
            "source": "uploaded", "page": c["page"],
        })
    return built

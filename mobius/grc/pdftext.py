"""PDF text extraction with the standard library only (M08-02).

A PDF is a set of numbered objects. Text sits in compressed "content
streams", written as drawing operators:  BT ... (Hello) Tj ... ET.
Modern PDFs do not store characters but glyph numbers, and each font carries
a /ToUnicode table to turn glyph numbers back into characters.

This module does the minimum needed to read real documents page by page:
  1. find every object, including those packed into object streams
  2. walk Catalog -> Pages -> Page in reading order
  3. inflate each page's content streams (FlateDecode)
  4. run the text operators, translating through each font's ToUnicode map
  5. rebuild lines from the text positioning operators

It returns one string per page, so every extracted clause can cite its page.
Scanned (image-only) PDFs have no text operators and yield empty pages.
"""
from __future__ import annotations

import re
import zlib

OBJ = re.compile(rb"(\d+)\s+(\d+)\s+obj\b(.*?)\bendobj", re.S)
REF = re.compile(rb"(\d+)\s+(\d+)\s+R")


class PDFError(Exception):
    pass


def _inflate(data: bytes) -> bytes:
    for wbits in (15, -15):
        try:
            return zlib.decompressobj(wbits).decompress(data)
        except zlib.error:
            continue
    return b""


def _split_stream(body: bytes) -> tuple[bytes, bytes | None]:
    m = re.search(rb"stream\r?\n", body)
    if not m:
        return body, None
    end = body.rfind(b"endstream")
    raw = body[m.end():end if end != -1 else len(body)]
    head = body[:m.start()]
    return head, (_inflate(raw.rstrip(b"\r\n")) or _inflate(raw)) if b"FlateDecode" in head else raw


class Document:
    def __init__(self, data: bytes) -> None:
        if not data.lstrip().startswith(b"%PDF"):
            raise PDFError("not a PDF file")
        self.objects: dict[int, tuple[bytes, bytes | None]] = {}
        for m in OBJ.finditer(data):
            self.objects[int(m.group(1))] = _split_stream(m.group(3))
        for num, (head, stream) in list(self.objects.items()):       # unpack object streams (PDF 1.5+)
            if b"/ObjStm" in head and stream:
                n, first = re.search(rb"/N\s+(\d+)", head), re.search(rb"/First\s+(\d+)", head)
                if not (n and first):
                    continue
                table = stream[:int(first.group(1))].split()
                pairs = [(int(table[i]), int(table[i + 1])) for i in range(0, min(len(table), int(n.group(1)) * 2) - 1, 2)]
                for i, (obj_num, offset) in enumerate(pairs):
                    end = pairs[i + 1][1] if i + 1 < len(pairs) else len(stream) - int(first.group(1))
                    self.objects.setdefault(obj_num, (stream[int(first.group(1)) + offset:int(first.group(1)) + end], None))
        if not self.objects:
            raise PDFError("no PDF objects found")

    def head(self, num: int) -> bytes:
        return self.objects.get(num, (b"", None))[0]

    def stream(self, num: int) -> bytes:
        return self.objects.get(num, (b"", None))[1] or b""

    def resolve(self, value: bytes) -> bytes:
        """If `value` is a reference like '12 0 R', return that object's dictionary."""
        m = REF.fullmatch(value.strip())
        return self.head(int(m.group(1))) if m else value

    def entry(self, head: bytes, key: bytes) -> bytes | None:
        """Raw value of /Key in a dictionary: a reference, an array, a nested dict or a name."""
        m = re.search(rb"/" + key + rb"(?![A-Za-z])\s*", head)
        if not m:
            return None
        rest = head[m.end():]
        ref = re.match(rb"\d+\s+\d+\s+R", rest)
        if ref:
            return ref.group(0)
        if rest[:1] == b"[":
            return rest[:rest.find(b"]") + 1]
        if rest[:2] == b"<<":
            depth, i = 0, 0
            while i < len(rest):
                if rest[i:i + 2] == b"<<":
                    depth, i = depth + 1, i + 2
                elif rest[i:i + 2] == b">>":
                    depth, i = depth - 1, i + 2
                    if depth == 0:
                        return rest[:i]
                else:
                    i += 1
        token = re.match(rb"[^\s/<>\[\]]+|/[^\s/<>\[\]]+", rest)
        return token.group(0) if token else None

    def pages(self) -> list[int]:
        root = next((n for n, (h, _) in self.objects.items() if re.search(rb"/Type\s*/Catalog", h)), None)
        ordered: list[int] = []
        if root is not None:
            top = self.entry(self.head(root), b"Pages")
            if top and REF.fullmatch(top.strip()):
                self._walk(int(REF.fullmatch(top.strip()).group(1)), ordered, set())
        if not ordered:                                   # damaged tree: fall back to object order
            ordered = sorted(n for n, (h, _) in self.objects.items() if re.search(rb"/Type\s*/Page(?![a-zA-Z])", h))
        return ordered

    def _walk(self, num: int, out: list[int], seen: set) -> None:
        if num in seen:
            return
        seen.add(num)
        head = self.head(num)
        kids = self.entry(head, b"Kids")
        if kids:
            for ref in REF.finditer(self.resolve(kids) if not kids.startswith(b"[") else kids):
                self._walk(int(ref.group(1)), out, seen)
        elif re.search(rb"/Type\s*/Page(?![a-zA-Z])", head):
            out.append(num)

    # ------------------------------------------------------------- fonts
    def fonts(self, page: int) -> dict[bytes, dict[int, str]]:
        head, hops = self.head(page), 0
        resources = self.entry(head, b"Resources")
        while resources is None and hops < 8:             # /Resources may be inherited from a parent node
            parent = self.entry(head, b"Parent")
            if not parent:
                break
            head, hops = self.resolve(parent), hops + 1
            resources = self.entry(head, b"Resources")
        if resources is None:
            return {}
        font_dict = self.entry(self.resolve(resources), b"Font")
        if font_dict is None:
            return {}
        maps = {}
        for m in re.finditer(rb"/([^\s/<>\[\]]+)\s+(\d+)\s+\d+\s+R", self.resolve(font_dict)):
            to_unicode = self.entry(self.head(int(m.group(2))), b"ToUnicode")
            ref = REF.fullmatch(to_unicode.strip()) if to_unicode else None
            maps[m.group(1)] = parse_cmap(self.stream(int(ref.group(1)))) if ref else {}
        return maps

    def contents(self, page: int) -> bytes:
        value = self.entry(self.head(page), b"Contents")
        if not value:
            return b""
        return b"\n".join(self.stream(int(r.group(1))) for r in REF.finditer(value))


def _hex_text(hexstr: bytes) -> str:
    raw = bytes.fromhex(hexstr.decode("ascii", "ignore") + ("0" if len(hexstr) % 2 else ""))
    return raw.decode("utf-16-be", "replace")


def parse_cmap(cmap: bytes) -> dict[int, str]:
    table: dict[int, str] = {}
    for block in re.findall(rb"beginbfchar(.*?)endbfchar", cmap, re.S):
        for src, dst in re.findall(rb"<([0-9A-Fa-f]+)>\s*<([0-9A-Fa-f]*)>", block):
            table[int(src, 16)] = _hex_text(dst)
    for block in re.findall(rb"beginbfrange(.*?)endbfrange", cmap, re.S):
        for lo, hi, dst in re.findall(rb"<([0-9A-Fa-f]+)>\s*<([0-9A-Fa-f]+)>\s*(<[0-9A-Fa-f]+>|\[[^\]]*\])", block):
            lo_i, hi_i = int(lo, 16), int(hi, 16)
            if dst.startswith(b"["):
                for i, item in enumerate(re.findall(rb"<([0-9A-Fa-f]+)>", dst)):
                    table[lo_i + i] = _hex_text(item)
            else:
                start = _hex_text(dst[1:-1])
                for i in range(min(hi_i - lo_i + 1, 65536)):
                    table[lo_i + i] = start[:-1] + chr(ord(start[-1]) + i) if start else ""
    return table


# -------------------------------------------------------------- content stream
TOKEN = re.compile(rb"\((?:\\.|[^\\()])*\)|<[0-9A-Fa-f\s]*>|\[|\]|/[^\s/<>\[\]()]+|[-+]?\d*\.?\d+|[A-Za-z'\"*]+")
_ESC = {b"n": "\n", b"r": "\r", b"t": "\t", b"b": "\b", b"f": "\f", b"(": "(", b")": ")", b"\\": "\\"}


def _decode(token: bytes, cmap: dict[int, str]) -> str:
    if token.startswith(b"<"):
        digits = re.sub(rb"\s", b"", token[1:-1]).decode("ascii", "ignore")
        data = bytes.fromhex(digits + ("0" if len(digits) % 2 else ""))
    else:
        out, i, body = bytearray(), 0, token[1:-1]
        while i < len(body):
            ch = body[i:i + 1]
            if ch == b"\\" and i + 1 < len(body):
                nxt = body[i + 1:i + 2]
                octal = re.match(rb"[0-7]{1,3}", body[i + 1:i + 4])
                if octal:
                    out.append(int(octal.group(0), 8) & 0xFF)
                    i += 1 + len(octal.group(0))
                    continue
                out += _ESC.get(nxt, nxt.decode("latin-1")).encode("latin-1", "replace")
                i += 2
                continue
            out += ch
            i += 1
        data = bytes(out)
    if cmap:
        width = 2 if max(cmap) > 255 else 1
        codes = [int.from_bytes(data[i:i + width], "big") for i in range(0, len(data) - width + 1, width)]
        return "".join(cmap.get(c, "") for c in codes)
    return data.decode("cp1252", "replace")


def page_text(content: bytes, fonts: dict[bytes, dict[int, str]]) -> str:
    """Run the text operators of one page and rebuild its lines.

    Lines are recovered from the vertical position of each piece of text. That
    position depends on the graphics state (`cm`, saved and restored by `q`/`Q`)
    and on the text matrix (`Tm`, `Td`), so both are tracked, for the vertical
    axis only, which is all that line detection needs.
    """
    out: list[str] = []
    stack: list[bytes] = []
    cmap: dict[int, str] = {}
    in_array, array = False, []
    ctm, saved = (1.0, 0.0), []          # (y scale, y offset) of the current transformation matrix
    tm_d, tm_f = 1.0, 0.0                # y scale and y offset of the text matrix
    last_y: float | None = None

    def num(token: bytes) -> float:
        try:
            return float(token)
        except ValueError:
            return 0.0

    def place() -> None:
        """Start a new line, or add a word gap, depending on where the next text will be drawn."""
        nonlocal last_y
        y = tm_f * ctm[0] + ctm[1]
        if last_y is not None and out:
            if abs(y - last_y) > 2.5:
                if not out[-1].endswith("\n"):
                    out.append("\n")
            elif not out[-1].endswith((" ", "\n")):
                out.append("\x00")                      # same line, new run: decide about a space once the text is known
        last_y = y

    def emit(text: str) -> None:
        if out and out[-1] == "\x00":
            out[-1] = "" if (text[:1] in " ,.;:)]" or not text) else " "
        out.append(text)

    for m in TOKEN.finditer(content):
        tok = m.group(0)
        if tok == b"[":
            in_array, array = True, []
        elif tok == b"]":
            in_array = False
            stack.append(b"[array]")
        elif in_array:
            array.append(tok)
        elif tok[:1] in b"(<" or tok[:1] == b"/" or re.fullmatch(rb"[-+]?\d*\.?\d+", tok):
            stack.append(tok)
        else:                                             # an operator
            if tok == b"q":
                saved.append(ctm)
            elif tok == b"Q" and saved:
                ctm = saved.pop()
            elif tok == b"cm" and len(stack) >= 6:
                d, f = num(stack[-3]), num(stack[-1])
                ctm = (d * ctm[0], f * ctm[0] + ctm[1])
            elif tok == b"BT":
                tm_d, tm_f = 1.0, 0.0
            elif tok == b"Tm" and len(stack) >= 6:
                tm_d, tm_f = num(stack[-3]), num(stack[-1])
                place()
            elif tok in (b"Td", b"TD") and len(stack) >= 2:
                if num(stack[-1]):
                    tm_f += num(stack[-1]) * tm_d
                    place()
            elif tok == b"T*":
                out.append("\n")
            elif tok == b"Tf" and len(stack) >= 2:
                cmap = fonts.get(stack[-2][1:], {})
            elif tok == b"Tj" and stack:
                emit(_decode(stack[-1], cmap))
            elif tok == b"TJ":
                for item in array:
                    if item[:1] in b"(<":
                        emit(_decode(item, cmap))
                    elif num(item) < -180:                # a large negative kern is a word gap
                        out.append(" ")
            elif tok in (b"'", b'"') and stack:
                out.append("\n")
                emit(_decode(stack[-1], cmap))
            stack.clear()
    text = "".join(out).replace("\x00", " ")
    text = re.sub(r"[ \t]+", " ", text)
    return re.sub(r" ?\n ?", "\n", text).strip()


def extract_pages(data: bytes) -> list[str]:
    """Text of each page, in order. Raises PDFError if the file is not a readable PDF."""
    doc = Document(data)
    pages = [page_text(doc.contents(p), doc.fonts(p)) for p in doc.pages()]
    if not pages:
        raise PDFError("the PDF has no pages")
    return pages

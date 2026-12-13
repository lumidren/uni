"""A small TF-IDF vector index: the retrieval half of RAG, standard library only.

Used by Blue (retrieve MITRE ATT&CK techniques for an alert) and by GRC
(retrieve regulatory clauses for a question). Every document is turned into a
sparse vector of term weights; a query is ranked against them by cosine
similarity. Results always carry the document id, so an answer can cite its
source and the citation can be checked.
"""
from __future__ import annotations

import math
import re
from collections import Counter

STOP = set("a an and are as at be by for from has have in is it its of on or that the this to was were will with "
           "shall must may not any all such which who whom when where their there these those than then".split())
TOKEN = re.compile(r"[a-z0-9][a-z0-9.\-_]*[a-z0-9]|[a-z0-9]")


def tokens(text: str) -> list[str]:
    words = [w for w in TOKEN.findall(text.lower()) if w not in STOP and len(w) > 1]
    return words + [f"{a}_{b}" for a, b in zip(words, words[1:])]       # unigrams + bigrams


class TextIndex:
    def __init__(self) -> None:
        self.docs: dict[str, dict] = {}          # id -> {"text", "meta", "tf"}
        self.df: Counter = Counter()
        self._norms: dict[str, float] = {}
        self._dirty = True

    def add(self, doc_id: str, text: str, meta: dict | None = None) -> None:
        if doc_id in self.docs:
            self.remove(doc_id)
        tf = Counter(tokens(text))
        self.docs[doc_id] = {"text": text, "meta": meta or {}, "tf": tf}
        self.df.update(tf.keys())
        self._dirty = True

    def remove(self, doc_id: str) -> None:
        doc = self.docs.pop(doc_id, None)
        if doc:
            self.df.subtract(doc["tf"].keys())
            self._dirty = True

    def _idf(self, term: str) -> float:
        return math.log((1 + len(self.docs)) / (1 + self.df.get(term, 0))) + 1.0

    def _vector(self, tf: Counter) -> dict[str, float]:
        return {t: (1 + math.log(c)) * self._idf(t) for t, c in tf.items()}

    def _prepare(self) -> None:
        if self._dirty:
            self._norms = {i: math.sqrt(sum(w * w for w in self._vector(d["tf"]).values())) or 1.0
                           for i, d in self.docs.items()}
            self._dirty = False

    def search(self, query: str, k: int = 5, where=None) -> list[dict]:
        """Top-k documents by cosine similarity. `where(meta)` filters candidates first."""
        self._prepare()
        q = self._vector(Counter(tokens(query)))
        q_norm = math.sqrt(sum(w * w for w in q.values())) or 1.0
        scored = []
        for doc_id, doc in self.docs.items():
            if where and not where(doc["meta"]):
                continue
            dot, shared = 0.0, []
            for term, weight in q.items():
                count = doc["tf"].get(term)
                if count:
                    dot += weight * (1 + math.log(count)) * self._idf(term)
                    if "_" not in term:
                        shared.append(term)
            if dot:
                scored.append({"id": doc_id, "score": round(dot / (q_norm * self._norms[doc_id]), 4),
                               "matched_terms": sorted(shared)[:8], "text": doc["text"], "meta": doc["meta"]})
        return sorted(scored, key=lambda r: -r["score"])[:k]

    def similarity(self, a_text: str, b_text: str) -> float:
        """Cosine similarity between two free texts, using this index's term weights."""
        a, b = self._vector(Counter(tokens(a_text))), self._vector(Counter(tokens(b_text)))
        dot = sum(w * b.get(t, 0.0) for t, w in a.items())
        norm = math.sqrt(sum(w * w for w in a.values())) * math.sqrt(sum(w * w for w in b.values()))
        return round(dot / norm, 4) if norm else 0.0

    def __len__(self) -> int:
        return len(self.docs)

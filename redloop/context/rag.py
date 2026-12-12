"""Deterministic BM25 retrieval for context compilation.

No embeddings, no external service: a small inverted index keeps the harness
portable. The compiler combines retrieval with the provenance DAG and graph
slice; BM25 is the recall mechanism, not the reasoning engine.
"""

from __future__ import annotations

import math
import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from typing import Any, Iterable

CAMEL_RE = re.compile(r"([a-z0-9])([A-Z])")
TOKEN_RE = re.compile(r"[a-z0-9_]{2,}")

STOPWORDS = {
    "the", "and", "for", "with", "that", "this", "from", "into", "are", "was",
    "were", "has", "have", "had", "not", "but", "you", "your", "can", "will",
    "then", "than", "when", "what", "which", "there", "their", "them", "its",
    "it's", "http", "https", "www", "com", "json", "text", "html",
}


def tokenize(text: str) -> list[str]:
    text = CAMEL_RE.sub(r"\1 \2", text or "")
    tokens = TOKEN_RE.findall(text.lower())
    return [token for token in tokens if token not in STOPWORDS]


@dataclass
class Document:
    id: str
    text: str
    metadata: dict[str, Any] = field(default_factory=dict)


class BM25Index:
    def __init__(self, k1: float = 1.5, b: float = 0.75):
        self.k1 = k1
        self.b = b
        self.docs: dict[str, Document] = {}
        self.postings: dict[str, dict[str, int]] = defaultdict(dict)
        self.doc_len: dict[str, int] = {}
        self.df: Counter = Counter()
        self.total_len = 0

    def add(self, doc_id: str, text: str, metadata: dict[str, Any] | None = None) -> None:
        if doc_id in self.docs:
            return
        tokens = tokenize(text[:40_000])
        if not tokens:
            return
        self.docs[doc_id] = Document(doc_id, text, metadata or {})
        self.doc_len[doc_id] = len(tokens)
        self.total_len += len(tokens)
        counts = Counter(tokens)
        for term, tf in counts.items():
            self.postings[term][doc_id] = tf
            self.df[term] += 1

    def extend(self, docs: Iterable[tuple[str, str, dict[str, Any]]]) -> None:
        for doc_id, text, metadata in docs:
            self.add(doc_id, text, metadata)

    @property
    def avg_len(self) -> float:
        return (self.total_len / len(self.docs)) if self.docs else 0.0

    def search(self, query: str, k: int = 8) -> list[dict[str, Any]]:
        terms = tokenize(query)
        if not terms or not self.docs:
            return []
        scores: dict[str, float] = defaultdict(float)
        avg = self.avg_len or 1.0
        n = len(self.docs)
        for term in set(terms):
            postings = self.postings.get(term)
            if not postings:
                continue
            df = self.df[term]
            idf = math.log(1 + (n - df + 0.5) / (df + 0.5))
            for doc_id, tf in postings.items():
                dl = self.doc_len.get(doc_id, 0)
                denom = tf + self.k1 * (1 - self.b + self.b * dl / avg)
                scores[doc_id] += idf * (tf * (self.k1 + 1) / denom)
        ranked = sorted(scores.items(), key=lambda kv: kv[1], reverse=True)[: max(1, k)]
        out = []
        for doc_id, score in ranked:
            doc = self.docs[doc_id]
            out.append(
                {
                    "id": doc_id,
                    "score": round(score, 4),
                    "text": doc.text,
                    "metadata": doc.metadata,
                }
            )
        return out

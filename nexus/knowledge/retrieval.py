"""Hybrid retrieval primitives: chunking, BM25 keyword scoring, cosine similarity, reciprocal-rank fusion."""

from __future__ import annotations

import math
import re
from collections import Counter
from collections.abc import Sequence

_WORD = re.compile(r"[a-z0-9_]+")
_STOP = {
    "the",
    "a",
    "an",
    "and",
    "or",
    "of",
    "to",
    "in",
    "on",
    "for",
    "is",
    "are",
    "was",
    "with",
    "by",
    "at",
    "be",
    "this",
    "that",
    "it",
    "as",
    "from",
    "if",
    "when",
    "then",
    "not",
    "no",
    "can",
    "will",
}


def tokenize(text: str) -> list[str]:
    return [t for t in _WORD.findall(text.lower()) if t not in _STOP and len(t) > 1]


def chunk_text(text: str, max_chars: int = 1200, overlap: int = 150) -> list[str]:
    """Split on markdown headings/paragraphs, then pack into ~max_chars chunks with overlap."""
    blocks = [b.strip() for b in re.split(r"\n(?=#{1,4} )|\n\s*\n", text) if b.strip()]
    chunks: list[str] = []
    cur = ""
    for b in blocks:
        if len(cur) + len(b) + 2 <= max_chars:
            cur = f"{cur}\n\n{b}" if cur else b
            continue
        if cur:
            chunks.append(cur)
        while len(b) > max_chars:
            chunks.append(b[:max_chars])
            b = b[max_chars - overlap :]
        cur = (chunks[-1][-overlap:] + "\n\n" + b) if chunks and overlap else b
    if cur:
        chunks.append(cur)
    return chunks


def cosine(a: Sequence[float], b: Sequence[float]) -> float:
    if len(a) != len(b) or not a:
        return 0.0
    dot = sum(x * y for x, y in zip(a, b, strict=True))
    na = math.sqrt(sum(x * x for x in a))
    nb = math.sqrt(sum(y * y for y in b))
    return dot / (na * nb) if na and nb else 0.0


def bm25_scores(query: str, docs: Sequence[str], k1: float = 1.4, b: float = 0.75) -> list[float]:
    q = tokenize(query)
    toks = [tokenize(d) for d in docs]
    n = len(docs)
    if not n or not q:
        return [0.0] * n
    avg = sum(len(t) for t in toks) / n or 1.0
    df: Counter[str] = Counter()
    for t in toks:
        df.update(set(t))
    scores = []
    for t in toks:
        tf = Counter(t)
        s = 0.0
        for term in q:
            if term not in tf:
                continue
            idf = math.log(1 + (n - df[term] + 0.5) / (df[term] + 0.5))
            s += idf * tf[term] * (k1 + 1) / (tf[term] + k1 * (1 - b + b * len(t) / avg))
        scores.append(s)
    return scores


def rrf(rankings: list[list[int]], k: int = 60) -> dict[int, float]:
    fused: dict[int, float] = {}
    for ranking in rankings:
        for rank, idx in enumerate(ranking):
            fused[idx] = fused.get(idx, 0.0) + 1.0 / (k + rank + 1)
    return fused

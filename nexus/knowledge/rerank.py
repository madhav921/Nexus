"""Optional second-stage rerankers for hybrid retrieval.

Hybrid retrieval (cosine + BM25 fused with RRF) produces a candidate list; a reranker re-scores the top
candidates against the query and re-orders them. Configured with ``NEXUS_RERANKER``:

* ``none`` (default) — keep the RRF order.
* ``lexical`` — local, deterministic: query-term coverage (IDF-weighted) plus a proximity bonus for the
  smallest window containing the matched terms. No model or network needed.
* ``tei:<url>`` — a cross-encoder served by HuggingFace text-embeddings-inference (``POST /rerank``), e.g.
  ``BAAI/bge-reranker-base``. Any service implementing that request/response shape works.

Rerankers only re-order; they never add documents or change tenancy/visibility filtering, which happens before.
Remote reranker failures fall back to the RRF order so retrieval never fails because of the reranker.
"""

from __future__ import annotations

import logging
import math
from collections.abc import Sequence
from typing import Any, Protocol

import httpx

from nexus.knowledge.retrieval import tokenize

log = logging.getLogger(__name__)


class Reranker(Protocol):
    name: str

    async def score(self, query: str, texts: Sequence[str]) -> list[float] | None:
        """One relevance score per text (higher is better), or None to keep the incoming order."""
        ...


class NoopReranker:
    name = "none"

    async def score(self, query: str, texts: Sequence[str]) -> list[float] | None:
        return None


class LexicalReranker:
    """IDF-weighted query coverage with a term-proximity bonus, computed over the candidate set only."""

    name = "lexical"

    def __init__(self, proximity_weight: float = 0.35) -> None:
        self.proximity_weight = proximity_weight

    async def score(self, query: str, texts: Sequence[str]) -> list[float] | None:
        q_terms = list(dict.fromkeys(tokenize(query)))
        if not q_terms or not texts:
            return None
        docs = [tokenize(t) for t in texts]
        n = len(docs)
        idf = {t: math.log(1 + (n + 1) / (1 + sum(t in set(d) for d in docs))) for t in q_terms}
        total = sum(idf.values())
        scores: list[float] = []
        for tokens in docs:
            present = {t for t in q_terms if t in set(tokens)}
            coverage = sum(idf[t] for t in present) / total
            scores.append(round(coverage + self.proximity_weight * self._proximity(tokens, present), 6))
        return scores

    @staticmethod
    def _proximity(tokens: list[str], terms: set[str]) -> float:
        """1.0 when the matched terms are adjacent, decaying with the smallest window that contains all of them."""
        if len(terms) < 2:
            return 0.0
        counts: dict[str, int] = {}
        best = len(tokens) + 1
        left = 0
        for right, tok in enumerate(tokens):
            if tok in terms:
                counts[tok] = counts.get(tok, 0) + 1
            while len(counts) == len(terms):
                best = min(best, right - left + 1)
                lt = tokens[left]
                if lt in counts:
                    counts[lt] -= 1
                    if counts[lt] == 0:
                        del counts[lt]
                left += 1
        if best > len(tokens):
            return 0.0
        return len(terms) / best


class TEIReranker:
    """Cross-encoder reranking via a text-embeddings-inference compatible ``/rerank`` endpoint."""

    name = "tei"

    def __init__(
        self, url: str, client: httpx.AsyncClient | None = None, timeout: float = 10.0, max_chars: int = 2000
    ) -> None:
        self.client = client or httpx.AsyncClient(base_url=url.rstrip("/"), timeout=timeout)
        self.max_chars = max_chars

    async def score(self, query: str, texts: Sequence[str]) -> list[float] | None:
        if not texts:
            return None
        try:
            resp = await self.client.post(
                "/rerank",
                json={"query": query, "texts": [t[: self.max_chars] for t in texts], "truncate": True},
            )
            resp.raise_for_status()
            data: Any = resp.json()
            scores = [0.0] * len(texts)
            seen = set()
            for item in data:
                idx = int(item["index"])
                if not 0 <= idx < len(texts):
                    raise ValueError(f"rerank index out of range: {idx}")
                scores[idx] = float(item["score"])
                seen.add(idx)
            if len(seen) != len(texts):
                raise ValueError("rerank response did not score every candidate")
            return scores
        except (httpx.HTTPError, ValueError, KeyError, TypeError) as exc:
            log.warning("reranker unavailable, keeping hybrid order: %s", exc)
            return None


def build_reranker(spec: str | None) -> Reranker:
    spec = (spec or "none").strip()
    if spec in ("", "none"):
        return NoopReranker()
    if spec == "lexical":
        return LexicalReranker()
    if spec.startswith("tei:"):
        url = spec.removeprefix("tei:")
        if not url.startswith(("http://", "https://")):
            raise ValueError("NEXUS_RERANKER tei:<url> needs an http(s) URL")
        return TEIReranker(url)
    raise ValueError(f"unknown reranker {spec!r}: use none, lexical or tei:<url>")

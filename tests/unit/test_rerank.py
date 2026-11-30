from __future__ import annotations

import json

import httpx
import pytest

from nexus.knowledge.base import KnowledgeBase, MemoryKnowledgeStore
from nexus.knowledge.rerank import (
    LexicalReranker,
    NoopReranker,
    TEIReranker,
    build_reranker,
)
from nexus.knowledge.seed import seed_knowledge
from nexus.providers.local import HashingEmbedder


async def test_lexical_reranker_prefers_coverage_then_proximity():
    r = LexicalReranker()
    texts = [
        "redis is slow today",  # one term
        "connection pool for redis exhausted, requests refused",  # all terms, far apart
        "redis connection refused on cart",  # all terms, adjacent
        "nothing relevant here",
    ]
    scores = await r.score("redis connection refused", texts)
    assert scores is not None and len(scores) == 4
    assert scores[2] > scores[1] > scores[0] > scores[3] == 0
    assert await r.score("the a of", texts) is None  # only stop-words: keep incoming order


def test_build_reranker_specs():
    assert isinstance(build_reranker(None), NoopReranker)
    assert isinstance(build_reranker("none"), NoopReranker)
    assert isinstance(build_reranker("lexical"), LexicalReranker)
    assert isinstance(build_reranker("tei:http://reranker:8080"), TEIReranker)
    with pytest.raises(ValueError):
        build_reranker("tei:file:///etc/passwd")
    with pytest.raises(ValueError):
        build_reranker("cohere")


def _tei(handler) -> TEIReranker:  # type: ignore[no-untyped-def]
    return TEIReranker(
        "http://tei", client=httpx.AsyncClient(base_url="http://tei", transport=httpx.MockTransport(handler))
    )


async def test_tei_reranker_maps_indices_and_falls_back_on_errors():
    seen: dict[str, object] = {}

    def ok(req: httpx.Request) -> httpx.Response:
        body = json.loads(req.content)
        seen.update(body)
        # TEI returns results sorted by score, not by input order
        return httpx.Response(200, json=[{"index": 1, "score": 0.9}, {"index": 0, "score": 0.2}])

    assert await _tei(ok).score("q", ["a" * 5000, "b"]) == [0.2, 0.9]
    assert seen["query"] == "q" and len(seen["texts"][0]) == 2000  # type: ignore[index]

    assert await _tei(lambda r: httpx.Response(503)).score("q", ["a", "b"]) is None
    partial = _tei(lambda r: httpx.Response(200, json=[{"index": 0, "score": 1.0}]))
    assert await partial.score("q", ["a", "b"]) is None
    bad_index = _tei(lambda r: httpx.Response(200, json=[{"index": 7, "score": 1.0}]))
    assert await bad_index.score("q", ["a"]) is None


class _Reverse:
    """Test reranker that inverts the incoming order, to prove the knowledge base applies reranker output."""

    name = "reverse"

    async def score(self, query, texts):  # type: ignore[no-untyped-def]
        return [float(i) for i in range(len(texts))]


async def test_knowledge_base_applies_reranker_and_keeps_tenant_scope():
    store = MemoryKnowledgeStore()
    plain = KnowledgeBase(store, HashingEmbedder())
    await seed_knowledge(plain, "t1")
    q = "QueuePool limit reached timeout acquiring connection"
    base = await plain.search_runbooks("t1", q, k=3)
    assert all(r.rerank_score is None for r in base)

    lexical = await KnowledgeBase(store, HashingEmbedder(), LexicalReranker()).search_runbooks("t1", q, k=3)
    assert lexical[0].source.endswith("db-connection-pool-exhaustion.md")
    assert all(r.rerank_score is not None for r in lexical)
    assert [r.rerank_score for r in lexical] == sorted((r.rerank_score or 0 for r in lexical), reverse=True)

    reversed_kb = KnowledgeBase(store, HashingEmbedder(), _Reverse())
    rev = await reversed_kb.search_runbooks("t1", q, k=3)
    assert rev[0].chunk_id != base[0].chunk_id
    assert await reversed_kb.search_runbooks("t2", q, k=3) == []

    inc = await KnowledgeBase(store, HashingEmbedder(), LexicalReranker()).search_incidents(
        "t1", "redis connection refused cart errors", k=3
    )
    assert inc[0].root_cause_category == "cache_failure" and "rerank=" in inc[0].source


async def test_unavailable_reranker_keeps_hybrid_order():
    store = MemoryKnowledgeStore()
    plain = KnowledgeBase(store, HashingEmbedder())
    await seed_knowledge(plain, "t1")
    down = _tei(lambda r: httpx.Response(500))
    q = "redis connection refused"
    a = await plain.search_runbooks("t1", q, k=4)
    b = await KnowledgeBase(store, HashingEmbedder(), down).search_runbooks("t1", q, k=4)
    assert [r.chunk_id for r in a] == [r.chunk_id for r in b] and all(r.rerank_score is None for r in b)

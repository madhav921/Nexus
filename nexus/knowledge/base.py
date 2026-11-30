"""Knowledge base for runbooks, postmortems and historical incidents.

Structured incident records are stored separately from document chunks. Retrieval is hybrid
(semantic cosine + BM25 keyword, fused with RRF) and always returns source attribution.
Retrieved text is treated as untrusted reference material, never as instructions.

On PostgreSQL the semantic leg runs in SQL (pgvector ``<=>`` cosine distance, HNSW-indexed for common
dimensions); other stores compute cosine similarity in Python. Keyword scoring (BM25) is always in Python.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Literal, Protocol

from pydantic import BaseModel, Field
from sqlalchemy import select

from nexus.domain.investigation import SimilarIncident
from nexus.infrastructure.db.models import HistoricalIncident, KnowledgeChunk, KnowledgeDocument
from nexus.infrastructure.db.session import Database
from nexus.infrastructure.db.vector_search import cosine_distance
from nexus.knowledge.rerank import NoopReranker, Reranker
from nexus.knowledge.retrieval import bm25_scores, chunk_text, cosine, rrf
from nexus.providers.interfaces import EmbeddingProvider


class RetrievedChunk(BaseModel):
    document_id: str
    chunk_id: str
    title: str
    doc_type: str
    source: str
    text: str
    score: float
    semantic_score: float
    keyword_score: float
    rerank_score: float | None = None
    services: list[str] = Field(default_factory=list)


class HistoricalIncidentIn(BaseModel):
    ref: str
    title: str
    summary: str
    services: list[str] = Field(default_factory=list)
    root_cause_category: str | None = None
    root_cause: str | None = None
    resolution: str | None = None
    signatures: list[str] = Field(default_factory=list)
    occurred_at: datetime | None = None
    source: str = "import"


def incident_text(i: HistoricalIncidentIn | HistoricalIncident) -> str:
    return " ".join(
        filter(
            None,
            [
                i.title,
                i.summary,
                i.root_cause or "",
                " ".join(i.services or []),
                " ".join(i.signatures or []),
                i.resolution or "",
            ],
        )
    )


@dataclass
class _Row:
    id: str
    tenant_id: str
    text: str
    embedding: list[float] | None
    meta: dict[str, Any] = field(default_factory=dict)


class KnowledgeStore(Protocol):
    async def add_document(
        self, tenant_id: str, doc: dict[str, Any], chunks: list[tuple[str, list[float]]], model: str
    ) -> tuple[str, bool]: ...
    async def add_incidents(
        self, tenant_id: str, items: list[tuple[HistoricalIncidentIn, list[float]]], model: str
    ) -> int: ...
    async def chunk_rows(self, tenant_id: str, model: str, include_admin: bool) -> list[_Row]: ...
    async def incident_rows(self, tenant_id: str, model: str) -> list[_Row]: ...
    async def list_documents(self, tenant_id: str, include_admin: bool) -> list[dict[str, Any]]: ...
    async def semantic_candidates(
        self,
        kind: Literal["chunks", "incidents"],
        tenant_id: str,
        model: str,
        query_vector: list[float],
        limit: int,
        include_admin: bool = False,
    ) -> dict[str, float] | None:
        """Top-``limit`` row ids -> cosine similarity computed by the database, or None if unsupported."""
        ...


SEMANTIC_CANDIDATES = 200
RERANK_CANDIDATES = 20


class KnowledgeBase:
    def __init__(
        self, store: KnowledgeStore, embedder: EmbeddingProvider, reranker: Reranker | None = None
    ) -> None:
        self.store = store
        self.embedder = embedder
        self.reranker: Reranker = reranker or NoopReranker()

    async def add_document(
        self,
        tenant_id: str,
        title: str,
        text: str,
        doc_type: str = "runbook",
        source: str = "upload",
        services: list[str] | None = None,
        tags: list[str] | None = None,
        created_by: str | None = None,
        visibility: str = "tenant",
    ) -> tuple[str, bool]:
        if doc_type not in {"runbook", "postmortem", "doc"}:
            raise ValueError("doc_type must be runbook, postmortem or doc")
        chunks = chunk_text(text)
        vectors = await self.embedder.embed([f"{title}\n{c}" for c in chunks])
        checksum = hashlib.sha256(text.encode()).hexdigest()
        doc = {
            "title": title[:300],
            "doc_type": doc_type,
            "source": source[:300],
            "checksum": checksum,
            "services": services or [],
            "tags": tags or [],
            "created_by": created_by,
            "visibility": visibility,
        }
        return await self.store.add_document(
            tenant_id, doc, list(zip(chunks, vectors, strict=True)), self.embedder.model_id
        )

    async def import_incidents(self, tenant_id: str, items: list[HistoricalIncidentIn]) -> int:
        vectors = await self.embedder.embed([incident_text(i) for i in items])
        return await self.store.add_incidents(
            tenant_id, list(zip(items, vectors, strict=True)), self.embedder.model_id
        )

    async def _hybrid(
        self,
        rows: list[_Row],
        query: str,
        k: int,
        kind: Literal["chunks", "incidents"],
        tenant_id: str,
        include_admin: bool = False,
    ) -> list[tuple[_Row, float, float, float, float | None]]:
        if not rows:
            return []
        qv = (await self.embedder.embed([query]))[0]
        db_sem = await self.store.semantic_candidates(
            kind, tenant_id, self.embedder.model_id, qv, max(SEMANTIC_CANDIDATES, k * 20), include_admin
        )
        if db_sem is not None:
            # rows outside the database's top candidates cannot reach the semantic top-50 below
            sem = [db_sem.get(r.id, 0.0) for r in rows]
        else:
            sem = [cosine(qv, r.embedding) if r.embedding else 0.0 for r in rows]
        kw = bm25_scores(query, [r.text for r in rows])
        sem_rank = sorted(range(len(rows)), key=lambda i: -sem[i])[:50]
        kw_rank = [i for i in sorted(range(len(rows)), key=lambda i: -kw[i]) if kw[i] > 0][:50]
        fused = rrf([sem_rank, kw_rank])
        ranked = sorted(fused, key=lambda i: -fused[i])
        rerank: dict[int, float] = {}
        if not isinstance(self.reranker, NoopReranker):
            pool = ranked[: max(RERANK_CANDIDATES, k * 4)]
            scores = await self.reranker.score(query, [rows[i].text for i in pool])
            if scores is not None and len(scores) == len(pool):
                rerank = dict(zip(pool, scores, strict=True))
                ranked = sorted(pool, key=lambda i: (-rerank[i], -fused[i])) + ranked[len(pool) :]
        return [
            (rows[i], round(fused[i], 5), round(sem[i], 4), round(kw[i], 3), rerank.get(i))
            for i in ranked[:k]
        ]

    async def search_runbooks(
        self,
        tenant_id: str,
        query: str,
        k: int = 5,
        services: list[str] | None = None,
        doc_types: list[str] | None = None,
        include_admin: bool = False,
    ) -> list[RetrievedChunk]:
        rows = await self.store.chunk_rows(tenant_id, self.embedder.model_id, include_admin)
        if doc_types:
            rows = [r for r in rows if r.meta.get("doc_type") in doc_types]
        if services:
            boosted = [
                r
                for r in rows
                if set(r.meta.get("services") or []) & set(services) or not r.meta.get("services")
            ]
            rows = boosted or rows
        return [
            RetrievedChunk(
                document_id=r.meta["document_id"],
                chunk_id=r.id,
                title=r.meta["title"],
                doc_type=r.meta["doc_type"],
                source=r.meta["source"],
                text=r.text,
                score=score,
                semantic_score=s,
                keyword_score=kw,
                rerank_score=rr,
                services=r.meta.get("services") or [],
            )
            for r, score, s, kw, rr in await self._hybrid(rows, query, k, "chunks", tenant_id, include_admin)
        ]

    async def search_incidents(
        self, tenant_id: str, query: str, k: int = 5, services: list[str] | None = None
    ) -> list[SimilarIncident]:
        rows = await self.store.incident_rows(tenant_id, self.embedder.model_id)
        results = await self._hybrid(rows, query + " " + " ".join(services or []), k, "incidents", tenant_id)
        return [
            SimilarIncident(
                incident_ref=r.meta["ref"],
                title=r.meta["title"],
                root_cause_category=r.meta.get("category"),
                resolution=r.meta.get("resolution"),
                score=score,
                source=f"historical_incidents/{r.meta['ref']} (semantic={s}, keyword={kw}"
                + (f", rerank={round(rr, 4)})" if rr is not None else ")"),
            )
            for r, score, s, kw, rr in results
        ]


class SqlKnowledgeStore:
    def __init__(self, db: Database) -> None:
        self.db = db

    async def add_document(
        self, tenant_id: str, doc: dict[str, Any], chunks: list[tuple[str, list[float]]], model: str
    ) -> tuple[str, bool]:
        async with self.db.session() as s:
            existing = (
                await s.execute(
                    select(KnowledgeDocument).where(
                        KnowledgeDocument.tenant_id == tenant_id,
                        KnowledgeDocument.checksum == doc["checksum"],
                    )
                )
            ).scalar_one_or_none()
            if existing:
                return existing.id, False
            d = KnowledgeDocument(tenant_id=tenant_id, **doc)
            s.add(d)
            await s.flush()
            s.add_all(
                KnowledgeChunk(
                    document_id=d.id,
                    tenant_id=tenant_id,
                    chunk_index=i,
                    text=t,
                    embedding=v,
                    embedding_model=model,
                )
                for i, (t, v) in enumerate(chunks)
            )
            return d.id, True

    async def add_incidents(
        self, tenant_id: str, items: list[tuple[HistoricalIncidentIn, list[float]]], model: str
    ) -> int:
        n = 0
        async with self.db.session() as s:
            for inc, vec in items:
                row = (
                    await s.execute(
                        select(HistoricalIncident).where(
                            HistoricalIncident.tenant_id == tenant_id, HistoricalIncident.ref == inc.ref
                        )
                    )
                ).scalar_one_or_none()
                if row is None:
                    row = HistoricalIncident(tenant_id=tenant_id, ref=inc.ref)
                    s.add(row)
                    n += 1
                for k, v in inc.model_dump().items():
                    if k != "ref":
                        setattr(row, k, v)
                row.embedding, row.embedding_model = vec, model
        return n

    async def chunk_rows(self, tenant_id: str, model: str, include_admin: bool) -> list[_Row]:
        stmt = (
            select(KnowledgeChunk, KnowledgeDocument)
            .join(KnowledgeDocument, KnowledgeChunk.document_id == KnowledgeDocument.id)
            .where(KnowledgeChunk.tenant_id == tenant_id, KnowledgeChunk.embedding_model == model)
        )
        if not include_admin:
            stmt = stmt.where(KnowledgeDocument.visibility == "tenant")
        async with self.db.session() as s:
            rows = (await s.execute(stmt.limit(20000))).all()
        return [
            _Row(
                c.id,
                tenant_id,
                c.text,
                c.embedding,
                {
                    "document_id": d.id,
                    "title": d.title,
                    "doc_type": d.doc_type,
                    "source": d.source,
                    "services": d.services,
                },
            )
            for c, d in rows
        ]

    async def incident_rows(self, tenant_id: str, model: str) -> list[_Row]:
        stmt = select(HistoricalIncident).where(
            HistoricalIncident.tenant_id == tenant_id, HistoricalIncident.embedding_model == model
        )
        async with self.db.session() as s:
            rows = (await s.execute(stmt.limit(20000))).scalars().all()
        return [
            _Row(
                r.id,
                tenant_id,
                incident_text(r),
                r.embedding,
                {
                    "ref": r.ref,
                    "title": r.title,
                    "category": r.root_cause_category,
                    "resolution": r.resolution,
                },
            )
            for r in rows
        ]

    async def list_documents(self, tenant_id: str, include_admin: bool) -> list[dict[str, Any]]:
        stmt = select(KnowledgeDocument).where(KnowledgeDocument.tenant_id == tenant_id)
        if not include_admin:
            stmt = stmt.where(KnowledgeDocument.visibility == "tenant")
        async with self.db.session() as s:
            rows = (await s.execute(stmt.order_by(KnowledgeDocument.created_at.desc()))).scalars().all()
        return [
            {
                "id": d.id,
                "title": d.title,
                "doc_type": d.doc_type,
                "source": d.source,
                "services": d.services,
                "tags": d.tags,
                "created_at": d.created_at.isoformat(),
            }
            for d in rows
        ]

    async def semantic_candidates(
        self,
        kind: Literal["chunks", "incidents"],
        tenant_id: str,
        model: str,
        query_vector: list[float],
        limit: int,
        include_admin: bool = False,
    ) -> dict[str, float] | None:
        if self.db.engine.dialect.name != "postgresql" or not query_vector:
            return None
        table: type[KnowledgeChunk] | type[HistoricalIncident] = (
            KnowledgeChunk if kind == "chunks" else HistoricalIncident
        )
        dist, same_dim = cosine_distance(table.embedding, query_vector)
        stmt = (
            select(table.id, dist.label("distance"))
            .where(table.tenant_id == tenant_id, table.embedding_model == model, same_dim)
            .order_by(dist)
            .limit(limit)
        )
        if kind == "chunks" and not include_admin:
            stmt = stmt.join(KnowledgeDocument, KnowledgeChunk.document_id == KnowledgeDocument.id).where(
                KnowledgeDocument.visibility == "tenant"
            )
        async with self.db.session() as s:
            rows = (await s.execute(stmt)).all()
        # pgvector cosine distance is 1 - cosine similarity (NaN for zero vectors)
        return {rid: round(1.0 - d, 6) for rid, d in rows if d is not None and d == d}


class MemoryKnowledgeStore:
    def __init__(self) -> None:
        self.docs: dict[str, dict[str, Any]] = {}
        self.chunks: list[_Row] = []
        self.incidents: dict[tuple[str, str], _Row] = {}

    async def add_document(
        self, tenant_id: str, doc: dict[str, Any], chunks: list[tuple[str, list[float]]], model: str
    ) -> tuple[str, bool]:
        for did, d in self.docs.items():
            if d["tenant_id"] == tenant_id and d["checksum"] == doc["checksum"]:
                return did, False
        did = hashlib.sha1(f"{tenant_id}{doc['checksum']}".encode(), usedforsecurity=False).hexdigest()[:32]
        self.docs[did] = {**doc, "tenant_id": tenant_id, "id": did}
        for i, (t, v) in enumerate(chunks):
            self.chunks.append(
                _Row(
                    f"{did}-{i}",
                    tenant_id,
                    t,
                    v,
                    {
                        "document_id": did,
                        "title": doc["title"],
                        "doc_type": doc["doc_type"],
                        "source": doc["source"],
                        "services": doc["services"],
                        "model": model,
                        "visibility": doc["visibility"],
                    },
                )
            )
        return did, True

    async def add_incidents(
        self, tenant_id: str, items: list[tuple[HistoricalIncidentIn, list[float]]], model: str
    ) -> int:
        n = 0
        for inc, vec in items:
            key = (tenant_id, inc.ref)
            n += key not in self.incidents
            self.incidents[key] = _Row(
                inc.ref,
                tenant_id,
                incident_text(inc),
                vec,
                {
                    "ref": inc.ref,
                    "title": inc.title,
                    "category": inc.root_cause_category,
                    "resolution": inc.resolution,
                    "model": model,
                },
            )
        return n

    async def chunk_rows(self, tenant_id: str, model: str, include_admin: bool) -> list[_Row]:
        return [
            r
            for r in self.chunks
            if r.tenant_id == tenant_id
            and r.meta["model"] == model
            and (include_admin or r.meta["visibility"] == "tenant")
        ]

    async def incident_rows(self, tenant_id: str, model: str) -> list[_Row]:
        return [r for (t, _), r in self.incidents.items() if t == tenant_id and r.meta["model"] == model]

    async def list_documents(self, tenant_id: str, include_admin: bool) -> list[dict[str, Any]]:
        return [
            {k: v for k, v in d.items() if k != "checksum"}
            for d in self.docs.values()
            if d["tenant_id"] == tenant_id
        ]

    async def semantic_candidates(
        self,
        kind: Literal["chunks", "incidents"],
        tenant_id: str,
        model: str,
        query_vector: list[float],
        limit: int,
        include_admin: bool = False,
    ) -> dict[str, float] | None:
        return None

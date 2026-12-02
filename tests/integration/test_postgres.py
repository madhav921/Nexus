"""Runs against a real PostgreSQL + pgvector when NEXUS_TEST_POSTGRES_URL is set (CI integration workflow)."""

from __future__ import annotations

import os
import subprocess
import sys
import uuid

import pytest

from nexus.application.auth_service import Principal
from nexus.application.errors import ConflictError
from nexus.config import Settings

PG = os.environ.get("NEXUS_TEST_POSTGRES_URL")
pytestmark = [pytest.mark.integration, pytest.mark.skipif(not PG, reason="NEXUS_TEST_POSTGRES_URL not set")]


@pytest.fixture(scope="module")
def migrated() -> str:
    assert PG
    env = {**os.environ, "NEXUS_DATABASE_URL": PG}
    subprocess.run([sys.executable, "-m", "alembic", "upgrade", "head"], check=True, env=env)
    return PG


@pytest.mark.parametrize("pooler", ["auto", "transaction"])
async def test_investigation_on_postgres_with_checkpoints_and_pgvector(migrated: str, pooler: str) -> None:
    """Full lifecycle with a client-side pool and in transaction-pooler mode (Supabase :6543 / PgBouncer)."""
    from nexus.application.services import build_services

    settings = Settings(
        _env_file=None, environment="test", database_url=migrated, jwt_secret="x" * 40, db_pooler=pooler
    )
    svc = await build_services(settings)
    try:
        org = f"pg-{uuid.uuid4().hex[:6]}"
        p = await svc.auth.register(f"{org}@pg.io", "Correct-Horse-Battery-9", org)
        admin = Principal(p.user_id, p.tenant_id, "admin")
        seeded = await svc.knowledge.seed(admin)
        assert seeded["runbooks"] > 0
        hits = await svc.knowledge.search(admin, "QueuePool limit connection timeout", 3)
        assert hits["runbooks"][0]["source"].endswith("db-connection-pool-exhaustion.md")

        inc = await svc.incidents.create_demo(admin, "database_connection_exhaustion")
        inv, _ = await svc.investigations.create(admin, inc.id, None)
        assert await svc.investigations.run(inv.id) == "awaiting_approval"
        inc = await svc.incidents.get(admin, inc.id)
        assert inc.report["top_hypothesis"]["component"] == "product-catalog"

        action_id = inc.report["remediation"]["actions"][0]["action_id"]
        _, resume_id = await svc.remediation.decide(admin, action_id, True)
        assert resume_id == inv.id  # the first approval resumes the investigation
        for a in inc.report["remediation"]["actions"][1:]:
            with pytest.raises(ConflictError):  # expired when the first approval claimed the resume
                await svc.remediation.decide(admin, a["action_id"], False)
        status = await svc.investigations.run(
            inv.id, resume_value={"decisions": await svc.remediation.decisions(inv.id)}, resume=True
        )
        assert status == "completed"
        inc = await svc.incidents.get(admin, inc.id)
        assert inc.status == "resolved" and inc.report["verification"]["outcome"] == "recovered"
    finally:
        await svc.container.close()


async def test_pgvector_sql_side_similarity_matches_python_and_uses_hnsw(migrated: str) -> None:
    from sqlalchemy import select, text
    from sqlalchemy.dialects import postgresql

    from nexus.infrastructure.db.models import KnowledgeChunk
    from nexus.infrastructure.db.session import Database
    from nexus.infrastructure.db.vector_search import ann_index_name, cosine_distance
    from nexus.knowledge.base import KnowledgeBase, SqlKnowledgeStore
    from nexus.knowledge.retrieval import cosine
    from nexus.knowledge.seed import seed_knowledge
    from nexus.providers.local import HashingEmbedder

    settings = Settings(_env_file=None, environment="test", database_url=migrated, jwt_secret="x" * 40)
    db = Database(settings)
    try:
        tenant = f"vec{uuid.uuid4().hex[:8]}"
        embedder = HashingEmbedder()
        store = SqlKnowledgeStore(db)
        kb = KnowledgeBase(store, embedder)
        await seed_knowledge(kb, tenant)
        query = "QueuePool limit reached timeout acquiring connection"
        qv = (await embedder.embed([query]))[0]

        db_scores = await store.semantic_candidates("chunks", tenant, embedder.model_id, qv, 500)
        assert db_scores
        rows = await store.chunk_rows(tenant, embedder.model_id, include_admin=False)
        for r in rows:
            assert r.embedding is not None
            assert abs(db_scores[r.id] - cosine(qv, r.embedding)) < 1e-4
        assert await store.semantic_candidates("incidents", tenant, embedder.model_id, qv, 5)
        assert await store.semantic_candidates("chunks", "other-tenant", embedder.model_id, qv, 5) == {}

        hits = await kb.search_runbooks(tenant, query, k=3)
        assert hits[0].source.endswith("db-connection-pool-exhaustion.md")

        async with db.engine.connect() as conn:
            idx = (
                (
                    await conn.execute(
                        text("select indexname from pg_indexes where indexname like '%emb_ann%'")
                    )
                )
                .scalars()
                .all()
            )
            assert ann_index_name("knowledge_chunks", 384) in idx
            assert ann_index_name("historical_incidents", 384) in idx
            # EXPLAIN the exact statement the store issues (generic plan after >5 prepared executions)
            dist, same_dim = cosine_distance(KnowledgeChunk.embedding, qv)
            stmt = select(KnowledgeChunk.id).where(same_dim).order_by(dist).limit(5)
            sql = str(stmt.compile(dialect=postgresql.asyncpg.dialect()))
            raw = (await conn.get_raw_connection()).driver_connection
            assert raw is not None
            await raw.execute("SET enable_seqscan = off")
            vec = "[" + ",".join(str(x) for x in qv) + "]"
            for _ in range(7):
                plan = "\n".join(r[0] for r in await raw.fetch("EXPLAIN " + sql, vec, 5))
            assert ann_index_name("knowledge_chunks", 384) in plan, plan
    finally:
        await db.dispose()


def test_alembic_check_and_downgrade_roundtrip(migrated: str) -> None:
    env = {**os.environ, "NEXUS_DATABASE_URL": migrated}
    subprocess.run([sys.executable, "-m", "alembic", "check"], check=True, env=env)
    subprocess.run([sys.executable, "-m", "alembic", "downgrade", "0001"], check=True, env=env)
    subprocess.run([sys.executable, "-m", "alembic", "upgrade", "head"], check=True, env=env)


async def test_concurrent_checkpointer_setup_does_not_race(migrated: str) -> None:
    """Serverless cold starts call setup() in parallel; it must not hit checkpoint_migrations_pkey."""
    import asyncio
    from contextlib import AsyncExitStack

    import psycopg

    from nexus.application.container import _checkpointer

    plain = migrated.replace("+asyncpg", "")
    async with await psycopg.AsyncConnection.connect(plain, autocommit=True) as conn:
        for t in ("checkpoint_writes", "checkpoint_blobs", "checkpoints", "checkpoint_migrations"):
            await conn.execute(f"drop table if exists {t} cascade")

    settings = Settings(_env_file=None, environment="test", database_url=migrated, jwt_secret="x" * 40)
    stacks = [AsyncExitStack() for _ in range(6)]
    try:
        await asyncio.gather(*(_checkpointer(settings, st) for st in stacks))
    finally:
        for st in stacks:
            await st.aclose()


async def test_transaction_pooler_mode_survives_a_request_burst(migrated: str) -> None:
    """Serverless pattern: many concurrent short sessions, no client pool, no prepared statements."""
    import asyncio

    from sqlalchemy import text

    from nexus.infrastructure.db.session import Database

    db = Database(
        Settings(_env_file=None, environment="test", database_url=migrated, db_pooler="transaction")
    )

    async def one(i: int) -> int:
        async with db.session() as s:
            # two statements in one transaction + a parameterised query: exercises statement naming
            await s.execute(text("select count(*) from tenants"))
            return int((await s.execute(text("select :i + 1"), {"i": i})).scalar_one())

    try:
        results = await asyncio.gather(*(one(i) for i in range(60)))
        assert results == [i + 1 for i in range(60)]
    finally:
        await db.dispose()

"""Composition root: builds every long-lived dependency once per process (API or worker)."""

from __future__ import annotations

import asyncio
import logging
from contextlib import AsyncExitStack
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from langgraph.checkpoint.base import BaseCheckpointSaver

from nexus.application.engine import InvestigationEngine
from nexus.config import Settings, TelemetryBackend
from nexus.domain.ports import TelemetryGateway
from nexus.infrastructure.db.audit import DbAudit
from nexus.infrastructure.db.session import Database
from nexus.infrastructure.telemetry.live_stores import (
    OpenSearchLogStore,
    PrometheusMetricStore,
    TempoTraceStore,
)
from nexus.infrastructure.telemetry.sql_store import SqlTelemetryStore
from nexus.knowledge.base import KnowledgeBase, SqlKnowledgeStore
from nexus.knowledge.rerank import TEIReranker, build_reranker
from nexus.providers.registry import ModelRegistry
from nexus.remediation.service import ActionExecutor, DisabledExecutor, DockerExecutor
from nexus.simulation.topology import edges as demo_edges

log = logging.getLogger(__name__)


@dataclass
class Container:
    settings: Settings
    db: Database
    store: SqlTelemetryStore
    gateway: TelemetryGateway
    knowledge: KnowledgeBase
    models: ModelRegistry
    audit: DbAudit
    engine: InvestigationEngine
    executor: ActionExecutor
    redis: Any = None
    stack: AsyncExitStack = field(default_factory=AsyncExitStack)

    async def close(self) -> None:
        await self.stack.aclose()
        if self.redis is not None:
            await self.redis.aclose()
        await self.db.dispose()


_CHECKPOINT_SETUP_LOCK = 0x4E455855  # "NEXU"


async def _acquire_advisory_lock(conn: Any, key: int, timeout_s: float = 60.0) -> None:
    deadline = asyncio.get_running_loop().time() + timeout_s
    while True:
        cur = await conn.execute("select pg_try_advisory_lock(%s) as ok", (key,))
        row = await cur.fetchone()
        ok = row["ok"] if isinstance(row, dict) else (row[0] if row else False)
        if ok:
            return
        if asyncio.get_running_loop().time() > deadline:
            raise TimeoutError("timed out waiting for checkpoint setup lock")
        await asyncio.sleep(0.2)


async def _checkpoint_schema_current(saver: Any) -> bool:
    """True when every LangGraph checkpoint migration is already applied (skip setup on warm paths)."""
    from psycopg.errors import UndefinedTable
    from psycopg_pool import AsyncConnectionPool

    sql = "select max(v) as v from checkpoint_migrations"
    try:
        if isinstance(saver.conn, AsyncConnectionPool):
            async with saver.conn.connection() as conn:
                row = await (await conn.execute(sql)).fetchone()
        else:
            row = await (await saver.conn.execute(sql)).fetchone()
    except UndefinedTable:  # fresh database; an unreachable one must raise, not trigger setup() retries
        return False
    latest = row["v"] if isinstance(row, dict) else (row[0] if row else None)
    return latest is not None and int(latest) >= len(saver.MIGRATIONS) - 1


async def _postgres_checkpointer(url: str, settings: Settings, stack: AsyncExitStack) -> BaseCheckpointSaver:
    from langgraph.checkpoint.postgres.aio import AsyncPostgresSaver

    if settings.transaction_pooler:
        # PgBouncer/Supavisor transaction mode: a small client pool that re-checks connections the
        # pooler may have dropped, autocommit, and no server-side prepared statements.
        from psycopg.rows import dict_row
        from psycopg_pool import AsyncConnectionPool

        pool: AsyncConnectionPool[Any] = AsyncConnectionPool(
            url,
            min_size=1,
            max_size=4,
            open=False,
            timeout=settings.db_connect_timeout_seconds,
            check=AsyncConnectionPool.check_connection,
            kwargs={"autocommit": True, "prepare_threshold": None, "row_factory": dict_row},
        )
        await pool.open()
        stack.push_async_callback(pool.close)
        saver = AsyncPostgresSaver(conn=pool)
        if not await _checkpoint_schema_current(saver):
            # Session-level advisory locks are meaningless behind a transaction pooler; setup() is
            # idempotent per migration, so retry when a concurrent cold start wins the race.
            for attempt in range(5):
                try:
                    await saver.setup()
                    break
                except Exception as exc:
                    if await _checkpoint_schema_current(saver):
                        break
                    if attempt == 4:
                        raise
                    log.warning("checkpoint setup raced (%s); retrying", type(exc).__name__)
                    await asyncio.sleep(0.3 * (attempt + 1))
        return saver

    saver = await stack.enter_async_context(AsyncPostgresSaver.from_conn_string(url))
    if await _checkpoint_schema_current(saver):
        return saver
    # Concurrent cold starts (serverless, multi-replica) race on the checkpoint_migrations table;
    # serialise setup() with a session-level advisory lock on the saver's own connection. Poll with
    # pg_try_advisory_lock: a blocked pg_advisory_lock statement keeps a snapshot open, and the
    # CREATE INDEX CONCURRENTLY inside setup() would then wait on it (deadlock).
    conn: Any = saver.conn  # from_conn_string() yields a single AsyncConnection
    await _acquire_advisory_lock(conn, _CHECKPOINT_SETUP_LOCK)
    try:
        await saver.setup()
    finally:
        await conn.execute("select pg_advisory_unlock(%s)", (_CHECKPOINT_SETUP_LOCK,))
    return saver


async def _checkpointer(settings: Settings, stack: AsyncExitStack) -> BaseCheckpointSaver:
    url = settings.checkpoint_url
    if url is None:
        if settings.is_sqlite:
            db_path = settings.database_url.split("///", 1)[-1]
            url = str(Path(db_path).with_suffix("")) + "-checkpoints.sqlite"
        else:
            url = settings.database_url.replace("+asyncpg", "")
    if url.startswith("postgres"):
        return await _postgres_checkpointer(url, settings, stack)
    from langgraph.checkpoint.sqlite.aio import AsyncSqliteSaver

    saver_sql = await stack.enter_async_context(AsyncSqliteSaver.from_conn_string(url))
    await saver_sql.setup()
    return saver_sql


def load_topology(spec: str) -> list[tuple[str, str]]:
    if spec == "none":
        return []
    if spec == "astronomy-shop":
        return demo_edges()
    import json

    data = json.loads(Path(spec).read_text())
    return [(str(a), str(b)) for a, b in data]


def _gateway(settings: Settings, store: SqlTelemetryStore) -> TelemetryGateway:
    if settings.telemetry_backend == TelemetryBackend.SQL:
        return TelemetryGateway(store, store, store, store)
    logs: Any = store
    metrics: Any = store
    traces: Any = store
    if settings.opensearch_url:
        pw = settings.opensearch_password.get_secret_value() if settings.opensearch_password else None
        logs = OpenSearchLogStore(
            settings.opensearch_url, settings.opensearch_index, settings.opensearch_username, pw
        )
    if settings.prometheus_url:
        metrics = PrometheusMetricStore(settings.prometheus_url)
    if settings.tempo_url:
        traces = TempoTraceStore(settings.tempo_url)
    return TelemetryGateway(logs, metrics, traces, store)


async def build_container(settings: Settings, create_tables: bool | None = None) -> Container:
    db = Database(settings)
    if create_tables if create_tables is not None else settings.is_sqlite:
        await db.create_all()
    stack = AsyncExitStack()
    store = SqlTelemetryStore(db)
    gateway = _gateway(settings, store)
    models = ModelRegistry(settings)
    reranker = build_reranker(settings.reranker)
    if isinstance(reranker, TEIReranker):
        stack.push_async_callback(reranker.client.aclose)
    knowledge = KnowledgeBase(SqlKnowledgeStore(db), models.embedder, reranker)
    audit = DbAudit(db)
    executor: ActionExecutor = DisabledExecutor()
    if settings.remediation_executor == "docker":
        executor = DockerExecutor(settings.docker_allowed_containers)
    try:
        checkpointer = await _checkpointer(settings, stack)
    except BaseException:
        await stack.aclose()
        await db.dispose()
        raise
    engine = InvestigationEngine(
        settings,
        gateway,
        knowledge,
        models,
        audit=audit,
        executor=executor,
        checkpointer=checkpointer,
        static_topology=load_topology(settings.static_topology),
    )
    redis = None
    if settings.redis_url:
        import redis.asyncio as aioredis

        redis = aioredis.from_url(settings.redis_url)
    return Container(settings, db, store, gateway, knowledge, models, audit, engine, executor, redis, stack)

"""Composition root: builds every long-lived dependency once per process (API or worker)."""

from __future__ import annotations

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


async def _checkpointer(settings: Settings, stack: AsyncExitStack) -> BaseCheckpointSaver:
    url = settings.checkpoint_url
    if url is None:
        if settings.is_sqlite:
            db_path = settings.database_url.split("///", 1)[-1]
            url = str(Path(db_path).with_suffix("")) + "-checkpoints.sqlite"
        else:
            url = settings.database_url.replace("+asyncpg", "")
    if url.startswith("postgres"):
        from langgraph.checkpoint.postgres.aio import AsyncPostgresSaver

        saver = await stack.enter_async_context(AsyncPostgresSaver.from_conn_string(url))
        await saver.setup()
        return saver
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
    checkpointer = await _checkpointer(settings, stack)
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

"""Alembic environment (async). Database URL is read from Nexus settings (NEXUS_DATABASE_URL)."""

from __future__ import annotations

import asyncio

from alembic import context
from sqlalchemy.engine import Connection

from nexus.config import get_settings
from nexus.infrastructure.db.models import Base
from nexus.infrastructure.db.session import Database
from nexus.infrastructure.db.vector_search import is_ann_index

target_metadata = Base.metadata


def _include_object(obj: object, name: str | None, type_: str, reflected: bool, compare_to: object) -> bool:
    # pgvector HNSW partial expression indexes are managed by hand in migration 0002, and LangGraph's
    # Postgres checkpointer owns its checkpoint* tables (created by its own setup()).
    if reflected and compare_to is None and type_ == "table" and (name or "").startswith("checkpoint"):
        return False
    hand_managed_index = is_ann_index(name) or (name or "").startswith("checkpoint")
    return not (reflected and type_ == "index" and hand_managed_index)


def _run(connection: Connection) -> None:
    context.configure(
        connection=connection,
        target_metadata=target_metadata,
        compare_type=True,
        include_object=_include_object,
        render_as_batch=connection.dialect.name == "sqlite",
    )
    with context.begin_transaction():
        context.run_migrations()


async def _online() -> None:
    # Same engine options as the app, so migrations also work through a transaction pooler.
    engine = Database(get_settings()).engine
    async with engine.connect() as conn:
        await conn.run_sync(_run)
    await engine.dispose()


if context.is_offline_mode():
    context.configure(url=get_settings().database_url, target_metadata=target_metadata, literal_binds=True)
    with context.begin_transaction():
        context.run_migrations()
else:
    asyncio.run(_online())

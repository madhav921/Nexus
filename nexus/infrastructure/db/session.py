"""Async engine and session factory."""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from uuid import uuid4

from sqlalchemy import event
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool

from nexus.config import Settings


class Database:
    def __init__(self, settings: Settings) -> None:
        kwargs: dict[str, object] = {"pool_pre_ping": True}
        if settings.transaction_pooler:
            # The external pooler owns pooling: hold a client connection only for the duration of a
            # session, and never rely on named prepared statements (a later transaction may land on a
            # different server connection).
            kwargs = {
                "poolclass": NullPool,
                "connect_args": {
                    "timeout": settings.db_connect_timeout_seconds,
                    "statement_cache_size": 0,  # asyncpg's own cache
                    "prepared_statement_cache_size": 0,  # SQLAlchemy adapter cache
                    "prepared_statement_name_func": lambda: f"__asyncpg_{uuid4().hex}__",
                },
            }
        elif not settings.is_sqlite:
            kwargs.update(pool_size=settings.db_pool_size, max_overflow=settings.db_max_overflow)
        self.engine: AsyncEngine = create_async_engine(settings.database_url, **kwargs)
        if settings.is_sqlite:
            event.listen(self.engine.sync_engine, "connect", _sqlite_pragmas)
        self.sessionmaker = async_sessionmaker(self.engine, expire_on_commit=False)

    @asynccontextmanager
    async def session(self) -> AsyncIterator[AsyncSession]:
        async with self.sessionmaker() as session:
            try:
                yield session
                await session.commit()
            except BaseException:
                await session.rollback()
                raise

    async def create_all(self) -> None:
        """Create tables directly (tests / lite mode). Production uses Alembic migrations."""
        from nexus.infrastructure.db.models import Base

        async with self.engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)

    async def dispose(self) -> None:
        await self.engine.dispose()


def _sqlite_pragmas(dbapi_conn: object, _record: object) -> None:
    cursor = dbapi_conn.cursor()  # type: ignore[attr-defined]
    cursor.execute("PRAGMA foreign_keys=ON")
    cursor.execute("PRAGMA journal_mode=WAL")
    cursor.close()


_TRANSIENT_DRIVER_ERRORS = {
    "InternalServerError",  # pooler refusals, e.g. Supavisor EMAXCONNSESSION
    "TooManyConnectionsError",
    "CannotConnectNowError",
    "ConnectionDoesNotExistError",
    "ConnectionFailureError",
    "PostgresConnectionError",
}


def is_transient_db_error(exc: BaseException) -> bool:
    """Connection-level failures (pool/pooler exhaustion, dropped connections) worth a client retry."""
    from sqlalchemy import exc as sa_exc

    if isinstance(exc, (sa_exc.OperationalError, sa_exc.InterfaceError, sa_exc.TimeoutError, OSError)):
        return True
    if isinstance(exc, sa_exc.DBAPIError):
        orig = exc.orig
        names = {type(orig).__name__, type(getattr(orig, "__cause__", None)).__name__}
        return bool(names & _TRANSIENT_DRIVER_ERRORS)
    return False

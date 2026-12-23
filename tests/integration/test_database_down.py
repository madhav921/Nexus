"""The app must stay responsive while its database refuses every connection (e.g. a paused free-tier project)."""

from __future__ import annotations

import asyncio
import time

import httpx

from nexus.api.main import create_app
from nexus.config import Settings


async def _refuse(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    await reader.read(100)
    writer.close()


async def test_ui_and_health_stay_up_when_database_is_unreachable() -> None:
    server = await asyncio.start_server(_refuse, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    settings = Settings(
        environment="production",
        database_url=f"postgresql+asyncpg://u:p@127.0.0.1:{port}/x",
        db_pooler="transaction",
        jwt_secret="x" * 48,
        task_backend="sync",
        db_connect_timeout_seconds=1,
        startup_wait_seconds=1.5,
    )
    app = create_app(settings)
    started = time.monotonic()
    async with server, app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            assert (await client.get("/health")).status_code == 200
            assert (await client.get("/ready")).status_code == 503
            login = await client.post("/api/v1/auth/login", json={"email": "a@b.co", "password": "x"})
    assert login.status_code == 503
    assert login.headers["retry-after"]
    assert "127.0.0.1" not in login.text
    assert time.monotonic() - started < 10

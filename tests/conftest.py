from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import httpx
import pytest

from nexus.config import Settings

PASSWORD = "Correct-Horse-Battery-9"


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    return Settings(
        _env_file=None,
        environment="test",
        database_url=f"sqlite+aiosqlite:///{tmp_path}/nexus.db",
        jwt_secret="test-secret-" + "x" * 40,
        log_json=False,
        auth_rate_limit_per_minute=1000,
        api_rate_limit_per_minute=10000,
        investigation_deadline_seconds=120,
        # isolate unit/API tests from CI job env (NEXUS_REDIS_URL etc.)
        redis_url=None,
        task_backend="inline",
        telemetry_backend="sql",
        investigation_model="",
        reports_dir=str(tmp_path / "reports"),
    )


@pytest.fixture
async def services(settings: Settings) -> AsyncIterator[Any]:
    from nexus.application.services import build_services

    svc = await build_services(settings)
    yield svc
    if hasattr(svc.runner, "drain"):
        await svc.runner.drain(timeout=60)
    await svc.container.close()


@pytest.fixture
async def client(settings: Settings, services: Any) -> AsyncIterator[httpx.AsyncClient]:
    from nexus.api.main import create_app

    app = create_app(settings, services)
    app.state.services = services
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as c:
        yield c


async def register_and_login(client: httpx.AsyncClient, email: str, org: str = "Acme") -> dict[str, str]:
    r = await client.post(
        "/api/v1/auth/register", json={"email": email, "password": PASSWORD, "organisation": org}
    )
    assert r.status_code == 201, r.text
    r = await client.post("/api/v1/auth/login", json={"email": email, "password": PASSWORD})
    assert r.status_code == 200, r.text
    tokens = r.json()
    return {"Authorization": f"Bearer {tokens['access_token']}", "_refresh": tokens["refresh_token"]}


def auth(h: dict[str, str]) -> dict[str, str]:
    return {k: v for k, v in h.items() if not k.startswith("_")}


async def wait_for(
    client: httpx.AsyncClient, url: str, headers: dict[str, str], statuses: set[str], timeout: float = 90
) -> dict[str, Any]:
    loop = asyncio.get_running_loop()
    end = loop.time() + timeout
    while loop.time() < end:
        r = await client.get(url, headers=auth(headers))
        body = r.json()
        if body.get("status") in statuses:
            return body
        await asyncio.sleep(0.2)
    raise AssertionError(f"timeout waiting for {statuses}; last={body}")

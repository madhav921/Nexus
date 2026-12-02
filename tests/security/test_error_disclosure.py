"""Infrastructure error text must not reach tenants (UI banners, reports, API bodies)."""

from __future__ import annotations

import pytest
from pydantic import BaseModel

from nexus.application.errors import NotFoundError, public_error
from nexus.tools.registry import MemoryAudit, ToolBudget, ToolContext, ToolError, ToolRegistry, ToolSpec

LEAKY = "connection to server at 10.0.0.5 failed: password authentication failed for user nexus_app"


class _In(BaseModel):
    x: int = 1


class _Out(BaseModel):
    y: int


async def _boom(_ctx: ToolContext, _a: _In) -> _Out:
    raise RuntimeError(LEAKY)


async def test_unexpected_tool_failure_is_reduced_to_its_type_but_audited_in_full() -> None:
    audit = MemoryAudit()
    reg = ToolRegistry(audit)
    reg.register(ToolSpec("boom", "fails", _In, _Out, _boom))
    ctx = ToolContext(tenant_id="t", actor="u", role="user", deps=None, budget=ToolBudget(3))
    with pytest.raises(ToolError) as ei:
        await reg.call("boom", {"x": 1}, ctx)
    assert ei.value.code == "error"
    assert "10.0.0.5" not in str(ei.value) and "password" not in str(ei.value)
    assert str(ei.value) == "boom: internal error (RuntimeError)"
    assert LEAKY in audit.entries[-1]["details"]["error"]  # operators still get the detail


def test_public_error_passes_authored_messages_and_hides_library_text() -> None:
    assert public_error(NotFoundError("incident not found")) == "incident not found"
    assert public_error(ToolError("get_trace", "trace abc not found", code="not_found")) == (
        "get_trace: trace abc not found"
    )
    assert public_error(OSError(LEAKY)) == "internal error (OSError)"


async def test_transient_database_errors_become_retryable_503_without_detail(settings, services) -> None:
    import httpx
    from sqlalchemy.exc import OperationalError

    from nexus.api.main import create_app

    app = create_app(settings, services)

    @app.get("/__boom")
    async def boom() -> None:
        raise OperationalError("select 1", {}, Exception(LEAKY))

    @app.get("/__bug")
    async def bug() -> None:
        raise RuntimeError(LEAKY)

    # registered after the SPA catch-all: move ahead of it
    app.router.routes[:0] = [app.router.routes.pop(), app.router.routes.pop()]
    transport = httpx.ASGITransport(app=app, raise_app_exceptions=False)
    async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
        r = await c.get("/__boom")
        assert r.status_code == 503 and r.headers["retry-after"] == "2"
        assert "10.0.0.5" not in r.text
        r = await c.get("/__bug")
        assert r.status_code == 500 and "10.0.0.5" not in r.text

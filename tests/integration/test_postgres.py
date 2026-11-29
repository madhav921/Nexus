"""Runs against a real PostgreSQL + pgvector when NEXUS_TEST_POSTGRES_URL is set (CI integration workflow)."""

from __future__ import annotations

import os
import subprocess
import sys
import uuid

import pytest

from nexus.application.auth_service import Principal
from nexus.config import Settings

PG = os.environ.get("NEXUS_TEST_POSTGRES_URL")
pytestmark = [pytest.mark.integration, pytest.mark.skipif(not PG, reason="NEXUS_TEST_POSTGRES_URL not set")]


@pytest.fixture(scope="module")
def migrated() -> str:
    assert PG
    env = {**os.environ, "NEXUS_DATABASE_URL": PG}
    subprocess.run([sys.executable, "-m", "alembic", "upgrade", "head"], check=True, env=env)
    return PG


async def test_investigation_on_postgres_with_checkpoints_and_pgvector(migrated: str) -> None:
    from nexus.application.services import build_services

    settings = Settings(_env_file=None, environment="test", database_url=migrated, jwt_secret="x" * 40)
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
            _, again = await svc.remediation.decide(admin, a["action_id"], False)
            assert again is None  # already claimed; no double resume
        status = await svc.investigations.run(
            inv.id, resume_value={"decisions": await svc.remediation.decisions(inv.id)}, resume=True
        )
        assert status == "completed"
        inc = await svc.incidents.get(admin, inc.id)
        assert inc.status == "resolved" and inc.report["verification"]["outcome"] == "recovered"
    finally:
        await svc.container.close()

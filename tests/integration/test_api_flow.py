"""End-to-end API flow on SQLite: demo incident -> investigation -> approval interrupt -> approve -> verified."""

from __future__ import annotations

from tests.conftest import auth, register_and_login, wait_for


async def test_full_incident_lifecycle(client, services):
    h = await register_and_login(client, "admin@acme.io")
    r = await client.post("/api/v1/knowledge/seed", headers=auth(h))
    assert r.status_code == 200 and r.json()["runbooks"] > 0

    r = await client.post(
        "/api/v1/incidents/demo", json={"scenario": "database_connection_exhaustion"}, headers=auth(h)
    )
    assert r.status_code == 201, r.text
    incident = r.json()
    inc = await wait_for(
        client, f"/api/v1/incidents/{incident['id']}", h, {"awaiting_approval", "investigated"}
    )
    assert inc["status"] == "awaiting_approval"

    report = (await client.get(f"/api/v1/incidents/{incident['id']}/report", headers=auth(h))).json()
    top = report["top_hypothesis"]
    assert top["category"] == "db_connection_exhaustion" and top["component"] == "product-catalog"

    # every evidence reference in every hypothesis must exist in the persisted evidence
    ev = (await client.get(f"/api/v1/incidents/{incident['id']}/evidence?limit=200", headers=auth(h))).json()
    ids = {e["evidence_id"] for e in ev["items"]}
    for hyp in report["hypotheses"]:
        assert set(hyp["supporting_evidence"]) <= ids
        assert set(hyp["contradicting_evidence"]) <= ids

    timeline = (await client.get(f"/api/v1/incidents/{incident['id']}/timeline", headers=auth(h))).json()
    assert timeline["timeline"]

    actions = report["remediation"]["actions"]
    assert actions and all(a["approval_status"] == "pending" for a in actions)
    r = await client.post(
        f"/api/v1/remediations/{actions[0]['action_id']}/approve", json={"reason": "go"}, headers=auth(h)
    )
    assert r.status_code == 200, r.text
    # approving resumes the investigation; the remaining actions expire and can no longer be decided
    for a in actions[1:]:
        r = await client.post(f"/api/v1/remediations/{a['action_id']}/reject", json={}, headers=auth(h))
        assert r.status_code == 409, r.text
        rec = (await client.get(f"/api/v1/remediations/{a['action_id']}", headers=auth(h))).json()
        assert rec["approval_status"] == "expired" and rec["execution_status"] == "not_started"
    pending = (await client.get("/api/v1/remediations?status=pending", headers=auth(h))).json()
    assert all(p["incident_id"] != incident["id"] for p in pending)

    inc = await wait_for(client, f"/api/v1/incidents/{incident['id']}", h, {"resolved", "unresolved"})
    assert inc["status"] == "resolved"
    report = (await client.get(f"/api/v1/incidents/{incident['id']}/report", headers=auth(h))).json()
    assert report["verification"]["outcome"] == "recovered"
    assert report["top_hypothesis"]["status"] == "verified"
    act = (await client.get(f"/api/v1/remediations/{actions[0]['action_id']}", headers=auth(h))).json()
    assert act["execution_status"] == "succeeded"


async def test_investigation_idempotency_and_events(client, services):
    h = await register_and_login(client, "ops@acme.io")
    r = await client.post(
        "/api/v1/incidents/demo", json={"scenario": "service_crash", "investigate": False}, headers=auth(h)
    )
    inc_id = r.json()["id"]
    body = {"incident_id": inc_id, "idempotency_key": "alert-123"}
    a = await client.post("/api/v1/investigations", json=body, headers=auth(h))
    b = await client.post("/api/v1/investigations", json=body, headers=auth(h))
    assert a.status_code == b.status_code == 202
    assert a.json()["id"] == b.json()["id"]
    inv = await wait_for(
        client, f"/api/v1/investigations/{a.json()['id']}", h, {"awaiting_approval", "completed", "failed"}
    )
    assert inv["status"] == "awaiting_approval"
    assert inv["tool_calls"] > 5
    events = services.investigations
    from nexus.application.auth_service import Principal

    me = (await client.get("/api/v1/auth/me", headers=auth(h))).json()
    evs = await events.events(Principal(me["user_id"], me["tenant_id"], me["role"]), inv["id"])
    stages = {e.stage for e in evs}
    assert {"triage", "logs", "metrics", "traces", "root_cause", "report"} <= stages


async def test_list_incidents_pagination_and_filter(client):
    h = await register_and_login(client, "list@acme.io")
    for _ in range(3):
        await client.post(
            "/api/v1/incidents",
            headers=auth(h),
            json={
                "title": "Checkout errors",
                "window_start": "2026-11-01T10:00:00Z",
                "window_end": "2026-11-01T11:00:00Z",
                "investigate": False,
            },
        )
    r = await client.get("/api/v1/incidents?limit=2&offset=0", headers=auth(h))
    body = r.json()
    assert body["total"] == 3 and len(body["items"]) == 2
    r = await client.get("/api/v1/incidents?status=resolved", headers=auth(h))
    assert r.json()["total"] == 0


async def test_integrations_and_tools(client):
    h = await register_and_login(client, "int@acme.io")
    r = await client.get("/api/v1/integrations", headers=auth(h))
    names = {i["name"] for i in r.json()}
    assert {"zeek", "suricata", "loghub", "opentelemetry", "prometheus"} <= names
    health = (await client.get("/api/v1/integrations/health", headers=auth(h))).json()
    assert any(x["name"] == "database" and x["status"] == "ok" for x in health)
    tools = (await client.get("/api/v1/tools", headers=auth(h))).json()
    assert len(tools) >= 14 and all("parameters" in t for t in tools)


async def test_otlp_and_upload_ingestion(client):
    h = await register_and_login(client, "ing@acme.io")
    payload = {
        "resourceLogs": [
            {
                "resource": {"attributes": [{"key": "service.name", "value": {"stringValue": "api"}}]},
                "scopeLogs": [
                    {
                        "logRecords": [
                            {
                                "timeUnixNano": "1767225600000000000",
                                "severityNumber": 17,
                                "body": {"stringValue": "boom"},
                            }
                        ]
                    }
                ],
            }
        ]
    }
    r = await client.post("/api/v1/ingest/otlp/logs", json=payload, headers=auth(h))
    assert r.status_code == 200 and r.json()["events"] == 1
    files = {
        "file": (
            "app.log",
            b"2026-11-01T10:00:00Z ERROR db timeout\n2026-11-01T10:00:01Z INFO ok\n",
            "text/plain",
        )
    }
    r = await client.post(
        "/api/v1/ingest/upload", files=files, data={"source": "generic", "service": "api"}, headers=auth(h)
    )
    assert r.status_code == 200, r.text
    assert r.json()["events"] == 2


async def test_evaluation_run_via_api(client):
    h = await register_and_login(client, "eval@acme.io")
    r = await client.post(
        "/api/v1/evaluations/run",
        json={"tiers": ["standard"], "approaches": ["nexus"], "limit": 2},
        headers=auth(h),
    )
    assert r.status_code == 202
    run = await wait_for(
        client, f"/api/v1/evaluations/{r.json()['id']}", h, {"completed", "failed"}, timeout=120
    )
    assert run["status"] == "completed", run["error"]
    assert run["results"]["summary"]["nexus"]["scenarios"] == 2


async def test_sync_task_backend_runs_inside_the_request(settings, tmp_path):
    """Serverless mode: the demo request returns only after the investigation reached the approval interrupt."""
    import httpx

    from nexus.api.main import create_app
    from nexus.application.services import build_services

    s = settings.model_copy(update={"task_backend": "sync"})
    svc = await build_services(s)
    app = create_app(s, svc)
    try:
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t") as c:
            h = await register_and_login(c, "sync@acme.io")
            r = await c.post("/api/v1/incidents/demo", json={"scenario": "service_crash"}, headers=auth(h))
            inc = (await c.get(f"/api/v1/incidents/{r.json()['id']}", headers=auth(h))).json()
            assert inc["status"] == "awaiting_approval"  # no polling needed
    finally:
        await svc.container.close()


async def test_unreachable_database_keeps_app_up_and_ready_reports_503(settings):
    """A failed service build at startup must not take down /health; /ready answers 503."""
    import httpx

    from nexus.api.main import create_app

    s = settings.model_copy(
        update={"database_url": "postgresql+asyncpg://u:p@127.0.0.1:1/none", "checkpoint_url": None}
    )
    app = create_app(s)
    transport = httpx.ASGITransport(app=app)
    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(transport=transport, base_url="http://t") as c,
    ):
        assert (await c.get("/health")).status_code == 200
        r = await c.get("/ready")
        assert r.status_code == 503
        assert r.json()["status"] == "not_ready"
        assert "p@" not in r.text


async def test_sync_mode_closes_out_interrupted_investigations_on_cold_start(settings):
    """Serverless: an investigation whose request died is failed (not re-run inside startup); incident reopens."""
    from datetime import UTC, datetime, timedelta

    from nexus.application.auth_service import Principal
    from nexus.application.services import build_services
    from nexus.infrastructure.db.models import Incident, Investigation

    s = settings.model_copy(update={"task_backend": "sync"})
    svc = await build_services(s)
    try:
        reg = await svc.auth.register("stale@acme.io", "Correct-Horse-Battery-9", "Acme")
        admin = Principal(reg.user_id, reg.tenant_id, "admin")
        now = datetime.now(UTC)
        inc = await svc.incidents.create(admin, "stuck", "x", now - timedelta(hours=1), now, ["payment"])
        inv, _ = await svc.investigations.create(admin, inc.id, None)
        async with svc.container.db.session() as sess:
            row = await sess.get(Investigation, inv.id)
            row.status, row.created_at = "running", datetime.now(UTC) - timedelta(hours=1)
            (await sess.get(Incident, inc.id)).status = "investigating"
        assert await svc.recover_stale() == 0
        async with svc.container.db.session() as sess:
            row = await sess.get(Investigation, inv.id)
            assert row.status == "failed" and "Re-investigate" in row.error
            assert (await sess.get(Incident, inc.id)).status == "open"
    finally:
        await svc.container.close()

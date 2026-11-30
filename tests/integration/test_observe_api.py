"""Operations-dashboard API over demo telemetry."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from tests.conftest import auth, register_and_login


async def test_observe_endpoints_over_demo_telemetry(client):
    h = await register_and_login(client, "obs@acme.io")
    r = await client.post(
        "/api/v1/incidents/demo",
        json={"scenario": "database_connection_exhaustion", "investigate": False},
        headers=auth(h),
    )
    assert r.status_code == 201
    end = datetime.now(UTC)
    w = {"start": (end - timedelta(minutes=30)).isoformat(), "end": end.isoformat()}

    cat = (await client.get("/api/v1/observe/catalog", params=w, headers=auth(h))).json()
    assert "product-catalog" in cat["services"] and "error_rate" in cat["metrics"]

    wl = (await client.get("/api/v1/observe/watchlist", params=w, headers=auth(h))).json()
    by = {r["service"]: r for r in wl["services"]}
    assert by["product-catalog"]["status"] == "critical"
    assert by["ad"]["status"] in ("ok", "warning")
    assert len(by["product-catalog"]["metrics"]["error_rate"]["spark"]) > 10
    assert wl["services"][0]["status"] == "critical"  # worst first

    s = (
        await client.get(
            "/api/v1/observe/series",
            params={**w, "metric": "error_rate", "service": ["product-catalog", "ad"], "points": 60},
            headers=auth(h),
        )
    ).json()
    assert [x["service"] for x in s["series"]] == ["product-catalog", "ad"]
    assert 0 < len(s["series"][0]["points"]) <= 60

    ev = (await client.get("/api/v1/observe/events", params=w, headers=auth(h))).json()
    assert ev["incidents"] and isinstance(ev["changes"], list)

    logs = (
        await client.get(
            "/api/v1/observe/logs",
            params={**w, "service": "product-catalog", "min_severity": 40, "limit": 20},
            headers=auth(h),
        )
    ).json()
    assert logs["events"] and all(e["severity"] in ("ERROR", "CRITICAL") for e in logs["events"])

    vol = (
        await client.get("/api/v1/observe/log-volume", params={**w, "buckets": 30}, headers=auth(h))
    ).json()
    assert any(b.get("error") for b in vol["buckets"])


async def test_observe_validation_and_tenant_isolation(client):
    a = await register_and_login(client, "obsa@a.io", "Org A")
    b = await register_and_login(client, "obsb@b.io", "Org B")
    await client.post(
        "/api/v1/incidents/demo", json={"scenario": "service_crash", "investigate": False}, headers=auth(a)
    )
    end = datetime.now(UTC)
    w = {"start": (end - timedelta(minutes=30)).isoformat(), "end": end.isoformat()}
    logs_b = (await client.get("/api/v1/observe/logs", params=w, headers=auth(b))).json()
    assert logs_b["events"] == []
    bad = await client.get(
        "/api/v1/observe/series", params={**w, "metric": "x;drop", "points": 60}, headers=auth(a)
    )
    assert bad.status_code == 422
    too_long = {"start": (end - timedelta(days=30)).isoformat(), "end": end.isoformat()}
    assert (await client.get("/api/v1/observe/catalog", params=too_long, headers=auth(a))).status_code == 422

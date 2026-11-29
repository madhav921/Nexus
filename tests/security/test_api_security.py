"""Authentication, authorization, tenant isolation and HTTP hardening."""

from __future__ import annotations

import pytest

from tests.conftest import PASSWORD, auth, register_and_login


async def test_requires_authentication(client):
    for path in ("/api/v1/incidents", "/api/v1/integrations", "/api/v1/tools", "/api/v1/evaluations"):
        r = await client.get(path)
        assert r.status_code == 401, path
        assert r.json()["error"]["code"] == "unauthorized"


async def test_invalid_and_tampered_tokens_rejected(client):
    h = await register_and_login(client, "a@x.io")
    token = h["Authorization"].split()[1]
    tampered = token[:-4] + ("AAAA" if not token.endswith("AAAA") else "BBBB")
    r = await client.get("/api/v1/incidents", headers={"Authorization": f"Bearer {tampered}"})
    assert r.status_code == 401
    import jwt

    forged = jwt.encode(
        {"sub": "x", "tid": "y", "role": "admin", "type": "access", "exp": 9999999999},
        "wrong-secret-that-is-long-enough-for-hs256!",
        algorithm="HS256",
    )
    assert (
        await client.get("/api/v1/incidents", headers={"Authorization": f"Bearer {forged}"})
    ).status_code == 401
    none_alg = (
        jwt.encode(
            {"sub": "x", "tid": "y", "role": "admin", "type": "access", "exp": 9999999999},
            "",
            algorithm="none",
        )
        if hasattr(jwt, "encode")
        else ""
    )
    assert (
        await client.get("/api/v1/incidents", headers={"Authorization": f"Bearer {none_alg}"})
    ).status_code == 401


async def test_tenant_isolation(client):
    a = await register_and_login(client, "alice@a.io", "Org A")
    b = await register_and_login(client, "bob@b.io", "Org B")
    r = await client.post(
        "/api/v1/incidents",
        headers=auth(a),
        json={
            "title": "A's incident",
            "window_start": "2026-11-01T10:00:00Z",
            "window_end": "2026-11-01T11:00:00Z",
            "investigate": False,
        },
    )
    inc_id = r.json()["id"]
    assert (await client.get(f"/api/v1/incidents/{inc_id}", headers=auth(b))).status_code == 404
    assert (await client.get(f"/api/v1/incidents/{inc_id}/evidence", headers=auth(b))).status_code == 404
    assert (await client.get("/api/v1/incidents", headers=auth(b))).json()["total"] == 0
    r = await client.post("/api/v1/investigations", headers=auth(b), json={"incident_id": inc_id})
    assert r.status_code == 404


async def test_rbac_viewer_and_user(client, services):
    admin = await register_and_login(client, "root@r.io")
    for email, role in (("viewer@r.io", "viewer"), ("user@r.io", "user")):
        r = await client.post(
            "/api/v1/users", headers=auth(admin), json={"email": email, "password": PASSWORD, "role": role}
        )
        assert r.status_code == 201, r.text
    lv = await client.post("/api/v1/auth/login", json={"email": "viewer@r.io", "password": PASSWORD})
    viewer = {"Authorization": f"Bearer {lv.json()['access_token']}"}
    lu = await client.post("/api/v1/auth/login", json={"email": "user@r.io", "password": PASSWORD})
    user = {"Authorization": f"Bearer {lu.json()['access_token']}"}
    # viewers may read but not ingest / start investigations / create users
    assert (await client.get("/api/v1/incidents", headers=viewer)).status_code == 200
    r = await client.post("/api/v1/ingest/lines", headers=viewer, json={"source": "generic", "lines": ["x"]})
    assert r.status_code == 403
    r = await client.post("/api/v1/users", headers=user, json={"email": "z@r.io", "password": PASSWORD})
    assert r.status_code == 403
    # standard users cannot approve remediation or run evaluations
    assert (await client.post("/api/v1/remediations/act_x/approve", headers=user, json={})).status_code == 403
    assert (await client.post("/api/v1/evaluations/run", headers=user, json={})).status_code == 403


async def test_refresh_rotation_and_reuse_detection(client):
    h = await register_and_login(client, "rot@x.io")
    old = h["_refresh"]
    r = await client.post("/api/v1/auth/refresh", json={"refresh_token": old})
    assert r.status_code == 200
    new = r.json()["refresh_token"]
    # replaying the rotated token revokes the whole family
    assert (await client.post("/api/v1/auth/refresh", json={"refresh_token": old})).status_code == 401
    assert (await client.post("/api/v1/auth/refresh", json={"refresh_token": new})).status_code == 401


async def test_logout_revokes_refresh_token(client):
    h = await register_and_login(client, "out@x.io")
    assert (
        await client.post("/api/v1/auth/logout", json={"refresh_token": h["_refresh"]})
    ).status_code == 204
    assert (
        await client.post("/api/v1/auth/refresh", json={"refresh_token": h["_refresh"]})
    ).status_code == 401


async def test_login_failure_is_generic(client):
    await register_and_login(client, "gen@x.io")
    r1 = await client.post("/api/v1/auth/login", json={"email": "gen@x.io", "password": "wrong-password-123"})
    r2 = await client.post(
        "/api/v1/auth/login", json={"email": "nobody@x.io", "password": "wrong-password-123"}
    )
    assert r1.status_code == r2.status_code == 401
    assert r1.json()["error"]["message"] == r2.json()["error"]["message"]


@pytest.mark.parametrize("password", ["short", "alllowercaseletters", "ALLUPPER12345678"])
async def test_weak_passwords_rejected(client, password):
    r = await client.post(
        "/api/v1/auth/register", json={"email": "w@x.io", "password": password, "organisation": "W"}
    )
    assert r.status_code == 422


async def test_security_headers_and_request_id(client):
    r = await client.get("/health", headers={"X-Request-ID": "abc-123"})
    assert r.headers["x-content-type-options"] == "nosniff"
    assert r.headers["x-frame-options"] == "DENY"
    assert "frame-ancestors 'none'" in r.headers["content-security-policy"]
    assert r.headers["x-request-id"] == "abc-123"
    r = await client.get("/health", headers={"X-Request-ID": "bad id\r\n"})
    assert r.headers["x-request-id"] != "bad id\r\n"


async def test_request_size_limit(client, settings):
    h = await register_and_login(client, "big@x.io")
    big = "x" * (settings.max_request_bytes + 10)
    r = await client.post(
        "/api/v1/incidents",
        headers={**auth(h), "content-type": "application/json"},
        content=f'{{"title": "{big}"}}',
    )
    assert r.status_code == 413


async def test_upload_validation(client):
    h = await register_and_login(client, "up@x.io")
    for name in ("../../etc/passwd", "evil.exe", "shell.sh", "noext"):
        r = await client.post(
            "/api/v1/ingest/upload", headers=auth(h), files={"file": (name, b"data", "text/plain")}
        )
        assert r.status_code == 422, name
    r = await client.post(
        "/api/v1/ingest/upload", headers=auth(h), files={"file": ("bin.log", b"\x00\x01\x02", "text/plain")}
    )
    assert r.status_code == 422


async def test_sql_injection_attempts_are_inert(client):
    h = await register_and_login(client, "sqli@x.io")
    r = await client.get(
        "/api/v1/incidents", params={"q": "' OR 1=1; DROP TABLE incidents; --"}, headers=auth(h)
    )
    assert r.status_code == 200 and r.json()["total"] == 0
    r = await client.get("/api/v1/incidents/' OR '1'='1", headers=auth(h))
    assert r.status_code == 404
    assert (await client.get("/api/v1/incidents", headers=auth(h))).status_code == 200


async def test_safe_error_responses(client):
    h = await register_and_login(client, "err@x.io")
    r = await client.post("/api/v1/incidents", headers=auth(h), json={"title": "x"})
    assert r.status_code == 422
    body = r.json()
    assert "Traceback" not in r.text and body["error"]["code"] == "validation_failed"


async def test_rate_limit(settings, services):
    import httpx

    from nexus.api.main import create_app

    s = settings.model_copy(update={"auth_rate_limit_per_minute": 3})
    app = create_app(s, services)
    app.state.services = services
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t") as c:
        codes = [
            (
                await c.post("/api/v1/auth/login", json={"email": "r@x.io", "password": "whatever-123"})
            ).status_code
            for _ in range(5)
        ]
    assert codes[:3] == [401, 401, 401] and codes[-1] == 429


async def test_registration_can_be_disabled(settings, services):
    import httpx

    from nexus.api.main import create_app

    services.auth.settings = settings.model_copy(update={"allow_registration": False})
    app = create_app(settings, services)
    app.state.services = services
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t") as c:
        r = await c.post(
            "/api/v1/auth/register", json={"email": "n@x.io", "password": PASSWORD, "organisation": "Org N"}
        )
    assert r.status_code == 403

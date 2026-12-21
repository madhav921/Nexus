"""orjson <= 3.13.0 has unpatched memory-safety / parser-differential advisories (Dec 2026).

The pip-audit step ignores them on the grounds that Nexus never calls orjson. These tests keep that true:
no Nexus module may import it, and a full investigation through the API must not invoke it.
"""

from __future__ import annotations

import pathlib
import re

import orjson

from tests.conftest import auth, register_and_login, wait_for

ROOT = pathlib.Path(__file__).resolve().parents[2]


def test_nexus_code_never_imports_orjson():
    offenders = [
        str(p.relative_to(ROOT))
        for d in ("nexus", "api", "scripts")
        for p in (ROOT / d).rglob("*.py")
        if re.search(r"^\s*(import|from)\s+orjson\b", p.read_text(), re.M)
    ]
    assert offenders == [], f"orjson has unpatched CVEs; use json/pydantic instead: {offenders}"


async def test_full_investigation_never_calls_orjson(monkeypatch, client):
    from langsmith._internal import _orjson as langsmith_orjson  # binds dumps/loads at import time

    calls: list[str] = []
    for mod in (orjson, langsmith_orjson):
        for name in ("dumps", "loads"):
            orig = getattr(mod, name)

            def spy(*a, _o=orig, _n=f"{mod.__name__}.{name}", **k):
                calls.append(_n)
                return _o(*a, **k)

            monkeypatch.setattr(mod, name, spy)

    h = await register_and_login(client, "orjson@example.com")
    await client.post("/api/v1/knowledge/seed", headers=auth(h))
    r = await client.post(
        "/api/v1/incidents/demo", json={"scenario": "database_connection_exhaustion"}, headers=auth(h)
    )
    assert r.status_code == 201, r.text
    iid = r.json()["id"]
    await wait_for(client, f"/api/v1/incidents/{iid}", h, {"awaiting_approval", "investigated"})
    report = (await client.get(f"/api/v1/incidents/{iid}/report", headers=auth(h))).json()
    action = report["remediation"]["actions"][0]["action_id"]
    r = await client.post(f"/api/v1/remediations/{action}/approve", json={"reason": "go"}, headers=auth(h))
    assert r.status_code == 200, r.text
    await wait_for(client, f"/api/v1/incidents/{iid}", h, {"resolved", "unresolved"})
    assert calls == [], f"orjson was called during an investigation: {calls}"

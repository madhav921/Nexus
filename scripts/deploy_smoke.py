"""Post-deploy smoke test against a running Nexus instance (stdlib only, no repo install needed).

    python scripts/deploy_smoke.py https://your-deployment.example [--burst 60] [--scenarios brute_force,port_scan]

Registers a throwaway organisation, runs a demo incident end to end (with NEXUS_TASK_BACKEND=sync the
request returns once the investigation reached the approval gate; otherwise it polls), and checks the
ops-terminal endpoints. Exits non-zero on the first failure.
"""

from __future__ import annotations

import json
import secrets
import sys
import time
import urllib.error
import urllib.request
import uuid
from typing import Any
from urllib.parse import quote

PASSWORD = "Sm0ke-" + secrets.token_urlsafe(16)  # throwaway account per run


def call(base: str, method: str, path: str, body: Any = None, token: str | None = None) -> tuple[int, Any]:
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(base + path, data=data, method=method)  # noqa: S310 - scheme checked in main
    req.add_header("Accept", "application/json")
    if data is not None:
        req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(req, timeout=150) as r:  # noqa: S310
            raw = r.read()
            status = r.status
    except urllib.error.HTTPError as e:
        raw, status = e.read(), e.code
    try:
        return status, json.loads(raw) if raw else None
    except json.JSONDecodeError:
        return status, raw[:200]


def _arg(name: str, default: str) -> str:
    return sys.argv[sys.argv.index(name) + 1] if name in sys.argv else default


def check(cond: bool, what: str, detail: Any = "") -> None:
    print(("ok   " if cond else "FAIL ") + what + (f"  {detail}" if detail and not cond else ""))
    if not cond:
        sys.exit(1)


def main(base: str) -> None:
    base = base.rstrip("/")
    if not base.startswith(("https://", "http://")):
        sys.exit("base URL must be http(s)")
    t0 = time.monotonic()
    s, b = call(base, "GET", "/health")
    check(s == 200, "GET /health", b)
    s, b = call(base, "GET", "/ready")
    check(s == 200 and b.get("status") == "ready", "GET /ready", b)

    email = f"smoke-{uuid.uuid4().hex[:8]}@smoke.nexus.dev"
    s, b = call(
        base, "POST", "/api/v1/auth/register", {"email": email, "password": PASSWORD, "organisation": "Smoke"}
    )
    check(s == 201, "register", b)
    s, b = call(base, "POST", "/api/v1/auth/login", {"email": email, "password": PASSWORD})
    check(s == 200 and "access_token" in b, "login", b)
    tok = b["access_token"]

    s, b = call(base, "POST", "/api/v1/incidents/demo", {"scenario": "service_crash"}, tok)
    check(s in (200, 201, 202), "start demo incident", b)
    inc_id = b["id"]
    deadline = time.monotonic() + 180
    inc: Any = {}
    while time.monotonic() < deadline:
        s, inc = call(base, "GET", f"/api/v1/incidents/{inc_id}", token=tok)
        if inc.get("status") in ("awaiting_approval", "resolved", "failed"):
            break
        time.sleep(3)
    check(inc.get("status") == "awaiting_approval", "investigation reached approval gate", inc.get("status"))
    check(bool(inc.get("has_report")), "incident has report", inc)
    s, report = call(base, "GET", f"/api/v1/incidents/{inc_id}/report", token=tok)
    check(s == 200 and isinstance(report, dict), "GET incident report", report)
    rc = report.get("top_hypothesis") or {}
    check(bool(rc.get("category")), "report names a root-cause hypothesis", report.get("summary"))
    print(f"     root cause: {rc.get('category')} @ {rc.get('component')}  confidence={rc.get('confidence')}")

    win = "start=" + quote(inc["window_start"]) + "&end=" + quote(inc["window_end"])
    for path in ("catalog", "watchlist", "events", "logs", "log-volume"):
        s, b = call(base, "GET", f"/api/v1/observe/{path}?{win}", token=tok)
        check(s == 200, f"GET /api/v1/observe/{path}", b)
    s, b = call(base, "GET", f"/api/v1/observe/series?metric=error_rate&{win}", token=tok)
    check(s == 200, "GET /api/v1/observe/series", b)

    s, b = call(base, "GET", f"/api/v1/network/findings?{win}", token=tok)
    check(s == 200, "GET /api/v1/network/findings (Zeek + Suricata analysers)", b)

    # The ops terminal fires ~8 requests per refresh; many tabs/users multiply that. Burst the read
    # endpoints concurrently: with a transaction pooler there must be no 5xx (previously EMAXCONNSESSION).
    burst = int(_arg("--burst", "0"))
    if burst:
        from concurrent.futures import ThreadPoolExecutor

        paths = [
            f"/api/v1/observe/{x}?{win}" for x in ("watchlist", "logs", "events", "log-volume", "catalog")
        ]
        paths += ["/api/v1/incidents", f"/api/v1/observe/series?metric=error_rate&{win}"]
        jobs = [paths[i % len(paths)] for i in range(burst)]
        with ThreadPoolExecutor(max_workers=min(burst, 40)) as pool:
            statuses = list(pool.map(lambda path: call(base, "GET", path, token=tok)[0], jobs))
        bad = [st for st in statuses if st >= 500]
        check(not bad, f"{burst} concurrent dashboard reads without 5xx", sorted(set(statuses)))

    scenarios = _arg("--scenarios", "")
    for sc in [x for x in scenarios.split(",") if x]:
        s, b = call(base, "POST", "/api/v1/incidents/demo", {"scenario": sc}, tok)
        check(s in (200, 201, 202), f"demo {sc}: created", b)
        s, i2 = call(base, "GET", f"/api/v1/incidents/{b['id']}", token=tok)
        check(
            i2.get("status") == "awaiting_approval" and i2.get("has_report"), f"demo {sc}: report ready", i2
        )

    s, b = call(base, "GET", "/")
    check(s == 200, "GET / (ops terminal UI)")
    print(f"smoke passed in {time.monotonic() - t0:.1f}s")


if __name__ == "__main__":
    if len(sys.argv) < 2 or sys.argv[1].startswith("-"):
        sys.exit(__doc__)
    main(sys.argv[1])

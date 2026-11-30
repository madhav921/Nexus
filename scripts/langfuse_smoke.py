"""Langfuse smoke test: run a demo investigation with tracing to Langfuse, then read the trace back via its API.

Requires a running Langfuse v3 (``docker compose --profile langfuse up``) and a project API key pair:

    NEXUS_LANGFUSE_HOST=http://localhost:3001 NEXUS_LANGFUSE_PUBLIC_KEY=pk-lf-... \\
    NEXUS_LANGFUSE_SECRET_KEY=sk-lf-... python scripts/langfuse_smoke.py

Checks that the root span arrives as a Langfuse trace and that the agent/tool spans of the LangGraph workflow
arrive as observations of that trace.
"""

from __future__ import annotations

import secrets
import sys
import time
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import httpx

from nexus import cli
from nexus.config import get_settings
from nexus.observability.tracing import langfuse_auth_header, setup_tracing, tracer

TIMEOUT_S = 240


def _get(client: httpx.Client, path: str, **params: Any) -> dict[str, Any]:
    r = client.get(path, params=params)
    r.raise_for_status()
    data: dict[str, Any] = r.json()
    return data


def main() -> int:
    settings = get_settings()
    host, pk, sk = settings.langfuse_host, settings.langfuse_public_key, settings.langfuse_secret_key
    if not (host and pk and sk):
        print("set NEXUS_LANGFUSE_HOST, NEXUS_LANGFUSE_PUBLIC_KEY and NEXUS_LANGFUSE_SECRET_KEY")
        return 2
    client = httpx.Client(
        timeout=30, base_url=host.rstrip("/"), headers=langfuse_auth_header(pk, sk.get_secret_value())
    )
    health = client.get("/api/public/health")
    print(f"langfuse health: {health.status_code} {health.text[:200]}")
    health.raise_for_status()

    if not setup_tracing(settings, service_name="nexus-langfuse-smoke"):
        print("tracing was not enabled")
        return 1
    root_name = f"nexus langfuse smoke {secrets.token_hex(4)}"
    with tracer.start_as_current_span(root_name):
        rc = cli.main(["demo", "--scenario", "database_connection_exhaustion", "--approve", "0"])
    if rc != 0:
        print(f"demo exited with {rc}")
        return 1
    from opentelemetry import trace

    provider: Any = trace.get_tracer_provider()
    if not provider.force_flush(30_000):
        print("span export did not flush")
        return 1
    print(f"exported spans under root '{root_name}'; waiting for Langfuse ingestion")

    deadline = time.monotonic() + TIMEOUT_S
    trace_id = None
    observations: list[dict[str, Any]] = []
    while time.monotonic() < deadline:
        try:
            traces = _get(client, "/api/public/traces", name=root_name, limit=5).get("data", [])
            if traces:
                trace_id = traces[0]["id"]
                observations = _get(client, "/api/public/observations", traceId=trace_id, limit=100).get(
                    "data", []
                )
        except httpx.HTTPError as exc:  # transient while Langfuse is still warming up
            print(f"langfuse API not ready: {exc!r}")
        if trace_id:
            names = {o.get("name") or "" for o in observations}
            if any(n.startswith("agent ") for n in names) and any(n.startswith("tool ") for n in names):
                break
        time.sleep(5)
    names = sorted({o.get("name") or "" for o in observations})
    print(f"trace id: {trace_id}; {len(observations)} observations: {names}")
    if not trace_id:
        print("FAIL: trace not found in Langfuse")
        return 1
    agents = [n for n in names if n.startswith("agent ")]
    tools = [n for n in names if n.startswith("tool ")]
    if not agents or not tools:
        print(f"FAIL: expected agent and tool observations, got agents={agents} tools={tools}")
        return 1
    print(
        f"OK: Langfuse received the investigation trace ({len(agents)} agent and {len(tools)} tool span names)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

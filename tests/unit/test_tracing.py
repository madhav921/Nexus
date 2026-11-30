"""Tracing export wiring: spans reach the OTLP endpoint and Langfuse's OTLP ingestion path with Basic auth."""

from __future__ import annotations

import base64
import threading
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from nexus.config import Settings
from nexus.observability.tracing import (
    build_tracer_provider,
    langfuse_auth_header,
    langfuse_otlp_endpoint,
)


class _Capture(BaseHTTPRequestHandler):
    received: list[tuple[str, dict[str, str], bytes]] = []

    def do_POST(self) -> None:
        body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        self.received.append((self.path, dict(self.headers), body))
        self.send_response(200)
        self.send_header("Content-Type", "application/x-protobuf")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *args: object) -> None:
        pass


@pytest.fixture()
def capture() -> Iterator[tuple[str, list[tuple[str, dict[str, str], bytes]]]]:
    _Capture.received = []
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Capture)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        yield f"http://127.0.0.1:{srv.server_port}", _Capture.received
    finally:
        srv.shutdown()


def test_langfuse_helpers() -> None:
    assert langfuse_otlp_endpoint("http://lf:3000/") == "http://lf:3000/api/public/otel/v1/traces"
    hdr = langfuse_auth_header("pk-lf-1", "sk-lf-2")["Authorization"]
    assert hdr.startswith("Basic ") and base64.b64decode(hdr[6:]) == b"pk-lf-1:sk-lf-2"


def test_no_provider_without_configuration() -> None:
    s = Settings(otel_exporter_endpoint="", langfuse_host=None, _env_file=None)  # type: ignore[call-arg]
    assert build_tracer_provider(s) is None
    # Langfuse host alone (no keys) is not enough to export
    s = Settings(otel_exporter_endpoint="", langfuse_host="http://lf", _env_file=None)  # type: ignore[call-arg]
    assert build_tracer_provider(s) is None


def test_spans_exported_to_collector_and_langfuse(
    capture: tuple[str, list[tuple[str, dict[str, str], bytes]]],
) -> None:
    url, received = capture
    s = Settings(  # type: ignore[call-arg]
        otel_exporter_endpoint=url,
        langfuse_host=url + "/",
        langfuse_public_key="pk-lf-test",
        langfuse_secret_key="sk-lf-test",
        _env_file=None,
    )
    provider = build_tracer_provider(s, service_name="nexus-test")
    assert provider is not None
    tracer = provider.get_tracer("test")
    with tracer.start_as_current_span("agent triage_agent") as span:
        span.set_attribute("nexus.investigation", "inv-123")
    assert provider.force_flush(10_000)
    provider.shutdown()

    by_path = {p: (h, b) for p, h, b in received}
    assert set(by_path) == {"/v1/traces", "/api/public/otel/v1/traces"}
    lf_headers, _ = by_path["/api/public/otel/v1/traces"]
    auth = {k.lower(): v for k, v in lf_headers.items()}["authorization"]
    assert base64.b64decode(auth.split()[1]) == b"pk-lf-test:sk-lf-test"
    for _, body in by_path.values():
        assert b"agent triage_agent" in body and b"inv-123" in body and b"nexus-test" in body
    # the collector exporter must not carry the Langfuse credentials
    assert "authorization" not in {k.lower() for k in by_path["/v1/traces"][0]}

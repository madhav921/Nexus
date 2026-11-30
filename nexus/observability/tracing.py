"""OpenTelemetry tracing for the API, agents, tools and LLM calls.

Spans go to any OTLP/HTTP endpoint (NEXUS_OTEL_EXPORTER_ENDPOINT, e.g. the bundled OTel Collector -> Tempo) and,
when configured, to Langfuse's OTLP ingestion endpoint so agent/LLM traces appear in Langfuse. Prompts and tool
arguments are redacted before being attached to spans. Without configuration the tracer is a no-op.
"""

from __future__ import annotations

import base64
import logging
from typing import Any

from opentelemetry import trace

from nexus.config import Settings

log = logging.getLogger(__name__)
tracer = trace.get_tracer("nexus")
_configured = False


def langfuse_otlp_endpoint(host: str) -> str:
    """Langfuse (v3) OTLP/HTTP trace ingestion endpoint for a Langfuse base URL."""
    return host.rstrip("/") + "/api/public/otel/v1/traces"


def langfuse_auth_header(public_key: str, secret_key: str) -> dict[str, str]:
    token = base64.b64encode(f"{public_key}:{secret_key}".encode()).decode()
    return {"Authorization": f"Basic {token}"}


def build_tracer_provider(settings: Settings, service_name: str = "nexus-api") -> Any | None:
    """Tracer provider exporting to the OTLP endpoint and/or Langfuse, or ``None`` when neither is configured."""
    host, pk, sk = settings.langfuse_host, settings.langfuse_public_key, settings.langfuse_secret_key
    langfuse = (host, pk, sk.get_secret_value()) if host and pk and sk else None
    if not (settings.otel_exporter_endpoint or langfuse):
        return None
    from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
    from opentelemetry.sdk.resources import Resource
    from opentelemetry.sdk.trace import TracerProvider
    from opentelemetry.sdk.trace.export import BatchSpanProcessor

    provider = TracerProvider(
        resource=Resource.create(
            {"service.name": service_name, "deployment.environment": settings.environment.value}
        )
    )
    if settings.otel_exporter_endpoint:
        provider.add_span_processor(
            BatchSpanProcessor(
                OTLPSpanExporter(endpoint=settings.otel_exporter_endpoint.rstrip("/") + "/v1/traces")
            )
        )
    if langfuse:
        provider.add_span_processor(
            BatchSpanProcessor(
                OTLPSpanExporter(
                    endpoint=langfuse_otlp_endpoint(langfuse[0]),
                    headers=langfuse_auth_header(langfuse[1], langfuse[2]),
                )
            )
        )
    return provider


def setup_tracing(settings: Settings, service_name: str = "nexus-api") -> bool:
    global _configured
    if _configured:
        return True
    provider = build_tracer_provider(settings, service_name)
    if provider is None:
        return False
    trace.set_tracer_provider(provider)
    _configured = True
    log.info("OpenTelemetry tracing enabled")
    return True


def set_attrs(span: Any, attrs: dict[str, Any]) -> None:
    for k, v in attrs.items():
        if v is not None:
            span.set_attribute(k, v if isinstance(v, str | int | float | bool) else str(v)[:2000])

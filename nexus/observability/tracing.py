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


def setup_tracing(settings: Settings, service_name: str = "nexus-api") -> bool:
    global _configured
    if _configured or not (settings.otel_exporter_endpoint or settings.langfuse_host):
        return _configured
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
    if settings.langfuse_host and settings.langfuse_public_key and settings.langfuse_secret_key:
        token = base64.b64encode(
            f"{settings.langfuse_public_key}:{settings.langfuse_secret_key.get_secret_value()}".encode()
        ).decode()
        provider.add_span_processor(
            BatchSpanProcessor(
                OTLPSpanExporter(
                    endpoint=settings.langfuse_host.rstrip("/") + "/api/public/otel/v1/traces",
                    headers={"Authorization": f"Basic {token}"},
                )
            )
        )
    trace.set_tracer_provider(provider)
    _configured = True
    log.info("OpenTelemetry tracing enabled")
    return True


def set_attrs(span: Any, attrs: dict[str, Any]) -> None:
    for k, v in attrs.items():
        if v is not None:
            span.set_attribute(k, v if isinstance(v, str | int | float | bool) else str(v)[:2000])

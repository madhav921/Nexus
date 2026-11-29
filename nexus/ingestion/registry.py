"""Registry of ingestion sources. Each source can be enabled/disabled via NEXUS_DISABLED_SOURCES."""

from __future__ import annotations

import os

from nexus.ingestion.base import IngestionSource
from nexus.ingestion.changes import ChangeEventSource, PrometheusExportSource
from nexus.ingestion.generic import GenericLogSource
from nexus.ingestion.loghub import LogHubSource
from nexus.ingestion.network import CICIDS2017Source, SuricataSource, ZeekSource
from nexus.ingestion.opentelemetry import OpenTelemetrySource

_ALL: dict[str, type[IngestionSource]] = {
    cls.name: cls
    for cls in (
        GenericLogSource,
        OpenTelemetrySource,
        LogHubSource,
        ZeekSource,
        SuricataSource,
        CICIDS2017Source,
        ChangeEventSource,
        PrometheusExportSource,
    )
}


def disabled_sources() -> set[str]:
    return {s.strip() for s in os.environ.get("NEXUS_DISABLED_SOURCES", "").split(",") if s.strip()}


def available_sources() -> dict[str, type[IngestionSource]]:
    off = disabled_sources()
    return {k: v for k, v in _ALL.items() if k not in off}


def get_source(name: str) -> IngestionSource:
    sources = available_sources()
    if name not in sources:
        raise KeyError(f"source {name!r} is unknown or disabled; available: {sorted(sources)}")
    return sources[name]()

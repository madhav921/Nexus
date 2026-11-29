"""Optional Kafka consumer for high-throughput ingestion (install with ``pip install .[kafka]``).

Messages on ``nexus.telemetry``: {"tenant_id", "source", "lines": [...], "options": {...}} or
{"tenant_id", "source": "otlp", "payload": {...OTLP JSON...}}. Offsets are committed only after a batch is
written, so a crash re-delivers (writes are idempotent by event id). Bad messages go to ``nexus.telemetry.dlq``.
"""

from __future__ import annotations

import asyncio
import json
import logging
from typing import Any

from nexus.application.container import build_container
from nexus.config import get_settings
from nexus.ingestion.opentelemetry import OpenTelemetrySource
from nexus.ingestion.registry import get_source
from nexus.simulation.harness import write_result

log = logging.getLogger(__name__)
TOPIC, DLQ = "nexus.telemetry", "nexus.telemetry.dlq"


def parse_message(msg: dict[str, Any]) -> tuple[str, Any]:
    tenant = msg.get("tenant_id")
    if not isinstance(tenant, str) or not tenant:
        raise ValueError("tenant_id is required")
    if msg.get("source") == "otlp":
        return tenant, OpenTelemetrySource().parse_payload(msg["payload"])
    lines = msg.get("lines")
    if not isinstance(lines, list) or len(lines) > 50_000:
        raise ValueError("lines must be a list of at most 50k strings")
    return tenant, get_source(str(msg.get("source"))).parse_lines(
        [str(x) for x in lines], **dict(msg.get("options") or {})
    )


async def run() -> None:
    from aiokafka import AIOKafkaConsumer, AIOKafkaProducer  # optional dependency

    settings = get_settings()
    if not settings.kafka_bootstrap:
        raise SystemExit("NEXUS_KAFKA_BOOTSTRAP is not set")
    container = await build_container(settings)
    consumer = AIOKafkaConsumer(
        TOPIC,
        bootstrap_servers=settings.kafka_bootstrap,
        group_id="nexus-ingest",
        enable_auto_commit=False,
        auto_offset_reset="earliest",
        max_poll_records=200,
    )
    producer = AIOKafkaProducer(bootstrap_servers=settings.kafka_bootstrap)
    await consumer.start()
    await producer.start()
    try:
        while True:
            batch = await consumer.getmany(timeout_ms=1000)
            for records in batch.values():
                for rec in records:
                    try:
                        tenant, result = parse_message(json.loads(rec.value))
                        await write_result(container.store, tenant, result)
                    except (ValueError, KeyError, TypeError, json.JSONDecodeError) as exc:
                        log.warning("dead-lettering message at offset %s: %s", rec.offset, exc)
                        await producer.send_and_wait(DLQ, rec.value)
            if batch:
                await consumer.commit()
    finally:
        await consumer.stop()
        await producer.stop()
        await container.close()


if __name__ == "__main__":
    asyncio.run(run())

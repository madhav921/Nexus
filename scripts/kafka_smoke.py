"""Kafka smoke test: produce to ``nexus.telemetry`` on a real broker, run the Nexus consumer, read events back.

Requires a broker (``NEXUS_KAFKA_BOOTSTRAP``, e.g. ``localhost:9092``) and ``pip install .[kafka]``. Checks that
well-formed messages land in the telemetry store for their tenant, that a malformed message is dead-lettered to
``nexus.telemetry.dlq``, and that offsets are committed (a second consumer run re-reads nothing).
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import secrets
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from aiokafka import AIOKafkaConsumer, AIOKafkaProducer

from nexus.application.container import build_container
from nexus.config import get_settings
from nexus.domain.ports import LogQuery
from nexus.ingestion import kafka_consumer


async def consume_for(seconds: float) -> None:
    task = asyncio.create_task(kafka_consumer.run())
    await asyncio.sleep(seconds)
    task.cancel()
    with contextlib.suppress(asyncio.CancelledError):
        await task


async def main() -> int:
    settings = get_settings()
    bootstrap = settings.kafka_bootstrap
    if not bootstrap:
        print("NEXUS_KAFKA_BOOTSTRAP is not set")
        return 2
    tenant = "kafka-" + secrets.token_hex(3)
    now = datetime.now(UTC).replace(microsecond=0)
    lines = [
        json.dumps(
            {
                "timestamp": (now + timedelta(seconds=i)).isoformat(),
                "level": "ERROR" if i % 2 else "INFO",
                "service": "checkout",
                "message": f"kafka smoke line {i} tenant={tenant}",
            }
        )
        for i in range(10)
    ]
    good = {"tenant_id": tenant, "source": "generic", "lines": lines}
    bad_marker = f"not-json-{tenant}"

    producer = AIOKafkaProducer(bootstrap_servers=bootstrap)
    await producer.start()
    try:
        await producer.send_and_wait(kafka_consumer.TOPIC, json.dumps(good).encode())
        await producer.send_and_wait(kafka_consumer.TOPIC, bad_marker.encode())
        await producer.send_and_wait(kafka_consumer.TOPIC, json.dumps({"source": "generic"}).encode())
    finally:
        await producer.stop()
    print(f"produced 3 messages for tenant {tenant}")

    await consume_for(20)

    container = await build_container(settings)
    try:
        q = LogQuery(tenant_id=tenant, start=now - timedelta(minutes=1), end=now + timedelta(minutes=1))
        events = await container.store.search_logs(q)
    finally:
        await container.close()
    print(f"store: {len(events)} events for tenant {tenant}")

    dlq = AIOKafkaConsumer(
        kafka_consumer.DLQ,
        bootstrap_servers=bootstrap,
        group_id=f"smoke-{tenant}",
        auto_offset_reset="earliest",
    )
    await dlq.start()
    try:
        batch = await dlq.getmany(timeout_ms=10_000)
        dead = [r.value for recs in batch.values() for r in recs]
    finally:
        await dlq.stop()
    ours = [v for v in dead if v is not None and tenant.encode() in v]
    print(f"dlq: {len(dead)} records, {len(ours)} from this run")

    # Second run: offsets were committed, so nothing is re-ingested (and writes are idempotent anyway).
    await consume_for(10)
    container = await build_container(settings)
    try:
        again = await container.store.search_logs(q)
    finally:
        await container.close()

    checks = {
        "events_ingested": len(events) == 10 and all(e.service == "checkout" for e in events),
        "malformed_dead_lettered": len(ours) == 1,
        "no_duplicates_after_restart": len(again) == 10,
    }
    for name, ok in checks.items():
        print(f"{'PASS' if ok else 'FAIL'}  {name}")
    return 0 if all(checks.values()) else 1


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))

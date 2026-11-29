"""Runs a scenario end-to-end against a telemetry store: generate telemetry, open an incident, investigate,
optionally remediate in the simulated environment and verify recovery from the post-action telemetry."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from nexus.domain.investigation import Domain, IncidentContext, RemediationAction
from nexus.domain.ports import TelemetryWriter
from nexus.ingestion.base import IngestResult
from nexus.remediation.service import SimulationExecutor
from nexus.simulation.generator import ScenarioSpec, Simulator

ALERT_DELAY = timedelta(minutes=3)
LOOKBACK = timedelta(minutes=10)


@dataclass
class PreparedScenario:
    spec: ScenarioSpec
    sim: Simulator
    incident: IncidentContext
    counts: dict[str, int]


async def write_result(store: TelemetryWriter, tenant_id: str, result: IngestResult) -> dict[str, int]:
    await store.write_events(tenant_id, result.events)
    await store.write_metrics(tenant_id, result.metrics)
    await store.write_spans(tenant_id, result.spans)
    await store.write_changes(tenant_id, result.changes)
    return result.counts


async def prepare(
    spec: ScenarioSpec,
    store: TelemetryWriter,
    tenant_id: str,
    incident_id: str,
    start: datetime | None = None,
) -> PreparedScenario:
    sim = Simulator(spec, start=start)
    counts = await write_result(store, tenant_id, sim.generate())
    alert = sim.onset + ALERT_DELAY
    incident = IncidentContext(
        incident_id=incident_id,
        tenant_id=tenant_id,
        title=_alert_title(spec),
        description="Alert fired by monitoring; root cause unknown.",
        reported_at=alert,
        window_start=alert - LOOKBACK,
        window_end=sim.end,
        domain_hint=Domain.SECURITY if spec.domain == "security" else None,
    )
    return PreparedScenario(spec, sim, incident, counts)


def _alert_title(spec: ScenarioSpec) -> str:
    """Symptom-level alert title — never reveals the injected root cause."""
    if spec.domain == "security":
        return "Network security alert: anomalous traffic detected by sensors"
    return "Elevated error rate / latency on customer-facing services"


def simulation_hooks(
    prepared: PreparedScenario,
    store: TelemetryWriter,
    tenant_id: str,
    settle: timedelta = timedelta(minutes=10),
) -> tuple[SimulationExecutor, Any, Any]:
    executor = SimulationExecutor({"": prepared.sim})

    async def post_action(actions: list[RemediationAction], at: datetime) -> tuple[datetime, datetime]:
        # the SimulationExecutor already applied the actions; now let the environment run and record telemetry
        await write_result(store, tenant_id, prepared.sim.generate(at, at + settle))
        return at, at + settle

    def clock() -> datetime:
        return prepared.sim.end

    return executor, post_action, clock

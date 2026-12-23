"""Safe remediation: allowlisted action planning, approval-gated execution and telemetry-based verification."""

from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import logging
import re
from datetime import datetime
from typing import Any, Protocol

from nexus.domain.investigation import (
    ApprovalStatus,
    ExecutionStatus,
    IncidentCategory,
    RemediationAction,
    RemediationActionType,
    RemediationPlan,
    RiskLevel,
    RootCauseHypothesis,
    VerificationOutcome,
    VerificationResult,
)
from nexus.domain.ports import LogQuery
from nexus.domain.telemetry import Severity
from nexus.intelligence.metrics_analysis import LOWER_IS_WORSE
from nexus.tools.registry import ToolContext

log = logging.getLogger(__name__)
A = RemediationActionType
C = IncidentCategory

# category -> [(action, risk, preconditions, expected result)]
PLAYBOOK: dict[IncidentCategory, list[tuple[RemediationActionType, RiskLevel, list[str], str]]] = {
    C.DB_CONNECTION_EXHAUSTION: [
        (
            A.INCREASE_DB_POOL,
            RiskLevel.MEDIUM,
            ["database max_connections has headroom for the larger pool"],
            "pool utilisation < 80% and dependants' error rate back to baseline",
        ),
        (
            A.RESTART_SERVICE,
            RiskLevel.MEDIUM,
            ["service has >1 replica or a maintenance window is acceptable"],
            "leaked connections released; errors stop",
        ),
    ],
    C.DEPLOYMENT_REGRESSION: [
        (
            A.ROLLBACK_DEPLOYMENT,
            RiskLevel.MEDIUM,
            ["previous version artifact available", "no irreversible schema migration in the release"],
            "new error signature disappears; error rate back to baseline",
        )
    ],
    C.SERVICE_CRASH: [
        (
            A.RESTART_SERVICE,
            RiskLevel.LOW,
            ["crash cause captured from logs"],
            "availability = 1 and callers' connection errors stop",
        )
    ],
    C.DEPENDENCY_TIMEOUT: [
        (A.SCALE_OUT, RiskLevel.LOW, ["capacity available"], "p99 latency back to baseline"),
        (
            A.RESTART_SERVICE,
            RiskLevel.MEDIUM,
            ["a single degraded instance suspected"],
            "latency back to baseline",
        ),
    ],
    C.MEMORY_LEAK: [
        (
            A.RESTART_SERVICE,
            RiskLevel.LOW,
            ["heap profile captured if possible"],
            "memory back to baseline (mitigation only)",
        ),
        (A.ROLLBACK_DEPLOYMENT, RiskLevel.MEDIUM, ["growth began after a deployment"], "memory stays flat"),
    ],
    C.CPU_SATURATION: [
        (A.SCALE_OUT, RiskLevel.LOW, ["capacity available"], "CPU < 80% and latency back to baseline")
    ],
    C.CACHE_FAILURE: [
        (
            A.RESTART_SERVICE,
            RiskLevel.MEDIUM,
            ["cache data loss acceptable or persistence enabled"],
            "clients reconnect; cache errors stop",
        )
    ],
    C.QUEUE_CONSUMER_LAG: [
        (A.RESTART_WORKER, RiskLevel.LOW, ["consumer offsets committed"], "lag decreasing"),
        (A.SCALE_OUT, RiskLevel.LOW, ["partitions > consumers"], "lag decreasing"),
    ],
    C.CONFIG_ERROR: [
        (A.REVERT_CONFIG, RiskLevel.LOW, ["last known good config identified"], "config errors stop")
    ],
    C.SUSPICIOUS_DNS: [
        (
            A.ISOLATE_HOST,
            RiskLevel.HIGH,
            ["host owner notified", "forensic snapshot taken"],
            "no further suspicious queries from host",
        )
    ],
    C.PORT_SCAN: [
        (A.BLOCK_IP, RiskLevel.LOW, ["source is not an authorised scanner"], "no further traffic from source")
    ],
    C.BRUTE_FORCE_AUTH: [
        (
            A.BLOCK_IP,
            RiskLevel.LOW,
            ["source is not a shared NAT/proxy for legitimate users"],
            "failed logins stop",
        ),
        (
            A.RESET_CREDENTIALS,
            RiskLevel.MEDIUM,
            ["a login succeeded after the failures"],
            "compromised sessions revoked",
        ),
    ],
    C.IDS_ALERT: [(A.BLOCK_IP, RiskLevel.LOW, ["source is external"], "no further alerts from source")],
    C.LATERAL_MOVEMENT: [
        (A.ISOLATE_HOST, RiskLevel.HIGH, ["incident response engaged"], "no further admin-protocol fan-out")
    ],
    C.C2_BEACONING: [
        (A.ISOLATE_HOST, RiskLevel.HIGH, ["owning process identified"], "no further calls to the endpoint")
    ],
    C.TRAFFIC_FLOOD: [
        (A.ISOLATE_HOST, RiskLevel.HIGH, ["host is not a load generator"], "connection rate back to baseline")
    ],
}


def plan_remediation(hyp: RootCauseHypothesis, runbook_refs: list[str], scope: str = "") -> RemediationPlan:
    """``scope`` (investigation or incident id) makes action ids unique across incidents and tenants."""
    notes = ["All actions require explicit human approval before execution."]
    if hyp.component is None or hyp.category not in PLAYBOOK:
        return RemediationPlan(
            hypothesis_id=hyp.hypothesis_id, notes=[*notes, "No allowlisted action for this hypothesis."]
        )
    if hyp.confidence.value in ("low", "insufficient"):
        notes.append(
            "Hypothesis confidence is low; prefer gathering the listed missing evidence before acting."
        )
    actions = []
    for action_type, risk, pre, expected in PLAYBOOK[hyp.category]:
        aid = (
            "act_"
            + hashlib.sha1(
                f"{scope}|{hyp.hypothesis_id}|{action_type}|{hyp.component}".encode(), usedforsecurity=False
            ).hexdigest()[:12]
        )
        params: dict[str, Any] = {}
        if action_type == A.INCREASE_DB_POOL:
            params = {"pool_size_multiplier": 2.0, "max_pool_size": 200}
        if action_type == A.SCALE_OUT:
            params = {"additional_replicas": 2}
        actions.append(
            RemediationAction(
                action_id=aid,
                action_type=action_type,
                target=hyp.component,
                risk=risk,
                preconditions=pre,
                expected_result=expected,
                parameters=params,
                hypothesis_id=hyp.hypothesis_id,
                runbook_refs=runbook_refs[:3],
                description=f"{action_type.value.replace('_', ' ')} on {hyp.component}",
            )
        )
    return RemediationPlan(hypothesis_id=hyp.hypothesis_id, actions=actions, notes=notes)


class ActionExecutor(Protocol):
    async def execute(self, action: RemediationAction, at: datetime) -> tuple[bool, str]: ...


class DisabledExecutor:
    async def execute(self, action: RemediationAction, at: datetime) -> tuple[bool, str]:
        return (
            False,
            "remediation execution is disabled (NEXUS_REMEDIATION_EXECUTOR=disabled); perform the action manually",
        )


class SimulationExecutor:
    """Applies actions to the fault-injection simulator (demo environment only)."""

    def __init__(self, simulators: dict[str, Any]) -> None:
        self.simulators = simulators  # tenant/incident key -> Simulator

    async def execute(self, action: RemediationAction, at: datetime) -> tuple[bool, str]:
        sim = self.simulators.get(action.parameters.get("_sim_key", ""))
        if sim is None:
            return False, "no simulated environment bound to this incident"
        sim.apply_action(action.action_type.value, action.target, at)
        return True, f"simulated {action.action_type.value} on {action.target} at {at.isoformat()}"


_CONTAINER = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$")


class DockerExecutor:
    """Restarts allowlisted containers via the Docker Engine API socket. Only restart-type actions are supported."""

    def __init__(self, allowed: list[str], socket_path: str = "/var/run/docker.sock") -> None:
        self.allowed = set(allowed)
        self.socket_path = socket_path

    async def execute(self, action: RemediationAction, at: datetime) -> tuple[bool, str]:
        if action.action_type not in (A.RESTART_SERVICE, A.RESTART_WORKER):
            return False, f"{action.action_type.value} is not supported by the docker executor"
        if action.target not in self.allowed or not _CONTAINER.match(action.target):
            return False, f"container {action.target!r} is not in NEXUS_DOCKER_ALLOWED_CONTAINERS"
        import httpx

        transport = httpx.AsyncHTTPTransport(uds=self.socket_path)
        async with httpx.AsyncClient(transport=transport, base_url="http://docker", timeout=60) as client:
            resp = await client.post(f"/containers/{action.target}/restart", params={"t": 10})
        return resp.status_code == 204, f"docker restart {action.target}: HTTP {resp.status_code}"


async def execute_action(
    action: RemediationAction, executor: ActionExecutor, at: datetime
) -> RemediationAction:
    if action.approval_status != ApprovalStatus.APPROVED:
        raise PermissionError(f"action {action.action_id} is not approved")
    action.execution_status = ExecutionStatus.RUNNING
    try:
        ok, output = await asyncio.wait_for(executor.execute(action, at), timeout=120)
    except Exception as exc:
        ok, output = False, f"{type(exc).__name__}: {exc}"
    action.execution_status = ExecutionStatus.SUCCEEDED if ok else ExecutionStatus.FAILED
    action.execution_output = output[:2000]
    return action


def _ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


async def verify_recovery(ctx: ToolContext, a: Any) -> VerificationResult:
    """Compare telemetry after remediation with the incident window and the pre-incident baseline."""
    gw = ctx.deps.gateway
    checks: list[dict[str, Any]] = []
    recovered = degraded = 0
    for svc in a.services:
        for name in a.metrics:
            base = await gw.metrics.query_metric(
                ctx.tenant_id, name, a.before.baseline_start, a.before.baseline_end, svc
            )
            inc = await gw.metrics.query_metric(ctx.tenant_id, name, a.before.start, a.before.end, svc)
            after = await gw.metrics.query_metric(ctx.tenant_id, name, a.after.start, a.after.end, svc)
            if not after or not base:
                continue
            b = sum(p.value for p in base) / len(base)
            i = sum(p.value for p in inc) / len(inc) if inc else b
            tail = after[len(after) // 3 :] or after  # ignore the transition right after the action
            v = sum(p.value for p in tail) / len(tail)
            lower_bad = name in LOWER_IS_WORSE
            tol = max(abs(b) * 0.25, 0.01 if name in ("error_rate", "availability") else abs(b) * 0.25 + 1e-9)
            ok = (v >= b - tol) if lower_bad else (v <= b + tol)
            was_bad = (i < b - tol) if lower_bad else (i > b + tol)
            if not was_bad:
                continue
            checks.append(
                {
                    "type": "metric",
                    "service": svc,
                    "metric": name,
                    "baseline": round(b, 4),
                    "incident": round(i, 4),
                    "after": round(v, 4),
                    "recovered": ok,
                }
            )
            recovered += ok
            degraded += not ok
    minutes = lambda w0, w1: max((w1 - w0).total_seconds() / 60, 1.0)  # noqa: E731
    tail_start = a.after.start + (a.after.end - a.after.start) / 3

    async def count(text: str | None, w0: datetime, w1: datetime, ips: list[str] | None = None) -> int:
        return len(
            await gw.logs.search_logs(
                LogQuery(
                    tenant_id=ctx.tenant_id,
                    start=w0,
                    end=w1,
                    services=(a.services or None) if not ips else None,
                    text=text[:200] if text else None,
                    min_severity=Severity.WARNING if text else None,
                    ips=ips,
                    limit=5000,
                )
            )
        )

    for sig in a.failure_signatures:
        before = await count(sig, a.before.start, a.before.end)
        if before == 0:
            continue
        base_rate = await count(sig, a.before.baseline_start, a.before.baseline_end) / minutes(
            a.before.baseline_start, a.before.baseline_end
        )
        tail = await count(sig, tail_start, a.after.end)
        tail_rate = tail / minutes(tail_start, a.after.end)
        ok = tail == 0 or tail_rate <= max(base_rate * 2, 0.2)
        checks.append(
            {
                "type": "failure_signature",
                "signature": sig[:120],
                "before": before,
                "baseline_per_min": round(base_rate, 3),
                "after_settled_per_min": round(tail_rate, 3),
                "recovered": ok,
            }
        )
        recovered += ok
        degraded += not ok
    if a.hosts:
        from nexus.domain.telemetry import EventType
        from nexus.intelligence.network_analysis import analyze_network

        net_types = [
            EventType.NETWORK_CONNECTION,
            EventType.DNS,
            EventType.HTTP_REQUEST,
            EventType.TLS,
            EventType.IDS_ALERT,
            EventType.NOTICE,
            EventType.AUTH,
        ]
        for host in a.hosts:
            if not _ip(host):
                continue
            q = dict(tenant_id=ctx.tenant_id, ips=[host], event_types=net_types, limit=20000)
            before_f = {
                f.kind
                for f in analyze_network(
                    await gw.logs.search_logs(LogQuery(start=a.before.start, end=a.before.end, **q))
                )
                if f.src == host
            }
            # compare equal-length windows so volume-based heuristics are not biased by window size
            after_len = a.after.end - tail_start
            after_f = {
                f.kind
                for f in analyze_network(
                    await gw.logs.search_logs(LogQuery(start=tail_start, end=a.after.end, **q))
                )
                if f.src == host
            }
            before_len = a.before.end - a.before.start
            if not before_f:
                continue
            ok = not (before_f & after_f)
            checks.append(
                {
                    "type": "network_findings",
                    "host": host,
                    "before": sorted(before_f),
                    "after_settled": sorted(after_f),
                    "window_minutes": [
                        round(before_len.total_seconds() / 60),
                        round(after_len.total_seconds() / 60),
                    ],
                    "recovered": ok,
                }
            )
            recovered += ok
            degraded += not ok
    if not checks:
        return VerificationResult(
            outcome=VerificationOutcome.INCONCLUSIVE,
            checks=[],
            summary="No degraded signal with post-action data was available to compare.",
        )
    if degraded == 0:
        outcome, summary = (
            VerificationOutcome.RECOVERED,
            f"All {recovered} degraded signals returned to baseline.",
        )
    elif recovered == 0:
        outcome, summary = (
            VerificationOutcome.NOT_RECOVERED,
            f"None of {degraded} degraded signals recovered.",
        )
    else:
        outcome, summary = (
            VerificationOutcome.PARTIAL,
            f"{recovered} signals recovered, {degraded} still degraded.",
        )
    return VerificationResult(outcome=outcome, checks=checks, summary=summary)

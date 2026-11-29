"""Fault-injection telemetry simulator.

Generates logs, metrics, distributed traces, change events and Zeek/Suricata network events for an
Astronomy-Shop-like system, with a single injected fault, realistic background noise and *distractors*
(unrelated deploys, benign warnings) so that investigations cannot succeed on temporal proximity alone.

The simulator also acts as the controlled demo environment for remediation: applying the correct
allowlisted action stops the fault; applying the wrong one does not, and verification will say so.
"""

from __future__ import annotations

import random
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from nexus.domain.telemetry import (
    CanonicalEvent,
    ChangeEvent,
    ChangeKind,
    EventType,
    MetricPoint,
    Severity,
    Span,
    SpanStatus,
)
from nexus.ingestion.base import IngestResult
from nexus.ingestion.network import community_id
from nexus.simulation.topology import (
    ASTRONOMY_SHOP,
    CACHE_CLIENTS,
    DB_CLIENTS,
    HOSTS,
    INFRA,
    KAFKA_CONSUMERS,
)

STEP_S = 20
ASYNC_EDGES = {("checkout", "kafka"), ("accounting", "kafka"), ("fraud-detection", "kafka")}
BASE_LATENCY_MS = {
    "frontend-proxy": 4,
    "frontend": 25,
    "checkout": 40,
    "cart": 6,
    "product-catalog": 12,
    "recommendation": 15,
    "ad": 8,
    "currency": 3,
    "shipping": 10,
    "quote": 5,
    "payment": 30,
    "email": 20,
    "accounting": 15,
    "fraud-detection": 12,
    "postgres": 3,
    "valkey-cart": 1,
    "kafka": 2,
}
BASE_MEM = {s: 180e6 + 40e6 * (i % 5) for i, s in enumerate(sorted(BASE_LATENCY_MS))}

# Which allowlisted remediation action resolves each fault kind (target = fault target)
RESOLVING_ACTIONS: dict[str, set[str]] = {
    "db_connection_exhaustion": {"increase_db_pool", "restart_service"},
    "deployment_regression": {"rollback_deployment"},
    "service_crash": {"restart_service"},
    "dependency_timeout": {"restart_service", "scale_out"},
    "memory_leak": {"restart_service", "rollback_deployment"},
    "cpu_saturation": {"scale_out", "restart_service"},
    "cache_failure": {"restart_service"},
    "queue_consumer_lag": {"restart_worker", "scale_out"},
    "config_error": {"revert_config"},
    "suspicious_dns": {"isolate_host", "block_ip"},
    "port_scan": {"block_ip"},
    "brute_force_auth": {"block_ip", "reset_credentials"},
    "ids_alert": {"block_ip"},
    "lateral_movement": {"isolate_host"},
}


@dataclass
class FaultSpec:
    kind: str
    target: str
    onset_min: float = 32.0
    intensity: float = 1.0


@dataclass
class ScenarioSpec:
    scenario_id: str
    title: str
    fault: FaultSpec
    seed: int
    duration_min: int = 45
    distractors: list[str] = field(default_factory=list)
    expected_category: str = ""
    expected_component: str = ""
    expected_affected: list[str] = field(default_factory=list)
    expected_resolution: list[str] = field(default_factory=list)
    domain: str = "reliability"
    description: str = ""
    drop: list[str] = field(
        default_factory=list
    )  # signal dropout: traces | target_metrics | changes | target_logs


class Simulator:
    def __init__(self, spec: ScenarioSpec, start: datetime | None = None) -> None:
        self.spec = spec
        self.rng = random.Random(spec.seed)
        base = start or datetime(2026, 11, 2, 9, 0, tzinfo=UTC) + timedelta(hours=spec.seed % 200)
        self.start = base
        self.onset = base + timedelta(minutes=spec.fault.onset_min)
        self.end = base + timedelta(minutes=spec.duration_min)
        self.resolved_at: datetime | None = None
        self._req = 0

    # ------------------------------------------------------------------ fault model
    def active(self, t: datetime) -> bool:
        return t >= self.onset and (self.resolved_at is None or t < self.resolved_at)

    def apply_action(self, action_type: str, target: str, at: datetime) -> bool:
        """Simulated effect of an allowlisted remediation action. Returns True if it addresses the fault."""
        f = self.spec.fault
        fixes = action_type in RESOLVING_ACTIONS.get(f.kind, set()) and target == f.target
        if fixes and self.resolved_at is None:
            self.resolved_at = at
        return fixes

    def own_failure(self, svc: str, t: datetime) -> tuple[float, str | None]:
        f = self.spec.fault
        base = 0.002 if svc not in INFRA else 0.0
        if not self.active(t) or svc != f.target:
            return base, None
        k, i = f.kind, f.intensity
        mins = (t - self.onset).total_seconds() / 60
        ramp = min(1.0, 0.35 + mins / 6)
        if k == "db_connection_exhaustion":
            return (
                0.45 * i * ramp,
                "timeout acquiring connection from pool: QueuePool limit of size 50 overflow 0 reached",
            )
        if k == "deployment_regression":
            return (
                0.35 * i,
                "NullPointerException: Cannot invoke PriceConverter.convert() because 'rates' is null",
            )
        if k == "service_crash":
            return (0.97 if int(mins * 3) % 5 else 0.6), "connection refused"
        if k == "dependency_timeout":
            return 0.25 * i * ramp, "context deadline exceeded"
        if k == "memory_leak":
            return (0.3 if mins > 4 else 0.02), "java.lang.OutOfMemoryError: Java heap space"
        if k == "cpu_saturation":
            return 0.08 * i, "request timed out in handler queue"
        if k == "cache_failure":
            return 0.98, "connection refused"
        if k == "config_error":
            return 0.5 * i, "invalid configuration: missing required setting CURRENCY_API_URL"
        return base, None

    def latency_mult(self, svc: str, t: datetime) -> float:
        f = self.spec.fault
        if not self.active(t) or svc != f.target:
            return 1.0
        mins = (t - self.onset).total_seconds() / 60
        mult = {
            "db_connection_exhaustion": 25.0,
            "dependency_timeout": 40.0 * min(1, 0.4 + mins / 5),
            "cpu_saturation": 6.0,
            "memory_leak": 3.0 if mins > 3 else 1.5,
        }.get(f.kind, 1.0)
        return 1.0 + (mult - 1.0) * f.intensity

    def eff_failure(self, svc: str, t: datetime, memo: dict[str, float]) -> float:
        if svc in memo:
            return memo[svc]
        own, _ = self.own_failure(svc, t)
        ok = 1.0 - own
        for dep in ASTRONOMY_SHOP.get(svc, []):
            if (svc, dep) in ASYNC_EDGES:
                continue
            ok *= 1.0 - 0.8 * self.eff_failure(dep, t, memo)
        memo[svc] = 1.0 - ok
        return memo[svc]

    def eff_latency(self, svc: str, t: datetime, memo: dict[str, float]) -> float:
        if svc in memo:
            return memo[svc]
        lat = BASE_LATENCY_MS.get(svc, 10) * self.latency_mult(svc, t)
        for dep in ASTRONOMY_SHOP.get(svc, []):
            if (svc, dep) not in ASYNC_EDGES:
                lat += 0.7 * self.eff_latency(dep, t, memo)
        memo[svc] = lat
        return lat

    # ------------------------------------------------------------------ generation
    def generate(self, start: datetime | None = None, end: datetime | None = None) -> IngestResult:
        start, end = start or self.start, end or self.end
        out = IngestResult()
        t = start
        while t < end:
            self._step_metrics(t, out)
            self._step_traces_and_logs(t, out)
            self._step_fault_logs(t, out)
            self._step_noise(t, out)
            if self.spec.domain == "security":
                self._step_network(t, out)
            t += timedelta(seconds=STEP_S)
        if start <= self.start and "changes" not in self.spec.drop:
            out.changes += self._changes()
        tgt = self.spec.fault.target
        if "traces" in self.spec.drop:
            out.spans = []
            out.events = [e for e in out.events if not e.span_id]
        if "target_metrics" in self.spec.drop:
            out.metrics = [m for m in out.metrics if m.service != tgt]
        if "target_logs" in self.spec.drop:
            out.events = [e for e in out.events if e.service != tgt]
        return out

    def _jit(self, v: float, pct: float = 0.06) -> float:
        return max(0.0, v * (1 + self.rng.uniform(-pct, pct)))

    def _step_metrics(self, t: datetime, out: IngestResult) -> None:
        f = self.spec.fault
        fail_memo: dict[str, float] = {}
        lat_memo: dict[str, float] = {}
        mins_since = (t - self.onset).total_seconds() / 60
        active = self.active(t)
        for svc in sorted(BASE_LATENCY_MS):
            host = HOSTS.get(svc)
            target = active and svc == f.target

            def m(name: str, value: float, _svc: str = svc, _host: str | None = host) -> None:
                out.metrics.append(
                    MetricPoint(name=name, timestamp=t, value=round(value, 6), service=_svc, host=_host)
                )

            err = self.eff_failure(svc, t, fail_memo)
            down = (target and f.kind in ("service_crash",) and err > 0.9) or (
                target and f.kind == "cache_failure"
            )
            rps = 0.0 if down else self._jit(40.0 if svc not in INFRA else 120.0)
            m("request_rate", rps)
            m("error_rate", min(1.0, self._jit(err, 0.15)) if not down else 1.0)
            m("latency_p99_ms", self._jit(self.eff_latency(svc, t, lat_memo) * 2.2, 0.12))
            cpu = (
                0.25 + 0.72 * f.intensity + self.rng.uniform(0, 0.03)
                if target and f.kind == "cpu_saturation"
                else self._jit(0.25, 0.3)
            )
            m("cpu_utilization", min(cpu, 1.0))
            mem = BASE_MEM[svc]
            if (
                f.kind == "memory_leak"
                and svc == f.target
                and (self.resolved_at is None or t < self.resolved_at)
            ):
                leak_start = self.start + timedelta(minutes=max(0.0, f.onset_min - 20))
                if t >= leak_start:
                    mem += (t - leak_start).total_seconds() / 60 * 22e6 * f.intensity
            m("memory_bytes", self._jit(mem, 0.01))
            m("availability", 0.0 if down else 1.0)
            restarts = 0.0
            if target and f.kind == "service_crash" and int(mins_since * 3) % 5 == 0:
                restarts = 1.0
            if target and f.kind == "memory_leak" and mins_since > 4 and int(mins_since) % 3 == 0:
                restarts = 1.0
            m("restarts", restarts)
            if svc in DB_CLIENTS:
                pool = 1.0 if target and f.kind == "db_connection_exhaustion" else self._jit(0.32, 0.25)
                m("db_pool_utilization", min(pool, 1.0))
                m("db_connections_active", round(min(pool, 1.0) * 50))
                m("db_connection_wait_ms", self._jit(4800 if pool >= 1.0 else 2.0, 0.2))
            if svc in KAFKA_CONSUMERS:
                lag = self._jit(30, 0.5)
                if target and f.kind == "queue_consumer_lag":
                    lag += mins_since * 2600 * f.intensity
                m("consumer_lag", lag)
            if svc in CACHE_CLIENTS:
                cache_down = active and f.kind == "cache_failure" and f.target == CACHE_CLIENTS[svc]
                m("cache_errors", self._jit(55.0) if cache_down else float(self.rng.random() < 0.02))

    def _trace_id(self) -> str:
        return uuid.UUID(int=self.rng.getrandbits(128)).hex

    def _span_id(self) -> str:
        return f"{self.rng.getrandbits(64):016x}"

    def _build_span(
        self,
        svc: str,
        parent: str | None,
        trace_id: str,
        start: datetime,
        t: datetime,
        spans: list[Span],
        depth: int = 0,
    ) -> tuple[datetime, str | None]:
        """Recursively build a call tree. Returns (end time, error message or None)."""
        span_id = self._span_id()
        cur = start + timedelta(milliseconds=self.rng.uniform(0.2, 1.5))
        child_error: tuple[str, str] | None = None
        for dep in ASTRONOMY_SHOP.get(svc, []):
            if depth > 4 or self.rng.random() > 0.75:
                continue
            c_end, c_err = self._build_span(dep, span_id, trace_id, cur, t, spans, depth + 1)
            cur = c_end
            if c_err and (svc, dep) not in ASYNC_EDGES and child_error is None:
                child_error = (dep, c_err)
        own_p, own_msg = self.own_failure(svc, t)
        own_lat = BASE_LATENCY_MS.get(svc, 10) * self.latency_mult(svc, t) * self.rng.uniform(0.6, 1.6)
        end = cur + timedelta(milliseconds=own_lat)
        err: str | None = None
        if self.rng.random() < own_p:
            err = own_msg or "internal error"
        elif child_error is not None:
            dep, msg = child_error
            err = f"rpc error: code = Unavailable desc = {dep}: {msg}"[:300]
        spans.append(
            Span(
                trace_id=trace_id,
                span_id=span_id,
                parent_span_id=parent,
                service=svc,
                name=f"{svc}/{'query' if svc in INFRA else 'handle'}",
                start=start,
                end=end,
                status=SpanStatus.ERROR if err else SpanStatus.OK,
                status_message=err,
                peer_service=None,
            )
        )
        return end, err

    def _step_traces_and_logs(self, t: datetime, out: IngestResult) -> None:
        n = 3
        for _ in range(n):
            trace_id = self._trace_id()
            spans: list[Span] = []
            st = t + timedelta(seconds=self.rng.uniform(0, STEP_S))
            self._build_span("frontend-proxy", None, trace_id, st, t, spans)
            entry = self.rng.choice(["frontend-proxy", "checkout", "accounting", "fraud-detection"])
            if entry != "frontend-proxy":
                self._build_span(entry, None, trace_id, st, t, spans)
            out.spans += spans
            for sp in spans:
                if sp.service in INFRA:
                    continue
                if sp.status == SpanStatus.ERROR:
                    out.events.append(
                        CanonicalEvent(
                            timestamp=sp.end,
                            source="opentelemetry",
                            service=sp.service,
                            host=HOSTS.get(sp.service),
                            severity=Severity.ERROR,
                            event_type=EventType.EXCEPTION,
                            message=f"request failed: {sp.status_message}",
                            trace_id=trace_id,
                            span_id=sp.span_id,
                            error_code="UNAVAILABLE" if "rpc error" in (sp.status_message or "") else None,
                        )
                    )
                elif self.rng.random() < 0.08:
                    out.events.append(
                        CanonicalEvent(
                            timestamp=sp.end,
                            source="opentelemetry",
                            service=sp.service,
                            host=HOSTS.get(sp.service),
                            severity=Severity.INFO,
                            message=f"handled request {sp.name} in {sp.duration_ms:.0f}ms",
                            trace_id=trace_id,
                            span_id=sp.span_id,
                        )
                    )

    def _log(self, out: IngestResult, t: datetime, svc: str, sev: Severity, msg: str, **kw: Any) -> None:
        out.events.append(
            CanonicalEvent(
                timestamp=t + timedelta(seconds=self.rng.uniform(0, STEP_S)),
                source="opentelemetry",
                service=svc,
                host=HOSTS.get(svc),
                severity=sev,
                message=msg,
                **kw,
            )
        )

    def _step_fault_logs(self, t: datetime, out: IngestResult) -> None:
        f = self.spec.fault
        if not self.active(t) or self.rng.random() > f.intensity:
            return
        mins = (t - self.onset).total_seconds() / 60
        s = f.target
        k = f.kind
        if k == "db_connection_exhaustion":
            for _ in range(2):
                self._log(
                    out,
                    t,
                    s,
                    Severity.ERROR,
                    "sqlalchemy.exc.TimeoutError: QueuePool limit of size 50 overflow 0 "
                    f"reached, connection timed out, timeout 5.00 (active={50}/{50})",
                    error_code="DB_POOL_TIMEOUT",
                )
            if self.rng.random() < 0.3:
                self._log(
                    out,
                    t,
                    "postgres",
                    Severity.WARNING,
                    "FATAL: remaining connection slots are reserved for non-replication superuser connections",
                )
        elif k == "deployment_regression":
            self._log(
                out,
                t,
                s,
                Severity.ERROR,
                "Unhandled exception in GetQuote: java.lang.NullPointerException: "
                "Cannot invoke PriceConverter.convert() because 'rates' is null",
                error_code="NullPointerException",
            )
        elif k == "service_crash":
            if int(mins * 3) % 5 == 0:
                self._log(
                    out,
                    t,
                    s,
                    Severity.CRITICAL,
                    "panic: runtime error: invalid memory address or nil pointer dereference [signal SIGSEGV]",
                )
                self._log(
                    out, t, s, Severity.WARNING, f"container {s} exited with code 2, restarting (back-off)"
                )
        elif k == "dependency_timeout":
            for caller in [c for c, deps in ASTRONOMY_SHOP.items() if s in deps]:
                self._log(
                    out,
                    t,
                    caller,
                    Severity.ERROR,
                    f"call to {s} failed: context deadline exceeded after 2000ms",
                    error_code="DEADLINE_EXCEEDED",
                )
        elif k == "memory_leak":
            if mins > 3 and self.rng.random() < 0.5:
                self._log(out, t, s, Severity.ERROR, "java.lang.OutOfMemoryError: Java heap space")
            if mins > 4 and int(mins) % 3 == 0:
                self._log(
                    out, t, s, Severity.CRITICAL, f"container {s} OOMKilled (exit code 137), restarting"
                )
            self._log(out, t, s, Severity.WARNING, f"GC overhead: full GC pause {800 + mins * 120:.0f}ms")
        elif k == "cpu_saturation":
            self._log(
                out, t, s, Severity.WARNING, "worker pool saturated: 64/64 busy, request queue depth 412"
            )
        elif k == "cache_failure":
            for client, cache in CACHE_CLIENTS.items():
                if cache == s:
                    self._log(
                        out,
                        t,
                        client,
                        Severity.ERROR,
                        f"redis: dial tcp {s}:6379: connect: connection refused",
                        error_code="ECONNREFUSED",
                    )
        elif k == "queue_consumer_lag":
            self._log(
                out,
                t,
                s,
                Severity.WARNING,
                f"kafka consumer group {s} lag {int(mins * 2600)} messages on topic orders; processing slower than produce rate",
            )
            if self.rng.random() < 0.3:
                self._log(out, t, s, Severity.ERROR, "kafka: offset commit failed: rebalance in progress")
        elif k == "config_error":
            self._log(
                out,
                t,
                s,
                Severity.ERROR,
                "invalid configuration: missing required setting CURRENCY_API_URL",
                error_code="CONFIG_ERROR",
            )

    def _step_noise(self, t: datetime, out: IngestResult) -> None:
        if self.rng.random() < 0.15:
            self._log(
                out,
                t,
                "ad",
                Severity.WARNING,
                f"ad request for unknown category id={self.rng.randint(1, 99)}",
            )
        if self.rng.random() < 0.05:
            self._log(out, t, "recommendation", Severity.WARNING, "cache warmup slower than expected")
        if "noise_errors:email" in self.spec.distractors and self.rng.random() < 0.25:
            self._log(
                out,
                t,
                "email",
                Severity.ERROR,
                "SMTP relay temporarily rejected message, will retry",
                error_code="SMTP_421",
            )
        if "noise_errors:payment" in self.spec.distractors and self.rng.random() < 0.2:
            self._log(
                out,
                t,
                "payment",
                Severity.ERROR,
                "card declined by issuer (simulated test card)",
                error_code="CARD_DECLINED",
            )

    def _changes(self) -> list[ChangeEvent]:
        f = self.spec.fault
        changes: list[ChangeEvent] = []
        sid = self.spec.scenario_id
        if f.kind == "deployment_regression":
            changes.append(
                ChangeEvent(
                    change_id=f"{sid}-deploy-{f.target}",
                    kind=ChangeKind.DEPLOYMENT,
                    timestamp=self.onset - timedelta(minutes=1.5),
                    service=f.target,
                    description=f"Deploy {f.target} v2.4.0 (pricing refactor)",
                    version="2.4.0",
                    previous_version="2.3.7",
                    author="ci-bot",
                    commit_sha="9f1c2ab",
                )
            )
        if f.kind == "config_error":
            changes.append(
                ChangeEvent(
                    change_id=f"{sid}-config-{f.target}",
                    kind=ChangeKind.CONFIG,
                    timestamp=self.onset - timedelta(minutes=1),
                    service=f.target,
                    description=f"Update {f.target} environment: rename CURRENCY_API_URL -> CURRENCY_URL",
                    author="ops",
                )
            )
        if f.kind == "memory_leak":
            changes.append(
                ChangeEvent(
                    change_id=f"{sid}-deploy-{f.target}",
                    kind=ChangeKind.DEPLOYMENT,
                    timestamp=self.start + timedelta(minutes=max(0.0, f.onset_min - 21)),
                    service=f.target,
                    description=f"Deploy {f.target} v1.9.0 (in-memory session cache)",
                    version="1.9.0",
                    previous_version="1.8.4",
                )
            )
        for d in self.spec.distractors:
            kind, _, svc = d.partition(":")
            if kind == "unrelated_deploy":
                changes.append(
                    ChangeEvent(
                        change_id=f"{sid}-distractor-{svc}",
                        kind=ChangeKind.DEPLOYMENT,
                        timestamp=self.onset - timedelta(minutes=self.rng.uniform(2, 8)),
                        service=svc,
                        description=f"Deploy {svc} v3.1.{self.rng.randint(0, 9)} (copy changes)",
                        version="3.1.0",
                        previous_version="3.0.9",
                    )
                )
            elif kind == "unrelated_flag":
                changes.append(
                    ChangeEvent(
                        change_id=f"{sid}-flag-{svc}",
                        kind=ChangeKind.FEATURE_FLAG,
                        timestamp=self.onset - timedelta(minutes=self.rng.uniform(1, 5)),
                        service=svc,
                        description=f"Enable feature flag {svc}.newBanner for 10% of users",
                    )
                )
        return changes

    # ------------------------------------------------------------------ network / security
    def _net(
        self,
        out: IngestResult,
        t: datetime,
        src: str,
        dst: str,
        dport: int,
        *,
        proto: str = "tcp",
        state: str = "SF",
        sensor: str = "zeek",
        etype: EventType = EventType.NETWORK_CONNECTION,
        attrs: dict[str, Any] | None = None,
        msg: str | None = None,
        sev: Severity = Severity.INFO,
    ) -> None:
        sport = self.rng.randint(32768, 60999)
        ts = t + timedelta(seconds=self.rng.uniform(0, STEP_S))
        a = (
            {"conn_state": state, **(attrs or {})}
            if etype == EventType.NETWORK_CONNECTION
            else dict(attrs or {})
        )
        cid = community_id(src, dst, sport, dport, proto)
        out.events.append(
            CanonicalEvent(
                timestamp=ts,
                source=sensor,
                event_type=etype,
                severity=sev,
                message=msg or f"{proto} {src}:{sport} -> {dst}:{dport} state={state}",
                src_ip=src,
                dst_ip=dst,
                src_port=sport,
                dst_port=dport,
                community_id=cid,
                host=src,
                attributes=a,
            )
        )

    def _step_network(self, t: datetime, out: IngestResult) -> None:
        r = self.rng
        # benign background
        for _ in range(4):
            src = f"10.0.1.{r.randint(10, 26)}"
            q = r.choice(["api.stripe.com", "www.google.com", "registry.npmjs.org", "pypi.org", "github.com"])
            self._net(
                out,
                t,
                src,
                "10.0.0.2",
                53,
                proto="udp",
                etype=EventType.DNS,
                attrs={"query": q, "qtype": "A", "rcode": "NOERROR"},
                msg=f"DNS A {q} rcode=NOERROR",
            )
            self._net(out, t, src, f"10.0.1.{r.randint(10, 26)}", r.choice([8080, 5432, 6379, 9092]))
        self._net(
            out,
            t,
            f"198.51.100.{r.randint(1, 50)}",
            "10.0.1.10",
            443,
            sensor="zeek",
            etype=EventType.HTTP_REQUEST,
            attrs={"method": "GET", "uri": "/api/products", "status_code": 200},
            msg="HTTP GET /api/products -> 200",
        )
        if not self.active(t):
            return
        f = self.spec.fault
        tgt = f.target
        if f.kind == "suspicious_dns":
            for _ in range(int(6 * f.intensity)):
                label = f"{r.getrandbits(160):040x}"
                q = f"{label}.cdn-sync-update.net"
                self._net(
                    out,
                    t,
                    tgt,
                    "10.0.0.2",
                    53,
                    proto="udp",
                    etype=EventType.DNS,
                    attrs={"query": q, "qtype": r.choice(["TXT", "TXT", "A"]), "rcode": "NOERROR"},
                    msg=f"DNS TXT {q} rcode=NOERROR",
                )
        elif f.kind == "port_scan":
            victim = "10.0.1.10"
            for _ in range(12):
                self._net(out, t, tgt, victim, r.randint(1, 10000), state=r.choice(["REJ", "S0", "REJ"]))
            if r.random() < 0.3:
                self._net(
                    out,
                    t,
                    tgt,
                    victim,
                    22,
                    sensor="suricata",
                    etype=EventType.IDS_ALERT,
                    sev=Severity.WARNING,
                    attrs={
                        "signature": "ET SCAN Potential SSH Scan",
                        "signature_id": 2001219,
                        "category": "Attempted Information Leak",
                    },
                    msg="IDS alert [2001219] ET SCAN Potential SSH Scan",
                )
        elif f.kind == "brute_force_auth":
            for _ in range(5):
                self._net(
                    out,
                    t,
                    tgt,
                    "10.0.1.10",
                    443,
                    etype=EventType.HTTP_REQUEST,
                    sev=Severity.WARNING,
                    attrs={"method": "POST", "uri": "/api/login", "status_code": 401},
                    msg="HTTP POST /api/login -> 401",
                )
            if (t - self.onset).total_seconds() > 300 and r.random() < 0.2:
                self._net(
                    out,
                    t,
                    tgt,
                    "10.0.1.10",
                    443,
                    etype=EventType.HTTP_REQUEST,
                    attrs={"method": "POST", "uri": "/api/login", "status_code": 200},
                    msg="HTTP POST /api/login -> 200",
                )
        elif f.kind == "ids_alert":
            for _ in range(2):
                self._net(
                    out,
                    t,
                    tgt,
                    "10.0.1.10",
                    8080,
                    sensor="suricata",
                    etype=EventType.IDS_ALERT,
                    sev=Severity.ERROR,
                    attrs={
                        "signature": "ET EXPLOIT Apache log4j RCE Attempt (CVE-2021-44228)",
                        "signature_id": 2034647,
                        "category": "Attempted Administrator Privilege Gain",
                    },
                    msg="IDS alert [2034647] ET EXPLOIT Apache log4j RCE Attempt (CVE-2021-44228)",
                )
        elif f.kind == "lateral_movement":
            for _ in range(3):
                self._net(
                    out,
                    t,
                    tgt,
                    f"10.0.2.{r.randint(30, 45)}",
                    r.choice([445, 3389, 5985]),
                    attrs={"service": "smb"},
                )


def iter_steps(start: datetime, end: datetime) -> list[datetime]:
    out = []
    t = start
    while t < end:
        out.append(t)
        t += timedelta(seconds=STEP_S)
    return out

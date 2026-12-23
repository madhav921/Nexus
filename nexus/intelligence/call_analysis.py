"""Call-path analysis over whole windows: where time is lost and where calls fail.

``traces_analysis`` looks at failed spans and at raw span durations, so a slow callee makes every caller look slow
and an error is attributed to whichever service recorded it. This module compares both ends of each call:

* **link delay** — client span minus the callee's server span. Time lost between two services (network, proxy).
* **self time** — span minus its children. Time lost inside one service.
* **caller-only errors** — the caller records an error while the callee answered normally (altered or cut response).
* **unanswered calls** — the caller records an error and the callee never saw the request.
* **internal errors** — a service fails although the calls it made succeeded.

It needs OpenTelemetry span kinds (``span.kind``); spans without them are ignored. Everything here is correlation
between a baseline and an incident window, not proof of causation.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass, field

import numpy as np

from nexus.domain.telemetry import Span, SpanStatus

MIN_CALLS = 3
MIN_SHIFT_MS = 50.0
EXTERNAL = "external"  # callee without its own spans (typically a database)
STALL_MS = 10_000.0


@dataclass
class CallFinding:
    kind: str  # link_slow | self_slow | caller_only_error | unanswered | internal_error
    service: str  # where the finding is attributed: the caller for link findings
    dependency: str | None  # the callee for link findings
    operation: str
    calls: int
    baseline_calls: int
    affected: int
    share: float  # affected calls / calls
    impact: float  # seconds lost per second (latency) or failed calls per second (errors)
    detail: dict[str, float | str | None] = field(default_factory=dict)
    sample_traces: list[str] = field(default_factory=list)


def _kind(s: Span) -> str:
    return str(s.attributes.get("span.kind") or "").lower()


def _status_code(s: Span) -> int | None:
    v = s.attributes.get("http.response.status_code")
    return int(v) if v is not None else None


@dataclass
class _Sample:
    ms: list[float] = field(default_factory=list)
    traces: list[str] = field(default_factory=list)


@dataclass
class _Window:
    link: dict[tuple[str, str], _Sample] = field(default_factory=lambda: defaultdict(_Sample))
    self_time: dict[tuple[str, str], _Sample] = field(default_factory=lambda: defaultdict(_Sample))
    delegating: Counter[tuple[str, str]] = field(default_factory=Counter)  # runs that reached another service
    database_ops: set[tuple[str, str]] = field(default_factory=set)
    forwarded: Counter[str] = field(default_factory=Counter)  # server spans whose child is another service
    alone: dict[tuple[str, str], list[int]] = field(default_factory=lambda: defaultdict(list))
    contexts: dict[tuple[str, str], Counter[str]] = field(default_factory=lambda: defaultdict(Counter))
    parents: Counter[tuple[str, str]] = field(default_factory=Counter)
    caller_only: dict[tuple[str, str], list[Span]] = field(default_factory=lambda: defaultdict(list))
    caller_only_codes: dict[tuple[str, str], Counter[tuple[int | None, int | None]]] = field(
        default_factory=lambda: defaultdict(Counter)
    )
    unanswered: list[tuple[tuple[str, str], Span]] = field(default_factory=list)
    internal: dict[str, list[Span]] = field(default_factory=lambda: defaultdict(list))
    entries: Counter[str] = field(default_factory=Counter)
    seconds: float = 1.0


def _scan(spans: list[Span], database_ops: frozenset[tuple[str, str]] = frozenset()) -> _Window:
    """``database_ops``: operations known to wrap database calls, also when a run times out before its statement."""
    w = _Window()
    spans = [s for s in spans if _kind(s)]
    if not spans:
        return w
    w.seconds = max(
        (max(s.start for s in spans) - min(s.start for s in spans)).total_seconds(),
        1.0,
    )
    by_id = {(s.trace_id, s.span_id): s for s in spans}
    children: dict[tuple[str, str], list[Span]] = defaultdict(list)
    for s in spans:
        if s.parent_span_id and (s.trace_id, s.parent_span_id) in by_id:
            children[(s.trace_id, s.parent_span_id)].append(s)
    for s in spans:
        kids = children.get((s.trace_id, s.span_id), [])
        remote = next((k for k in kids if k.service != s.service), None)
        kind = _kind(s)
        failed = s.status == SpanStatus.ERROR
        parent = by_id.get((s.trace_id, s.parent_span_id or ""))
        context = (s.service, parent.name if parent is not None else "")
        if kind == "server":
            w.entries[s.service] += 1
        w.parents[(s.service, s.name)] += 1
        if kind == "client" and remote is not None:
            link = (s.service, remote.service)
            w.contexts[context][remote.service] += 1
            sample = w.link[link]
            sample.ms.append(max(s.duration_ms - remote.duration_ms, 0.0))
            sample.traces.append(s.trace_id)
            if failed and remote.status != SpanStatus.ERROR:
                w.caller_only[link].append(s)
                w.caller_only_codes[link][(_status_code(s), _status_code(remote))] += 1
            continue
        if kind == "client" and not kids:
            verb = s.name.split(" ", 1)[0].upper()
            if verb in _SQL_VERBS:
                sample = w.link[(s.service, EXTERNAL)]
                sample.ms.append(s.duration_ms)
                sample.traces.append(s.trace_id)
            elif failed:
                w.unanswered.append((context, s))
            else:
                # The callee's span is missing (sampling, export loss): time cannot be split between both ends.
                w.contexts[context][_UNKNOWN] += 1
            continue
        self_ms = max(s.duration_ms - _covered_ms(kids), 0.0)
        if kind == "server" and remote is not None:
            w.forwarded[s.service] += 1
        if (s.service, s.name) in database_ops or _is_database_layer(s, kids, parent):
            w.database_ops.add((s.service, s.name))
            sample = w.link[(s.service, EXTERNAL)]
        elif remote is not None and kind == "server":
            # A proxy without client spans: its overhead cannot be told apart from the path to the callee.
            sample = w.link[(s.service, remote.service)]
        else:
            sample = w.self_time[(s.service, s.name)]
            if any(k.service != s.service or _kind(k) == "client" for k in kids):
                w.delegating[(s.service, s.name)] += 1
            else:
                w.alone[(s.service, s.name)].append(len(sample.ms))
        sample.ms.append(self_ms)
        sample.traces.append(s.trace_id)
        if failed and kind == "server" and not _downstream_failure(s, children):
            w.internal[s.service].append(s)
    return w


_SQL_VERBS = {"SELECT", "INSERT", "UPDATE", "DELETE", "REPLACE", "COMMIT", "BEGIN"}
_UNKNOWN = "?"


def _is_database_layer(s: Span, kids: list[Span], parent: Span | None) -> bool:
    """Statement, commit and repository spans: wrappers whose own time is spent talking to the database.

    A request handler (direct child of the server span) that issues SQL itself is not a wrapper.
    """
    if _kind(s) != "internal":
        return False
    if s.name.split(" ", 1)[0] in _SQL_VERBS or s.name.lower().endswith(".commit"):
        return True
    handler = parent is None or _kind(parent) == "server"
    return not handler and any(k.service == s.service and k.name.split(" ", 1)[0] in _SQL_VERBS for k in kids)


def _covered_ms(kids: list[Span]) -> float:
    """Total time covered by child spans; concurrent children are not counted twice."""
    total = 0.0
    end = None
    for k in sorted(kids, key=lambda k: k.start):
        start = k.start if end is None or k.start > end else end
        if k.end > start:
            total += (k.end - start).total_seconds() * 1000
            end = k.end
    return total


def _downstream_failure(span: Span, children: dict[tuple[str, str], list[Span]]) -> bool:
    """True when a client call below this span (within the same service) failed."""
    stack = list(children.get((span.trace_id, span.span_id), []))
    while stack:
        k = stack.pop()
        if k.service != span.service:
            continue
        if _kind(k) == "client" and k.status == SpanStatus.ERROR:
            return True
        stack += children.get((k.trace_id, k.span_id), [])
    return False


def _slow(
    kind: str,
    service: str,
    dependency: str | None,
    operation: str,
    base: _Sample | None,
    inc: _Sample,
    seconds: float,
) -> CallFinding | None:
    if base is None or len(base.ms) < MIN_CALLS or len(inc.ms) < MIN_CALLS:
        return None
    b = np.asarray(base.ms)
    x = np.asarray(inc.ms)
    b50, b99 = float(np.percentile(b, 50)), float(np.percentile(b, 99))
    limit = max(b99, 3 * b50, b50 + MIN_SHIFT_MS)
    over = x > limit
    share, base_share = float(over.mean()), float((b > limit).mean())
    if int(over.sum()) < MIN_CALLS or share < max(0.02, 3 * base_share):
        return None
    p50, p95 = float(np.percentile(x, 50)), float(np.percentile(x, 95))
    slow = x[over]
    return CallFinding(
        kind=kind,
        service=service,
        dependency=dependency,
        operation=operation,
        calls=len(x),
        baseline_calls=len(b),
        affected=int(over.sum()),
        share=round(share, 3),
        impact=round(float((x[over] - b50).sum()) / 1000 / seconds, 4),
        detail={
            "baseline_p50_ms": round(b50, 2),
            "baseline_p99_ms": round(b99, 2),
            "p50_ms": round(p50, 2),
            "p95_ms": round(p95, 2),
            "slow_p10_ms": round(float(np.percentile(slow, 10)), 2),
            "slow_p50_ms": round(float(np.percentile(slow, 50)), 2),
            "slow_p90_ms": round(float(np.percentile(slow, 90)), 2),
            "stalled_share": round(float((x > STALL_MS).mean()), 3),
        },
        sample_traces=[t for t, o in zip(inc.traces, over, strict=True) if o][:5],
    )


def analyze_calls(incident: list[Span], baseline: list[Span]) -> list[CallFinding]:
    """Findings ordered by impact within latency kinds and error kinds. Empty without a comparable baseline."""
    base = _scan(baseline)
    inc = _scan(incident, frozenset(base.database_ops))
    out: list[CallFinding] = []
    for (caller, callee), sample in inc.link.items():
        f = _slow(
            "link_slow",
            caller,
            callee,
            f"{caller} -> {callee}",
            base.link.get((caller, callee)),
            sample,
            inc.seconds,
        )
        if f:
            out.append(f)
    per_service: dict[str, CallFinding] = {}
    for (svc, op), sample in inc.self_time.items():
        if (svc, op) not in base.self_time and any(caller == svc for caller, _ in base.link):
            continue  # used to forward every request; without a callee span the wait is not its own time
        if base.forwarded[svc] >= 0.5 * max(base.entries[svc], 1):
            continue  # a gateway: requests it did not visibly forward were still waiting for a callee
        sample = _comparable(sample, (svc, op), base, inc)
        f = _slow("self_slow", svc, None, op, base.self_time.get((svc, op)), sample, inc.seconds)
        if f and (svc not in per_service or f.impact > per_service[svc].impact):
            per_service[svc] = f
    out += per_service.values()
    for link, spans in inc.caller_only.items():
        calls = len(inc.link[link].ms)
        base_calls = len(base.link[link].ms) if link in base.link else 0
        base_rate = len(base.caller_only.get(link, [])) / base_calls if base_calls else 0.0
        share = len(spans) / calls
        if len(spans) < MIN_CALLS or share < base_rate + 0.05:
            continue
        (client_code, server_code), _ = inc.caller_only_codes[link].most_common(1)[0]
        out.append(
            CallFinding(
                kind="caller_only_error",
                service=link[0],
                dependency=link[1],
                operation=f"{link[0]} -> {link[1]}",
                calls=calls,
                baseline_calls=base_calls,
                affected=len(spans),
                share=round(share, 3),
                impact=round(len(spans) / inc.seconds, 4),
                detail={"client_code": client_code, "server_code": server_code},
                sample_traces=[s.trace_id for s in spans[:5]],
            )
        )
    out += _unanswered(base, inc)
    for svc, spans in inc.internal.items():
        calls, base_calls = inc.entries[svc], base.entries[svc]
        base_rate = len(base.internal.get(svc, [])) / base_calls if base_calls else 0.0
        share = len(spans) / max(calls, 1)
        if len(spans) < MIN_CALLS or share < base_rate + 0.05:
            continue
        out.append(
            CallFinding(
                kind="internal_error",
                service=svc,
                dependency=None,
                operation=Counter(s.name for s in spans).most_common(1)[0][0],
                calls=calls,
                baseline_calls=base_calls,
                affected=len(spans),
                share=round(share, 3),
                impact=round(len(spans) / inc.seconds, 4),
                detail={"p50_ms": round(float(np.median([s.duration_ms for s in spans])), 2)},
                sample_traces=[s.trace_id for s in spans[:5]],
            )
        )
    out.sort(key=lambda f: -f.impact)
    return out


def _comparable(sample: _Sample, op: tuple[str, str], base: _Window, inc: _Window) -> _Sample:
    """Drop runs without any downstream call when the operation normally makes one: they waited for a lost call."""
    if base.delegating[op] < 0.5 * len(base.self_time[op].ms):
        return sample
    alone = set(inc.alone.get(op, []))
    keep = [i for i in range(len(sample.ms)) if i not in alone]
    return _Sample([sample.ms[i] for i in keep], [sample.traces[i] for i in keep])


LATENCY_KINDS = {"link_slow", "self_slow"}
MINOR_SHARE = 0.1


def is_latency(f: CallFinding) -> bool:
    return f.kind in LATENCY_KINDS or (
        f.kind == "unanswered" and float(f.detail.get("p50_ms") or 0) >= STALL_MS
    )


def rank_findings(findings: list[CallFinding]) -> list[tuple[CallFinding, str]]:
    """Weigh each finding against the largest one of its group: dominant, notable, or minor (under 10% of it)."""
    out = []
    for group in (True, False):
        members = sorted((f for f in findings if is_latency(f) is group), key=lambda f: -f.impact)
        for i, f in enumerate(members):
            minor = f.impact < MINOR_SHARE * members[0].impact
            out.append((f, "dominant" if i == 0 else "minor" if minor else "notable"))
    return out


def _unanswered(base: _Window, inc: _Window) -> list[CallFinding]:
    """Failed client calls without a server span, attributed to the callee whose answers went missing.

    Client spans often carry only the HTTP verb, so the callee is inferred: for the same calling operation, the
    service that answered in the baseline and now answers least often relative to it.
    """
    grouped: dict[tuple[str, str | None], list[Span]] = defaultdict(list)
    for context, span in inc.unanswered:
        expected = base.contexts.get(context, Counter())
        runs, base_runs = max(inc.parents[context], 1), max(base.parents[context], 1)
        deficits = {
            callee: 1 - (inc.contexts[context][callee] / runs) / (n / base_runs)
            for callee, n in expected.items()
            if callee != _UNKNOWN
        }
        callee = max(deficits, key=lambda c: deficits[c]) if deficits else None
        grouped[(span.service, callee)].append(span)
    base_failed = Counter(s.service for _, s in base.unanswered)
    out = []
    for (caller, missing), spans in grouped.items():
        answered = len(inc.link[(caller, missing)].ms) if missing and (caller, missing) in inc.link else 0
        calls = answered + len(spans)
        if len(spans) < MIN_CALLS or len(spans) <= 3 * base_failed[caller] * inc.seconds / base.seconds:
            continue
        durations = [s.duration_ms for s in spans]
        stalled = float(np.median(durations)) >= STALL_MS
        out.append(
            CallFinding(
                kind="unanswered",
                service=caller,
                dependency=missing,
                operation=f"{caller} -> {missing or 'unknown'}",
                calls=calls,
                baseline_calls=len(base.link[(caller, missing)].ms)
                if missing and (caller, missing) in base.link
                else 0,
                affected=len(spans),
                share=round(len(spans) / calls, 3),
                # Calls that hang cost waiting time and are compared with latency findings; refusals are errors.
                impact=round((sum(durations) / 1000 if stalled else len(spans)) / inc.seconds, 4),
                detail={"p50_ms": round(float(np.median(durations)), 2)},
                sample_traces=[s.trace_id for s in spans[:5]],
            )
        )
    return out

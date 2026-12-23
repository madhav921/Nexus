"""Call-path analysis: each failure pattern is attributed to the right end of the call."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from nexus.domain.telemetry import Span, SpanStatus
from nexus.intelligence.call_analysis import analyze_calls, rank_findings

T0 = datetime(2026, 1, 1, tzinfo=UTC)


def _trace(
    i: int,
    *,
    own_ms: float = 5,
    path_ms: float = 1,
    callee: bool = True,
    client_error: bool = False,
    server_error: bool = False,
    code: int | None = 200,
) -> list[Span]:
    """web (server) -> web (client) -> api (server). ``own_ms`` is spent in web, ``path_ms`` between both."""
    start = T0 + timedelta(seconds=i)

    def span(sid: str, parent: str | None, svc: str, kind: str, off: float, ms: float, err: bool) -> Span:
        t = start + timedelta(milliseconds=off)
        return Span(
            trace_id=f"t{i}",
            span_id=sid,
            parent_span_id=parent,
            service=svc,
            name=f"{svc} {kind}",
            start=t,
            end=t + timedelta(milliseconds=ms),
            status=SpanStatus.ERROR if err else SpanStatus.OK,
            attributes={"span.kind": kind, "http.response.status_code": code if kind == "client" else 200},
        )

    call = 10 + path_ms
    failed = client_error or server_error
    spans = [
        span("a", None, "web", "server", 0, own_ms + call, failed),
        span("b", "a", "web", "client", own_ms, call, client_error),
    ]
    return spans + ([span("c", "b", "api", "server", own_ms + path_ms / 2, 10, False)] if callee else [])


def _run(**incident: object) -> list[tuple[str, str, str | None]]:
    base = [s for i in range(60) for s in _trace(i)]
    inc = [s for i in range(60) for s in _trace(i, **incident)]  # type: ignore[arg-type]
    return [(f.kind, f.service, f.dependency) for f in analyze_calls(inc, base)]


def test_unchanged_window_has_no_findings() -> None:
    assert _run() == []


def test_time_between_services_is_not_blamed_on_either_service() -> None:
    assert _run(path_ms=800) == [("link_slow", "web", "api")]


def test_time_inside_a_service_is_blamed_on_it() -> None:
    assert _run(own_ms=800) == [("self_slow", "web", None)]


def test_error_on_an_answered_call_is_an_altered_response() -> None:
    assert _run(client_error=True, code=503) == [("caller_only_error", "web", "api")]


def test_failed_call_without_a_callee_span_never_arrived() -> None:
    assert _run(client_error=True, callee=False) == [("unanswered", "web", "api")]


def test_failure_with_healthy_calls_is_internal() -> None:
    assert _run(server_error=True) == [("internal_error", "web", None)]


def test_spans_without_kinds_are_ignored() -> None:
    spans = [s.model_copy(update={"attributes": {}}) for i in range(60) for s in _trace(i)]
    assert analyze_calls(spans, spans) == []


def test_side_effects_are_minor() -> None:
    base = [s for i in range(60) for s in _trace(i)]
    inc = [s for i in range(60) for s in _trace(i, path_ms=2000, own_ms=100)]
    ranks = {(f.kind): rank for f, rank in rank_findings(analyze_calls(inc, base))}
    assert ranks == {"link_slow": "dominant", "self_slow": "minor"}

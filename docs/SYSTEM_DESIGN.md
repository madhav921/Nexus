# System design

## Request path
1. Middleware: correlation ID (accepts a safe `X-Request-ID`), security headers, body-size limit (streamed bytes are
   counted, not just `Content-Length`), per-IP sliding-window rate limit (Redis-backed when configured).
2. Router validates the typed request, resolves the principal from the JWT, calls one service method.
3. Services own business rules and tenant scoping; routers contain no logic. Errors are `AppError` subclasses mapped
   centrally to `{"error": {code, message, request_id}}`; unhandled exceptions return a generic 500.

## Investigation execution
- `POST /investigations` creates a row (optionally idempotent per tenant via `idempotency_key`) and enqueues it.
- Runner: `inline` (asyncio tasks with a concurrency semaphore inside the API) or `celery` (late acks, reject on
  worker loss, prefetch 1, soft/hard time limits).
- `InvestigationService.run` takes a Redis lock (when Redis is configured), is idempotent for terminal states,
  records progress events (used by the SSE endpoint and the UI), honours cancellation between steps, and persists
  evidence, remediation actions, the report and token/cost usage.
- LangGraph checkpoints after every node. Resume paths: approval decisions (`Command(resume=...)`) and crash
  recovery (`ainvoke(None)` continues from the last completed node). On API start, investigations stuck in
  `running` past the deadline are re-queued; after 3 attempts they are marked failed (dead-lettered).

## Telemetry access
Ports in `nexus/domain/ports.py`. `SqlTelemetryStore` (indexed by tenant + time, + service, trace id, Community ID),
`MemoryTelemetryStore` (benchmarks/CLI), and live `OpenSearchLogStore` (match queries only — user text is never
interpreted as query syntax), `PrometheusMetricStore` (logical metric → PromQL template with validated label
values), `TempoTraceStore` (TraceQL search + trace fetch, OTLP base64 IDs normalised).

## Knowledge retrieval

```mermaid
flowchart LR
  Q[query + services] --> E[embed]
  E --> SEM[semantic top-200<br/>pgvector HNSW or Python cosine]
  Q --> KW[BM25 over tenant rows]
  SEM --> F[RRF fusion]
  KW --> F
  F --> R{NEXUS_RERANKER}
  R -- none --> OUT[top-k with source attribution]
  R -- lexical / tei --> RR[re-score top max 20, 4k] --> OUT
```

Tenant and visibility filters are applied before scoring, so a reranker can only re-order rows the caller may
see. `lexical` is local and deterministic (IDF-weighted term coverage plus a proximity bonus); `tei:<url>` calls a
cross-encoder behind a text-embeddings-inference `/rerank` endpoint and falls back to the RRF order on any error.

## Context limits
The LLM never receives raw datasets: it sees at most 60 ranked, redacted evidence summaries and 6 hypotheses.
Tools cap result sizes (logs ≤1000, patterns ≤100, metric points ≤2000, traces ≤1000) and windows (≤72h).

## Background reliability
| Concern | Mechanism |
|---|---|
| retries | Celery autoretry on connection errors with backoff; node retry policy for triage/RCA/remediation |
| idempotency | idempotency keys, terminal-state checks, deterministic evidence IDs, `ON CONFLICT DO NOTHING` ingest |
| locking | Redis lock per investigation |
| deadlines | investigation deadline, per-tool timeouts, Celery time limits, LLM timeouts |
| failed tasks | status `failed` with error text; stale tasks re-queued then dead-lettered |
| shutdown | inline runner drains tasks on shutdown; Celery warm shutdown with 60s grace in compose |

## Performance notes
Typical deterministic investigation: 11–13 tool calls, ~1.3 s on SQLite with ~25k telemetry records in the window.
Indexes cover every query path used by tools (see the initial migration).

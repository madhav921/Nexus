# Implementation checklist

Source of truth for build progress. Scheduled build sessions pick the first unchecked items, implement them with
tests, tick them here, and push. Only tick an item when it is implemented **and** verified.

Legend: `[x]` done and tested · `[~]` implemented, verification incomplete · `[ ]` not started

## Phase 1 — Foundation
- [x] Configuration (pydantic-settings, env prefix `NEXUS_`, production guards)
- [x] FastAPI app factory, routers, central error handling, correlation IDs, health/readiness
- [x] SQLAlchemy 2 async models (tenant-scoped), SQLite (lite) + PostgreSQL
- [x] Alembic migrations (initial schema incl. pgvector extension) verified against PostgreSQL 16 + pgvector (upgrade/check/downgrade/upgrade)
- [x] Dockerfile (multi-stage, non-root) and root docker-compose.yml — image builds in GitHub Actions; compose validated
- [x] CI workflow (ruff, format, mypy, pytest, frontend lint/build, bandit) — green on GitHub

## Phase 2 — Real telemetry
- [x] Canonical event schema, quarantine of malformed records
- [x] OTLP/JSON ingestion (adapter + `/api/v1/ingest/otlp/*` receiver)
- [x] OpenSearch / Prometheus / Tempo read adapters (unit-tested with mocked HTTP)
- [x] docker-compose observability stack: OTel Collector, OpenSearch, Prometheus, Grafana, Tempo, Loki, Fluent Bit — run
      by the live-backends workflow (green on GitHub); Grafana datasources/dashboard provisioning asserted; Loki is
      started and receives collector logs but its read path is not asserted (Nexus does not read from Loki)
- [x] Astronomy Shop profile (`docker-compose.demo.yml` + `scripts/astronomy_shop.sh`) — `astronomy-shop.yml` runs the pinned
      demo (minimal profile) with real load-generator traffic into the Nexus backends, switches on `paymentFailure` via
      flagd and runs a live-mode investigation: top hypothesis component = payment (green on GitHub). The mechanism is
      reported as `unknown` (low confidence) — no failure-mode rule covers a flag-induced application error
- [x] Live adapters verified against running OpenSearch/Prometheus/Tempo containers (`scripts/live_stack_smoke.py`:
      OTLP → collector → backends → adapters; found and fixed the SS4O document-shape mismatch in the OpenSearch adapter)

## Phase 3 — Intelligence engine
- [x] Drain3 templates, novelty, error grouping, burst onset
- [x] Metric anomaly detection (robust z, thresholds, onset, trend)
- [x] Trace analysis (deepest failure, propagation, slow spans, dependency edges)
- [x] Change correlation relative to per-service onset
- [x] Network analytics (DNS tunnelling, scans, brute force, IDS alerts, lateral movement, C2 beaconing, floods, Community ID)

## Phase 4 — Agentic harness
- [x] Provider abstraction (OpenAI-compatible, Anthropic, Gemini, Ollama, mock-for-tests), retries, fallback, rate limit
- [x] LangGraph workflow: triage → parallel specialists → aggregate → RCA → bounded re-investigation → report →
      remediation → HITL approval → execute → verify → close
- [x] Typed tool registry (validation, RBAC, budget, timeouts, audit) + MCP server
- [x] Checkpointing (SQLite/Postgres) and resume after crash
- [ ] LLM-assisted mode evaluated with a real provider (needs API key in CI secrets)

## Phase 5 — Historical intelligence
- [x] Hybrid retrieval (cosine + BM25 + RRF), source attribution, tenant scope, admin-only docs
- [x] Seed runbooks and synthetic historical incidents
- [x] pgvector ANN index + SQL-side similarity on PostgreSQL (migration 0002 HNSW partial indexes; scores match
      Python cosine and EXPLAIN shows the index, tested on PG16 + pgvector)
- [x] Optional reranker (`NEXUS_RERANKER`: `lexical` local IDF-coverage + proximity, or `tei:<url>` cross-encoder via
      text-embeddings-inference `/rerank`, falls back to RRF order on error; unit-tested incl. mocked TEI)

## Phase 6 — Network security
- [x] Zeek (JSON/TSV), Suricata eve.json, CIC-IDS2017 adapters
- [x] Security investigation path in the workflow
- [x] Zeek/Suricata via Fluent Bit tailing `datasets/network/` + docs; no packet-capture container (by design: authorised
      lab only) — Zeek conn + Suricata alert records read back through the adapter in the live-backends workflow
- [~] CIC-IDS2017 offline evaluation script (`nexus eval-cicids`, flow-level metrics) — tested on CIC-format fixtures;
      not yet run on the real dataset (download not reachable from the build environment)

## Phase 7 — Remediation
- [x] Allowlisted planner, approval gate, simulation executor, Docker executor (allowlisted containers)
- [x] Telemetry-based verification (metrics vs baseline, failure-signature rate, network findings)
- [x] Audit log for approvals and tool calls

## Phase 8 — Evaluation and observability
- [x] Benchmark: 60 standard + 15 hard (signal dropout) + 5 healthy controls; 3 approaches; JSON + Markdown report
- [x] OpenTelemetry spans for agents/tools/LLM; Langfuse via OTLP
- [x] Langfuse compose profile (v3: web + worker, ClickHouse, MinIO) and OTLP export — `scripts/langfuse_smoke.py` in the
      live-backends workflow runs a demo investigation and reads the trace (agent + tool observations) back via the
      Langfuse public API (green on GitHub; the old v2 profile had no OTLP endpoint)
- [ ] DeepEval / Ragas semantic evaluations (only when LLM credentials are available)
- [x] evaluation.yml workflow publishing reports as artifacts — green on GitHub

## Phase 9 — Frontend
- [x] React + TypeScript (Vite) app: login, dashboard, incident list/detail, timeline, evidence explorer,
      hypotheses, topology graph, network events, historical search, remediation approval, integrations,
      evaluations, settings (driven end-to-end headlessly by scripts/ui_screenshots.py)
- [x] Live progress via SSE
- [x] Served by the API (frontend/dist mounted by the app; Dockerfile copies the build)

## Phase 10 — Production readiness
- [x] Celery worker path verified locally (Redis + Postgres, `scripts/celery_smoke.py`)
- [x] Kafka profile + consumer (`nexus/ingestion/kafka_consumer.py`) — `scripts/kafka_smoke.py` against a real KRaft broker
      in the live-backends workflow: ingest, DLQ for malformed messages, no re-ingest after restart
- [x] GitHub Actions: ci, integration, evaluation and security (incl. Trivy) are green — Trivy's last finding was the
      setuptools 70.3.0 vendored inside pip; pip is now removed from the runtime image
- [x] UI: hide approve buttons once an investigation has resumed/finished; show investigation history list (undecided
      actions now expire server-side on resume; asserted by tests and by scripts/ui_screenshots.py)
- [x] integration.yml (Postgres + Redis, migrations, API, workflow, Celery smoke) — green on GitHub
- [~] security.yml (pip-audit, npm audit, gitleaks, bandit, trivy) green on GitHub; docker-publish.yml (GHCR) runs on the
      first `v*` tag, not yet triggered
- [x] README + docs/ARCHITECTURE, SYSTEM_DESIGN, AGENT_DESIGN, DATA_PIPELINE, SECURITY, EVALUATION, DEPLOYMENT,
      CONTRIBUTING with Mermaid diagrams
- [x] LICENSE, SECURITY.md, CONTRIBUTING.md, .env.example
- [x] Clean-install test from a fresh clone using only README commands — Lite mode (pip install, demo, analyzer, UI
      build, `nexus serve`, demo investigation to the approval gate) run from a fresh clone and as the `readme-lite-install`
      CI job; the Docker full-stack section is only partly covered (observability services via `live.yml`)
- [x] Screenshots from the running UI (real, captured headlessly in docs/screenshots)
- [ ] Release tag v0.1.0

## Phase 11 — Operations UI and serverless deployment
- [x] TradingView/Grafana-style ops terminal + `/api/v1/observe/*` read API (tested, screenshots from the running app)
- [x] Serverless mode (`NEXUS_TASK_BACKEND=sync`, lazy service init, pool sizing) + Vercel entrypoint/config; verified locally in production mode against PostgreSQL
- [x] Live deployment on Vercel (`bom1`) + Supabase (`ap-south-1`, private `nexus` schema): https://nexus-incident-intelligence-three.vercel.app — `scripts/deploy_smoke.py` passes against it (health, ready, register/login, demo investigation to the approval gate with report, all `/observe` endpoints, UI)
- [ ] Auto-deploy on push: needs the Vercel GitHub app installed on the repo (deploys so far were triggered through the Vercel API)

## Phase 12 — Production hardening after first live use
- [x] Connection exhaustion fixed: Supabase transaction pooler (6543) + NullPool, no prepared statements, pooled checkpointer; PgBouncer transaction-mode tests in CI; 120-request live burst without 5xx
- [x] Infrastructure errors kept out of UI/reports; transient DB errors → 503 + Retry-After; UI retries reads once
- [x] Serverless stale-investigation close-out (no re-run inside cold start)
- [x] Security scans (pip-audit, npm audit, bandit, Semgrep community rules, secrets in git history); actions pinned to SHAs; Dependabot
- [x] Real-client-IP rate limiting behind Vercel, audit-log-backed login lockout, demo quotas/retention, OpenAPI hidden in prod
- [x] Route-inventory auth test, ops-terminal tenant-isolation test
- [x] `scripts/ui_check.py` (every page, every scenario) and extended `deploy_smoke.py`

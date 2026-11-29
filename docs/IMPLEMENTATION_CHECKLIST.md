# Implementation checklist

Source of truth for build progress. Scheduled build sessions pick the first unchecked items, implement them with
tests, tick them here, and push. Only tick an item when it is implemented **and** verified.

Legend: `[x]` done and tested · `[~]` implemented, verification incomplete · `[ ]` not started

## Phase 1 — Foundation
- [x] Configuration (pydantic-settings, env prefix `NEXUS_`, production guards)
- [x] FastAPI app factory, routers, central error handling, correlation IDs, health/readiness
- [x] SQLAlchemy 2 async models (tenant-scoped), SQLite (lite) + PostgreSQL
- [ ] Alembic migrations (initial schema incl. pgvector extension) verified against PostgreSQL 16 + pgvector
- [ ] Dockerfile (multi-stage, non-root) and root docker-compose.yml (api, worker, frontend, postgres+pgvector, redis)
- [ ] CI workflow (ruff, format, mypy, pytest, frontend lint/build, basic security)

## Phase 2 — Real telemetry
- [x] Canonical event schema, quarantine of malformed records
- [x] OTLP/JSON ingestion (adapter + `/api/v1/ingest/otlp/*` receiver)
- [x] OpenSearch / Prometheus / Tempo read adapters (unit-tested with mocked HTTP)
- [ ] docker-compose observability stack: OTel Collector, OpenSearch, Prometheus, Grafana, Tempo, Loki, Fluent Bit
- [ ] Astronomy Shop profile (`docker-compose.demo.yml`) wired to the collector; live-mode smoke test
- [ ] Live adapters verified against running OpenSearch/Prometheus/Tempo containers

## Phase 3 — Intelligence engine
- [x] Drain3 templates, novelty, error grouping, burst onset
- [x] Metric anomaly detection (robust z, thresholds, onset, trend)
- [x] Trace analysis (deepest failure, propagation, slow spans, dependency edges)
- [x] Change correlation relative to per-service onset
- [x] Network analytics (DNS tunnelling, scans, brute force, IDS alerts, lateral movement, Community ID)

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
- [ ] pgvector ANN index + SQL-side similarity on PostgreSQL (currently computed in Python)
- [ ] Optional reranker

## Phase 6 — Network security
- [x] Zeek (JSON/TSV), Suricata eve.json, CIC-IDS2017 adapters
- [x] Security investigation path in the workflow
- [ ] Zeek/Suricata lab compose profile + docs for authorised local traffic
- [ ] CIC-IDS2017 offline evaluation script (flow-level detection metrics)

## Phase 7 — Remediation
- [x] Allowlisted planner, approval gate, simulation executor, Docker executor (allowlisted containers)
- [x] Telemetry-based verification (metrics vs baseline, failure-signature rate, network findings)
- [x] Audit log for approvals and tool calls

## Phase 8 — Evaluation and observability
- [x] Benchmark: 60 standard + 15 hard (signal dropout) + 5 healthy controls; 3 approaches; JSON + Markdown report
- [x] OpenTelemetry spans for agents/tools/LLM; Langfuse via OTLP
- [ ] Langfuse compose profile and verified trace export
- [ ] DeepEval / Ragas semantic evaluations (only when LLM credentials are available)
- [ ] evaluation.yml workflow publishing reports as artifacts

## Phase 9 — Frontend
- [ ] React + TypeScript (Vite) app: login, dashboard, incident list/detail, timeline, evidence explorer,
      hypotheses, topology graph, network events, historical search, remediation approval, integrations,
      evaluations, settings
- [ ] Live progress via SSE
- [ ] Served by the API container in production build

## Phase 10 — Production readiness
- [ ] integration.yml (Postgres + Redis services, migrations, API, ingestion, MCP, workflow, Celery)
- [ ] security.yml (pip-audit, gitleaks, bandit/ruff-S, trivy) and docker-publish.yml (GHCR, tags)
- [ ] README + docs/ARCHITECTURE, SYSTEM_DESIGN, AGENT_DESIGN, DATA_PIPELINE, SECURITY, EVALUATION, DEPLOYMENT,
      CONTRIBUTING with Mermaid diagrams
- [ ] LICENSE, SECURITY.md, CONTRIBUTING.md, .env.example
- [ ] Clean-install test from a fresh clone using only README commands
- [ ] Screenshots from the running UI (real, not mocked)
- [ ] Release tag v0.1.0

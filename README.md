# NEXUS: Network Event eXamination and Understanding System

Nexus reads network traffic records and explains what is wrong: which device is misbehaving, or which connection between two
services is failing, with the exact records that show it. It works on two levels:

- **Device traffic** (Zeek and Suricata): port scans, calls to malware control servers, floods, DNS tunnelling, brute force,
  lateral movement and IDS alerts.
- **Calls between services** (OpenTelemetry): time lost on the network versus inside a service, dropped or altered replies,
  unanswered calls, and the logs, metrics and deployments around them.

Findings are ranked as competing explanations with evidence for and against. Fixes are proposed from an allowlist, need human
approval, and are checked against real telemetry afterwards. It needs no LLM: [how it works](docs/HOW_IT_WORKS.md).

**Live demo:** https://nexus-incident-intelligence-three.vercel.app — the home page shows a sample investigation without signing in. To run one, register any email, pick a scenario under *Fault-injection demo* and press *Run* (synthetic data, free-tier hosting).

**Tested on public data, without an LLM:**

| Dataset | Held-out result | Compared with |
|---|---|---|
| [IoT-23](reports/iot23.md): Zeek logs of real malware, 6 unseen families | flags **96.7%** of malicious device-windows at 96.6% precision (F1 0.967) | 0.716 before this work; a 20-connections rule **ties** at 0.966 |
| [OpenRCA 2.0](reports/openrca2.md): 296 injected faults in microservices | exact service and fault type in **66.5%** (95% CI 61.0–71.7%) | 14.5% for blaming the loudest service |

![Network traffic findings (simulated data)](docs/screenshots/network-traffic.png)

![Ops terminal](docs/screenshots/ops-terminal.png)

![Hypotheses view](docs/screenshots/hypotheses.png)

**Use it three ways**

| | Command | Needs |
|---|---|---|
| On your own log files, today | `nexus analyze app.log --service checkout` | Python only |
| Simulated incident end-to-end | `python scripts/run_demo.py --scenario database_connection_exhaustion` | Python only |
| Full platform (API, UI, workers, observability stack) | `docker compose up --build` | Docker |

---

## 1. Problem

When a network misbehaves the hard questions are *where it started*, *what is just a symptom*, and *did the fix
work*. Dashboards show correlated red lines; LLM chat over raw logs produces confident stories with no
receipts. Nexus separates **observed facts**, **derived correlations**, **AI-generated hypotheses** and
**verified conclusions**, never presents temporal correlation as causation, and only upgrades a hypothesis to
*verified* after an approved remediation measurably restores the degraded signals.

## 2. Features

- **Network traffic analysis** — per-device rules over Zeek and Suricata events for scans, C2 beaconing, floods, DNS
  tunnelling, brute force and lateral movement, with Community ID linking both sensors' view of one connection. Packets are
  decoded by Zeek or Suricata, not by Nexus.
- **Call-path analysis** — compares both ends of every service call to separate time lost on the network from time lost inside
  a service.
- **Multi-signal ingestion** — OpenTelemetry (OTLP/JSON receiver + collector), any JSON-lines/plain-text app log,
  LogHub (HDFS, BGL, Spark, Zookeeper), Zeek (JSON/TSV), Suricata `eve.json`, CIC-IDS2017 flows, deployment/config
  changes, GitHub deployments/commits, Prometheus exports, optional Kafka stream. Malformed records are quarantined.
- **Deterministic intelligence first** — Drain3 template mining and novelty, robust-z metric anomalies with onset
  and trend detection, trace failure-origin and propagation analysis, and change correlation against per-service onset.
  Works with no LLM at all.
- **Agentic investigation (LangGraph)** — triage → parallel specialist agents → evidence aggregation → hypothesis
  generation/validation → bounded re-investigation → report → remediation → human approval (interrupt) →
  execution → verification. Checkpointed (SQLite/Postgres): an interrupted investigation resumes without
  re-collecting evidence.
- **Evidence you can audit** — every hypothesis lists supporting and contradicting evidence IDs that point to real
  records (event IDs, trace IDs, metric selectors, change IDs); fabricated IDs from an LLM are dropped.
- **Model-independent** — OpenAI-compatible, Anthropic, Gemini and Ollama adapters behind one interface, with
  capability checks, structured output, retries with backoff, fallback chain, rate limiting and token/cost tracking.
- **Typed tools + MCP server** — 15 validated, role-checked, budgeted, time-limited, audited diagnostic tools used by
  the agents and exposed to external MCP clients. No shell, raw SQL or arbitrary HTTP.
- **Historical intelligence** — hybrid retrieval (pgvector/cosine + BM25, fused with RRF) over runbooks,
  postmortems and past incidents, with source attribution and an optional second-stage reranker
  (`NEXUS_RERANKER=lexical` locally, or `tei:<url>` for a cross-encoder served by text-embeddings-inference).
- **Safe remediation** — allowlisted actions with risk, preconditions and expected result; admin approval required;
  simulation and allowlisted-Docker executors; verification against baseline and failure-signature rates.
- **Security** — Argon2id, short-lived JWT + rotating refresh tokens with reuse detection, RBAC (admin/user/viewer),
  tenant isolation, rate limiting, size limits, security headers, upload validation, redaction before any data
  leaves the process, prompt-injection delimiting.
- **Evaluation** — IoT-23 malware traffic, the public OpenRCA 2.0 benchmark with the authors' scorer, plus a synthetic 80-scenario regression
  suite (standard, hard with signal dropout, healthy controls).
- **UI** — dashboard, incidents, live investigation progress (SSE), hypotheses, timeline, evidence explorer,
  service topology, remediation approvals, network findings, historical search, integration health, evaluation.

### Ops terminal (UI)

The home screen is a TradingView/Grafana-style operations terminal:

- **Service watchlist** with status, error rate, p99 and sparklines, worst first; the root-cause candidate from the
  latest investigation is tagged **RCA** and selected by default, so you start at the cause, not the loudest symptom.
- **Main chart** (TradingView `lightweight-charts`): any metric for the selected service, area/line/baseline/bar styles,
  compare up to 3 services, deploy/config/flag and incident-onset markers, log-volume pane by severity, crosshair legend, focus mode.
- **Ticker** of service health, **stat tiles** with change vs the previous window, **live log tail** with level/text
  filters, **incident and change feeds**, one-click fault-injection demos.
- **Global time range** (15m–7d) and auto-refresh shared by all panels, **Ctrl/Cmd+K command palette** for pages,
  services, incidents and demo scenarios, icon rail navigation.

Backed by `GET /api/v1/observe/{catalog,watchlist,series,events,logs,log-volume}`, which read through the same telemetry
ports as the agents, so it works on the Nexus database or live OpenSearch/Prometheus/Tempo.

## 3. Architecture

```mermaid
flowchart LR
  subgraph Sources
    APP[Instrumented apps<br/>e.g. Astronomy Shop]
    FILES[Log files / LogHub]
    NET[Zeek / Suricata]
    CHG[Deploys / config / GitHub]
  end
  APP -->|OTLP| COL[OTel Collector]
  NET --> FB[Fluent Bit]
  COL --> OS[(OpenSearch)] & PROM[(Prometheus)] & TEMPO[(Tempo)] & LOKI[(Loki)]
  FB --> OS
  FILES & CHG -->|adapters / API / Kafka| NEXUSDB[(PostgreSQL + pgvector)]
  subgraph Nexus[Nexus modular monolith]
    API[FastAPI + SSE] --> SVC[Application services]
    SVC --> ENG[LangGraph engine]
    ENG --> TOOLS[Typed tool registry]
    TOOLS --> INTEL[Deterministic intelligence]
    TOOLS --> KB[Knowledge base / RAG]
    ENG --> LLM[Provider layer]
    MCP[MCP server] --> TOOLS
    WORK[Celery workers] --> ENG
  end
  INTEL --> OS & PROM & TEMPO & NEXUSDB
  KB --> NEXUSDB
  ENG -. checkpoints .-> NEXUSDB
  WORK <--> REDIS[(Redis)]
  UI[React UI] --> API
  Nexus -. OTel spans .-> COL & LF[Langfuse]
```

Nexus is a **modular monolith**: one deployable image (API + UI) plus workers running the same code. Telemetry
reads go through ports (`LogStore`, `MetricStore`, `TraceStore`, `ChangeStore`) with two implementations —
the Nexus database (lite/demo/imported data) or live OpenSearch/Prometheus/Tempo — so agents are backend-agnostic.
Details: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), [docs/SYSTEM_DESIGN.md](docs/SYSTEM_DESIGN.md).

## 4. Investigation workflow

```mermaid
flowchart TD
  A[intake] --> B[triage: scope, classify, severity, plan]
  B --> C{dispatch}
  C --> L[logs agent] & M[metrics agent] & T[traces agent] & N[network agent] & G[change agent]
  L & M & T & N & G --> D[aggregate: onset, change timing]
  D --> E[root cause: hypotheses, contradictions, history, optional LLM critique]
  E -->|no medium/high hypothesis and budget left| W[widen scope] --> C
  E --> R[report]
  R --> X[remediation plan from runbooks]
  X -->|actions proposed| H[[human approval interrupt]]
  X -->|nothing to do| Z[close]
  H --> V[execute approved actions + verify with post-action telemetry]
  V --> Z
```

Agents never chat freely: they read and write a typed shared state and act only through typed tools.
Limits: max re-investigation iterations, max tool calls, per-tool timeouts, an investigation deadline and an LLM
token budget. See [docs/AGENT_DESIGN.md](docs/AGENT_DESIGN.md).

## 5. Technology stack (and why)

| Concern | Choice | Why |
|---|---|---|
| API | FastAPI, Pydantic v2 | typed schemas end-to-end, OpenAPI for free |
| Persistence | SQLAlchemy 2 async, Alembic, PostgreSQL 16 + pgvector (SQLite in lite mode) | one database for incidents, evidence, checkpoints, vectors |
| Orchestration | LangGraph | typed state, parallel branches, interrupts, checkpointing |
| Background work | Celery + Redis (inline asyncio in lite mode) | retries, late acks, redelivery after worker loss |
| Log mining | Drain3 | standard online template miner |
| Telemetry backends | OTel Collector, OpenSearch, Prometheus, Tempo, Loki, Fluent Bit, Grafana | what most teams already run |
| LLMs | httpx adapters (no vendor SDKs) | small dependency surface, uniform retries/fallback |
| Tools for external agents | MCP (`mcp` 2.x) | the same tools the internal agents use |
| Observability of Nexus | OpenTelemetry → Collector/Tempo and Langfuse (OTLP) | one tracing pipeline for app and agents |
| UI | React + TypeScript + Vite | lightweight, no component framework needed |

## 6. Repository structure

```
nexus/
  api/            FastAPI app, middleware, routers, schemas
  application/    services (auth, incidents, investigations, remediation, knowledge, evaluation), engine, CLI rendering
  domain/         telemetry + investigation models, ports
  infrastructure/ database models/session/audit, telemetry stores (SQL, memory, OpenSearch/Prometheus/Tempo)
  ingestion/      source adapters (generic, OTel, LogHub, Zeek, Suricata, CIC-IDS2017, changes, Kafka)
  intelligence/   log patterns, metrics, traces, topology, network analytics, signatures, causal analysis
  agents/         triage, specialist agents, aggregation/RCA/report/remediation/verification
  orchestration/  LangGraph state and graph
  tools/          typed tool registry and diagnostic tools
  mcp_server/     MCP server exposing the tools
  providers/      LLM interfaces, adapters, local embedder, registry
  knowledge/      hybrid retrieval, seed runbooks and historical incidents
  remediation/    planner, executors, verification
  simulation/     fault-injection simulator and scenario catalog
  evaluation/     benchmark runner
  workers/        Celery app and task runners
  observability/  logging, tracing
frontend/         React UI
migrations/       Alembic
infrastructure/   collector, Prometheus, Tempo, Loki, Fluent Bit, Grafana provisioning, Postgres init
scripts/          run_demo.py, astronomy_shop.sh, celery_smoke.py, ui_screenshots.py
tests/            unit, integration, security
docs/             architecture, design, security, evaluation, deployment, checklist, screenshots
```

The specification suggested top-level `backend/`, `agents/`, … packages; they live as subpackages of one
importable `nexus` package instead, which avoids path hacks and keeps one install target.

## 7. Installation

### Lite mode (no Docker)

```bash
git clone https://github.com/madhav921/Nexus.git nexus-incident-intelligence
cd nexus-incident-intelligence
python3.12 -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
python scripts/run_demo.py --scenario database_connection_exhaustion
nexus analyze examples/orders-service.log --service orders
```

Run the API + UI locally with SQLite and in-process background tasks:

```bash
(cd frontend && npm ci && npm run build)
export NEXUS_JWT_SECRET=$(python -c "import secrets; print(secrets.token_urlsafe(48))")
nexus serve            # http://127.0.0.1:8000 — create an organisation on first visit
```

### Full stack (Docker)

```bash
git clone https://github.com/madhav921/Nexus.git nexus-incident-intelligence
cd nexus-incident-intelligence
cp .env.example .env   # then set NEXUS_JWT_SECRET, POSTGRES_PASSWORD, GRAFANA_ADMIN_PASSWORD
docker compose up --build
```

Open http://localhost:8000 (Nexus) and http://localhost:3000 (Grafana). Migrations run on API start. Databases and
backends are not published outside the Docker network. Create the first admin either in the UI or with
`docker compose exec api nexus create-admin --email you@company.com --seed` (password prompted; no default exists),
then set `NEXUS_ALLOW_REGISTRATION=false` for production.

Optional: `--profile langfuse`, `-f docker-compose.kafka.yml`, Astronomy Shop via
`./scripts/astronomy_shop.sh up` + `-f docker-compose.demo.yml`. See [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md).

## 8. Configuration

All settings are environment variables prefixed `NEXUS_` (see [.env.example](.env.example) and `nexus/config.py`).
The most important: `NEXUS_DATABASE_URL`, `NEXUS_JWT_SECRET`, `NEXUS_TASK_BACKEND` (`inline`|`celery`),
`NEXUS_TELEMETRY_BACKEND` (`sql`|`live`), `NEXUS_REMEDIATION_EXECUTOR` (`simulation`|`docker`|`disabled`),
`NEXUS_STATIC_TOPOLOGY`, budgets (`NEXUS_MAX_TOOL_CALLS`, `NEXUS_MAX_INVESTIGATION_ITERATIONS`,
`NEXUS_INVESTIGATION_DEADLINE_SECONDS`, `NEXUS_LLM_TOKEN_BUDGET`). Production refuses to start with SQLite or a
short JWT secret.

## 9. Model providers

Leave `NEXUS_INVESTIGATION_MODEL` empty for **deterministic mode** (no LLM, fully functional). To add LLM
assistance (triage classification and an evidence-constrained critique that may propose extra hypotheses):

```bash
NEXUS_INVESTIGATION_MODEL=anthropic:claude-sonnet-4-5   NEXUS_ANTHROPIC_API_KEY=...
NEXUS_INVESTIGATION_MODEL=openai:gpt-4.1-mini           NEXUS_OPENAI_API_KEY=...   # or any OpenAI-compatible base URL
NEXUS_INVESTIGATION_MODEL=gemini:gemini-2.5-flash       NEXUS_GEMINI_API_KEY=...
NEXUS_INVESTIGATION_MODEL=ollama:llama3.1               NEXUS_OLLAMA_BASE_URL=http://localhost:11434
NEXUS_FALLBACK_MODELS='["ollama:llama3.1"]'
NEXUS_CLASSIFICATION_MODEL=...                          # optional cheaper model for triage
NEXUS_EMBEDDING_MODEL=local:hashing-384                 # or openai:text-embedding-3-small, ollama:nomic-embed-text
```

LLM output is schema-validated, its evidence references are checked against collected evidence, and its
hypotheses are labelled *AI hypothesis* with low confidence until deterministic signals corroborate them.
Telemetry is redacted before it is sent.

## 10. Data sources

| Source | How |
|---|---|
| Any app log | `nexus analyze file.log`, `POST /api/v1/ingest/upload`, `POST /api/v1/ingest/lines` |
| OpenTelemetry | point an exporter/collector at `POST /api/v1/ingest/otlp/{logs,traces,metrics}` or use live mode |
| Astronomy Shop | `./scripts/astronomy_shop.sh up` (pinned release, forwards via the demo's `otelcol-config-extras.yml`) |
| LogHub | download from https://github.com/logpai/loghub, then `nexus import loghub --dataset HDFS --file HDFS.log --labels anomaly_label.csv --tenant <id>` |
| Zeek / Suricata | `nexus import zeek --file conn.log …`, upload, or Fluent Bit → OpenSearch in live mode (authorised traffic only) |
| CIC-IDS2017 | download from https://www.unb.ca/cic/datasets/ids-2017.html, `nexus import cicids2017 --file …`; flow-level metrics with `nexus eval-cicids <csv…>` |
| Deploy/config changes | `nexus import changes`, `/api/v1/ingest/lines` with `source=changes`, or the GitHub client |

Datasets are never redistributed; adapters record provenance and licence notes. See
[docs/DATA_PIPELINE.md](docs/DATA_PIPELINE.md).

## 11. Demo

```bash
python scripts/run_demo.py --list
python scripts/run_demo.py --scenario database_connection_exhaustion        # interactive approval
python scripts/run_demo.py --scenario dns_exfiltration --approve 0
```

The scenario only injects a fault into simulated telemetry (with distractors such as an unrelated deploy minutes
before onset). Nexus is given a symptom-level alert and must find the cause; the ground truth is printed after the
report. In the UI, *Dashboard → Start demo incident* does the same against the database.

## 12. API

Interactive docs at `/docs` (disabled in production). Main groups (all under `/api/v1`):
`auth` (register, login, refresh, logout, me), `users`, `incidents` (+ `/demo`, `/{id}/timeline`, `/{id}/evidence`,
`/{id}/report`, `/{id}/investigations`), `investigations` (start with idempotency key, get, cancel, resume,
`/{id}/events` SSE), `remediations` (list, propose, approve, reject), `integrations` (list, health, test), `tools`,
`topology`, `network/findings`, `knowledge` (documents, incident import, search, seed), `evaluations`, `ingest`
(lines, upload, otlp). Health: `/health`, `/ready`.

## 13. Evaluation

### Network traffic: IoT-23

Zeek connection logs of devices infected with real malware, and of clean smart-home devices. Whole malware families were held
out: 12 captures, 1.2 million connections, run once after the code was frozen.

| 2,314 device-windows | precision | recall | F1 |
|---|---|---|---|
| Nexus | 96.6% | 96.7% | **0.967** |
| Nexus before this work | 99.3% | 56.0% | 0.716 |
| flag 20+ connections in 5 minutes | 96.7% | 96.5% | 0.966 |

Nexus ties the simple rule at spotting infected devices. It also says what it saw: "port scan" was right 682 of 682 times,
"C2 beaconing" only 287 of 814. It raised 21 false alarms on a clean Echo Dot. Method and failures:
[reports/iot23.md](reports/iot23.md).

```bash
nexus eval-iot23 --split test --out out
```

### Service calls: OpenRCA 2.0

455 recorded fault injections in three microservice systems, scored with the authors' own scorer. Rules were tuned on 159
development cases; the 296 test cases were run once, after the code was frozen. No LLM, no API key.

| 296 held-out cases | loudest service | Nexus, call-path analysis off | Nexus |
|---|---|---|---|
| exact root cause (service + fault type) | 14.5% | 21.6% | **66.5%** |
| correct service | 48.0% | 68.2% | **88.2%** |
| propagation graph, edge F1 | 43.8% | 60.5% | **75.6%** |

```bash
pip install -e ".[openrca2]" && nexus eval-openrca2 --split test --out out
```

The faults are injected, and the test cases come from the same three systems as the development cases, so this does not
predict accuracy on a new system or in production. Method, failure analysis and limitations:
[reports/openrca2.md](reports/openrca2.md).

### Synthetic regression suite (Nexus' own simulator)

> These scenarios and the rules that solve them have the same author. A perfect score means nothing broke. It is **not** an
> accuracy claim.

`nexus benchmark` runs 80 seeded scenarios: 60 standard faults across 14 categories, 15 hard cases (weaker faults,
distractor deploys to symptom services, and dropped signals — no traces, no target metrics, no target logs, no
change events) and 5 healthy controls. Latest deterministic run (from `reports/benchmark.md`):

| metric | direct log analysis | RAG only | Nexus |
|---|---|---|---|
| root-cause top-1 | 0.533 | 0.480 | 1.000 |
| root-cause Recall@3 | 0.640 | 0.507 | 1.000 |
| MRR | 0.589 | 0.496 | 1.000 |
| unsupported causal attribution rate | 0.467 | 0.520 | 0.000 |
| false-positive rate (healthy controls) | 1.000 | 1.000 | 0.000 |
| remediation verification success | — | — | 0.973 |
| p50 latency | 0.006 s | 0.003 s | 1.27 s |

**Read this carefully:** the scenarios come from Nexus' own simulator and the hypothesis rules were written by the
same author, so a perfect score shows the pipeline is internally consistent and robust to the simulated
distractors and dropout — not that it is 100% accurate on real incidents. The baselines are deterministic proxies
unless an LLM is configured. Methodology and caveats: [docs/EVALUATION.md](docs/EVALUATION.md).

## 14. Security model

Summary: Argon2id passwords; 15-minute JWTs; rotating refresh tokens with family revocation on reuse; RBAC
(viewer < user < admin; only admins approve remediation); every query tenant-scoped; ORM-only data access;
request/upload size limits, file-type and name validation; security headers and CSP; per-IP rate limits
(Redis-backed when available); redaction of secrets/PII before LLMs, MCP clients and audit logs; telemetry wrapped
as untrusted data; tools are read-only except `create_incident`; every tool call, login and approval is audited;
containers run as non-root; databases are not published. Details: [docs/SECURITY.md](docs/SECURITY.md) and
[SECURITY.md](SECURITY.md).

## 15. Deployment

Images are built and pushed to GHCR on version tags (`docker-publish.yml`). There is no automatic production
deployment; see [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) for a production checklist.

## 16. Limitations

- Accuracy is measured on lab malware traffic (IoT-23), injected faults (OpenRCA 2.0) and simulated ones, not on labelled
  production incidents.
- Nexus reads Zeek and Suricata output. It does not capture or decode packets.
- C2 beaconing is a broad rule: repeated scan attempts and some healthy devices trigger it too.
- Live OpenSearch/Prometheus/Tempo adapters, Fluent Bit network shipping and the Kafka consumer are exercised against
  real containers in the `live-backends` workflow, with synthetic OTLP/Zeek/Suricata input. The Astronomy Shop
  live-mode loop (real traffic, `paymentFailure` flag) runs in the `astronomy-shop` workflow with the demo's minimal
  profile; it localises the fault to `payment` but classifies the mechanism only as `unknown` (low confidence), since
  no failure-mode rule covers a flag-induced application error. Only that one fault flag is exercised.
- Hypothesis scores are heuristic evidence weights, not calibrated probabilities.
- The Docker remediation executor only supports restarts of allowlisted containers; other actions are recommendations.
- On PostgreSQL the semantic leg runs in SQL (pgvector `<=>`, HNSW partial indexes for 384/768/1024/1536 dims);
  BM25 keyword scoring still runs in Python over the tenant's rows, so very large corpora need a SQL-side
  keyword index too. SQLite/lite mode computes cosine similarity in Python.
- The simulated environment fast-forwards post-remediation telemetry; with live backends verification needs the
  real system to run for the settle period.

## 17. Roadmap

Progress is tracked in [docs/IMPLEMENTATION_CHECKLIST.md](docs/IMPLEMENTATION_CHECKLIST.md). Next: more
Astronomy Shop fault flags in the live-mode workflow, LLM-assisted evaluation with DeepEval, running the CIC-IDS2017
flow-level evaluation on the full dataset, Kubernetes executor with dry-run, calibration of evidence scores on
labelled data.

## Licence

Apache-2.0. Datasets referenced here keep their own licences and are not redistributed.

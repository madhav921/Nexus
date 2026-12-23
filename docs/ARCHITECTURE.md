# Architecture

For what the analysis does step by step, see [HOW_IT_WORKS.md](HOW_IT_WORKS.md).

Nexus is a modular monolith: a single Python package (`nexus`) deployed as one API image (which also serves the
built UI) and N worker processes running the same code. Microservices were deliberately avoided — the domain modules
share one evidence model and one database, and splitting them would add network hops without isolating any real
scaling or ownership boundary.

## Layers

| Layer | Package | Depends on |
|---|---|---|
| API | `nexus.api` | application |
| Application | `nexus.application`, `nexus.workers` | domain, orchestration, infrastructure (via container) |
| Orchestration / agents | `nexus.orchestration`, `nexus.agents` | tools, intelligence, providers, domain |
| Tools | `nexus.tools`, `nexus.mcp_server` | domain ports, intelligence, knowledge |
| Intelligence | `nexus.intelligence` | domain only (pure, deterministic) |
| Domain | `nexus.domain` | nothing |
| Infrastructure | `nexus.infrastructure`, `nexus.ingestion`, `nexus.knowledge`, `nexus.providers` | domain |

`nexus.application.container.build_container` is the only composition root: it picks the telemetry backend,
checkpointer, executor and model registry from configuration.

## High-level view

```mermaid
flowchart TB
  UI[React UI] -->|REST + SSE| API
  EXT[MCP clients] -->|MCP| MCPS[MCP server]
  API[FastAPI routers] --> SVC[Services: auth, incidents, investigations, remediation, knowledge, ingest, evaluation]
  SVC -->|inline or Celery| ENG[InvestigationEngine]
  ENG --> G[LangGraph StateGraph]
  G --> AG[Agents]
  AG --> TR[ToolRegistry: validate, authorise, budget, timeout, audit]
  MCPS --> TR
  TR --> INT[Intelligence: patterns, anomalies, traces, network, causal]
  TR --> PORTS[Telemetry ports]
  PORTS --> SQL[(Nexus DB)]
  PORTS --> LIVE[OpenSearch / Prometheus / Tempo]
  TR --> KB[Knowledge base] --> SQL
  AG --> PR[Provider layer] --> LLMS[OpenAI / Anthropic / Gemini / Ollama]
  G -. checkpoints .-> SQL
```

## Telemetry ingestion

```mermaid
flowchart LR
  subgraph push
    OTLP[OTLP exporters] --> COL[OTel Collector]
    ZS[Zeek / Suricata JSON] --> FB[Fluent Bit]
    K[Kafka topic nexus.telemetry] --> KC[Kafka consumer]
  end
  subgraph pull/upload
    CLI[nexus analyze / import] --> AD
    UP[/ingest/upload, /ingest/lines, /ingest/otlp/] --> AD
  end
  COL --> TEMPO[(Tempo)] & PROM[(Prometheus)] & OS[(OpenSearch)] & LOKI[(Loki)]
  FB --> OS
  KC --> AD
  AD[Source adapters → CanonicalEvent / MetricPoint / Span / ChangeEvent] --> Q{valid?}
  Q -->|yes| DB[(telemetry tables)]
  Q -->|no| QU[(quarantine)]
```

## Database relationships

```mermaid
erDiagram
  TENANTS ||--o{ USERS : has
  USERS ||--o{ REFRESH_TOKENS : owns
  TENANTS ||--o{ INCIDENTS : owns
  INCIDENTS ||--o{ INVESTIGATIONS : investigated_by
  INVESTIGATIONS ||--o{ INVESTIGATION_EVENTS : emits
  INVESTIGATIONS ||--o{ EVIDENCE : collects
  INCIDENTS ||--o{ REMEDIATION_ACTIONS : proposes
  KNOWLEDGE_DOCUMENTS ||--o{ KNOWLEDGE_CHUNKS : chunked_into
  TENANTS ||--o{ HISTORICAL_INCIDENTS : owns
  TENANTS ||--o{ TELEMETRY_EVENTS : owns
  TENANTS ||--o{ METRIC_POINTS : owns
  TENANTS ||--o{ SPANS : owns
  TENANTS ||--o{ CHANGE_EVENTS : owns
  TENANTS ||--o{ TOPOLOGY_EDGES : owns
  TENANTS ||--o{ AUDIT_LOGS : records
  TENANTS ||--o{ EVALUATION_RUNS : owns
```

LangGraph checkpoint tables (`checkpoints`, `checkpoint_writes`, `checkpoint_blobs`) are created by the
checkpointer in the same PostgreSQL database.

## Incident lifecycle

```mermaid
stateDiagram-v2
  [*] --> open
  open --> investigating: investigation started
  investigating --> awaiting_approval: actions proposed
  investigating --> investigated: report, no action
  awaiting_approval --> remediating: admin approves (or rejects all)
  remediating --> resolved: verification = recovered
  remediating --> unresolved: not recovered / partial / inconclusive
  investigating --> open: failed or cancelled
  resolved --> [*]
```

## Why no graph database

Causal reasoning needs dependency walks over at most a few hundred services per tenant; an in-memory
`ServiceGraph` built per investigation from declared topology and observed trace edges is enough. The
`topology_edges` table persists relationships (DEPENDS_ON, COMMUNICATES_WITH, …) in PostgreSQL; a graph database
would only be justified by multi-hop queries over far larger graphs.

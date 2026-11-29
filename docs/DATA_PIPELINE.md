# Data pipeline

## Canonical schema
`CanonicalEvent` (event id, timestamp UTC, source, environment, host, service, severity, event type, message,
template, trace/span/request ids, error code, src/dst IP and ports, Community ID, attributes, raw reference,
dataset provenance, anomaly label), plus `MetricPoint`, `Span`, `ChangeEvent`. Missing fields stay `null`.
Event IDs are content hashes (including the raw reference), so re-ingesting the same file is idempotent.

## Adapters (`nexus/ingestion`)
| Adapter | Input | Notes |
|---|---|---|
| `generic` | JSON-lines or plain text | detects timestamp/level/service/trace keys; strips timestamp prefixes from messages; folds stack-trace continuation lines |
| `opentelemetry` | OTLP/JSON logs, traces, metrics | maps SeverityNumber, base64 → hex IDs, failed spans become exception events |
| `loghub` | HDFS, BGL, Spark, Zookeeper | HDFS block labels from `anomaly_label.csv`, BGL alert labels; provenance on every event |
| `zeek` | conn/dns/http/ssl/notice JSON or TSV | `#fields`/`#separator` headers; Community ID computed when absent |
| `suricata` | eve.json alert/dns/http/tls/flow | alert severity mapping; native `community_id` preserved |
| `cicids2017` | CICFlowMeter CSV | labels → `anomaly_label`; for offline evaluation only |
| `changes` | JSON-lines change events | deployment, config, feature flag, infrastructure, commit |
| `prometheus` | `query_range` JSON export | |
| Kafka consumer | topic `nexus.telemetry` | commit after write, DLQ `nexus.telemetry.dlq` |

Disable any source with `NEXUS_DISABLED_SOURCES=zeek,cicids2017`. Integration health is at `/api/v1/integrations/health`.

## Datasets (not redistributed)
- **LogHub** — https://github.com/logpai/loghub (research/academic use; see its README). Download e.g. `HDFS_v1`
  and import: `nexus import loghub --dataset HDFS --file HDFS.log --labels anomaly_label.csv --tenant <tenant-id> --limit 200000`.
- **CIC-IDS2017** — https://www.unb.ca/cic/datasets/ids-2017.html (cite Sharafaldin et al., ICISSP 2018).
  `nexus import cicids2017 --file Wednesday-workingHours.pcap_ISCX.csv --tenant <id>`.
- **Zeek / Suricata** — only capture traffic you are authorised to monitor (your own lab). Put logs under
  `datasets/network/{zeek,suricata}` for Fluent Bit, or import files directly.
- **Astronomy Shop** — https://github.com/open-telemetry/opentelemetry-demo, started by `scripts/astronomy_shop.sh`.

## Deterministic processing before any LLM
Template mining (Drain3 with masking for numbers, IPs, UUIDs, hex, block IDs), baseline-vs-incident rate ratios,
novelty, burst onset (3rd occurrence), robust z-scores with persistence-based onset and least-squares trends,
trace failure origins, change timing, network heuristics. LLMs receive only ranked summaries.

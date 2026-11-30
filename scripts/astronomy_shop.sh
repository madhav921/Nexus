#!/usr/bin/env bash
# Run the OpenTelemetry Astronomy Shop next to Nexus and forward its telemetry into Nexus' collector.
# Uses the demo's documented extension point (otelcol-config-extras.yml) — no fork of the demo is needed.
#   ./scripts/astronomy_shop.sh up     # clone (pinned), configure, start
#   ./scripts/astronomy_shop.sh down
#   DEMO_COMPOSE_FILE=docker-compose.minimal.yml ./scripts/astronomy_shop.sh up   # smaller footprint (used in CI)
set -euo pipefail
DEMO_DIR="${DEMO_DIR:-external/opentelemetry-demo}"
DEMO_REF="${DEMO_REF:-2.1.3}"
DEMO_COMPOSE_FILE="${DEMO_COMPOSE_FILE:-docker-compose.yml}"
cmd="${1:-up}"
if [[ "$cmd" == "down" ]]; then
  docker network disconnect nexus-astronomy-link nexus-otel-collector-1 2>/dev/null || true
  docker compose -f "$DEMO_DIR/$DEMO_COMPOSE_FILE" --project-directory "$DEMO_DIR" down
  docker network rm nexus-astronomy-link >/dev/null 2>&1 || true
  exit 0
fi
[[ -d "$DEMO_DIR" ]] || git clone --depth 1 --branch "$DEMO_REF" https://github.com/open-telemetry/opentelemetry-demo "$DEMO_DIR"
# docker_stats: the demo's default API version (1.25) is rejected by Docker Engine >= 25 (minimum 1.40).
cat > "$DEMO_DIR/src/otel-collector/otelcol-config-extras.yml" <<'YAML'
receivers:
  docker_stats:
    api_version: "1.44"
exporters:
  otlphttp/nexus:
    endpoint: http://nexus-otel-collector-1:4318
service:
  pipelines:
    traces: { exporters: [otlp, debug, spanmetrics, otlphttp/nexus] }
    metrics: { exporters: [otlphttp/prometheus, debug, otlphttp/nexus] }
    logs: { exporters: [opensearch, debug, otlphttp/nexus] }
YAML
docker compose -f "$DEMO_DIR/$DEMO_COMPOSE_FILE" --project-directory "$DEMO_DIR" up -d
# Link only the two collectors through a dedicated network. Joining either collector to the other stack's network
# makes names ambiguous: both stacks have "otel-collector", "opensearch" and "prometheus".
docker network create nexus-astronomy-link >/dev/null 2>&1 || true
docker network connect nexus-astronomy-link nexus-otel-collector-1 2>/dev/null || true
docker network connect nexus-astronomy-link otel-collector 2>/dev/null || true
echo "Astronomy Shop UI: http://localhost:8080  — its telemetry now also flows to Nexus (NEXUS_TELEMETRY_BACKEND=live)."
echo "Inject faults with the demo's feature flags (http://localhost:8080/feature) then open an incident in Nexus."

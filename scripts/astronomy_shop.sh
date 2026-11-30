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
  docker compose -f "$DEMO_DIR/$DEMO_COMPOSE_FILE" --project-directory "$DEMO_DIR" down
  exit 0
fi
[[ -d "$DEMO_DIR" ]] || git clone --depth 1 --branch "$DEMO_REF" https://github.com/open-telemetry/opentelemetry-demo "$DEMO_DIR"
cat > "$DEMO_DIR/src/otel-collector/otelcol-config-extras.yml" <<'YAML'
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
docker network connect nexus_default otel-collector 2>/dev/null || true
echo "Astronomy Shop UI: http://localhost:8080  — its telemetry now also flows to Nexus (NEXUS_TELEMETRY_BACKEND=live)."
echo "Inject faults with the demo's feature flags (http://localhost:8080/feature) then open an incident in Nexus."

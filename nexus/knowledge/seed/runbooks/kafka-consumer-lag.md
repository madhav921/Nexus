# Runbook: Kafka consumer lag
category: queue_consumer_lag

## Symptoms
- Consumer lag grows steadily; rebalances or offset commit failures in consumer logs.

## Diagnosis
1. `kafka-consumer-groups --describe --group <group>` for per-partition lag.
2. Check consumer processing time and whether a consumer is stuck.

## Remediation
- Restart stuck workers (action `restart_worker`) or add consumers (action `scale_out`).

## Verification
Lag decreasing toward baseline.

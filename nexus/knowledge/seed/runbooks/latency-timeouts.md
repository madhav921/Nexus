# Runbook: Downstream latency and timeouts
category: dependency_timeout

## Symptoms
- Callers report "context deadline exceeded" / 504; p99 latency of a downstream service jumps.

## Diagnosis
1. Use traces to find the slowest span that has no slow children — that is where time is spent.
2. Check that service's CPU, GC, locks, and its own dependencies.

## Remediation
- Scale out the slow service (action `scale_out`) or restart a degraded instance (action `restart_service`).
- Tune caller timeouts and add circuit breakers.

## Verification
p99 latency back to baseline; callers' timeout errors stop.

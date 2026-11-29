# Runbook: Memory leak and OOM kills
category: memory_leak

## Symptoms
- Memory grows roughly linearly over time, GC pauses increase, OutOfMemoryError, OOMKilled (exit 137).

## Diagnosis
1. Fit a trend to `memory_bytes`; a steady positive slope with high R² indicates a leak, not a spike.
2. Correlate the start of the growth with deployments; capture a heap dump/profile.

## Remediation
- Restart the service to restore capacity (action `restart_service`) — mitigation only.
- Roll back the change that introduced the growth (action `rollback_deployment`).

## Verification
Memory returns to baseline and stays flat; OOM kills stop.

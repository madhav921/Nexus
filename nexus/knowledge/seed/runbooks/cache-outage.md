# Runbook: Redis / Valkey cache outage
category: cache_failure
services: cart, valkey-cart

## Symptoms
- Clients log "redis: connection refused", READONLY or LOADING errors; cache error counters spike.

## Diagnosis
1. `redis-cli -h <host> ping`, check memory (`INFO memory`), eviction and persistence status.
2. Confirm which cache node the failing clients point to.

## Remediation
- Restart the cache node (action `restart_service`) and verify clients reconnect.
- If memory is exhausted, raise maxmemory or fix key growth.

## Verification
Cache errors back to zero; dependent service error rate back to baseline.

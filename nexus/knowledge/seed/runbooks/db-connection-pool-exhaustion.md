# Runbook: Database connection pool exhaustion
services: product-catalog, accounting
category: db_connection_exhaustion

## Symptoms
- Errors such as "QueuePool limit reached", "timeout acquiring connection", "too many clients".
- Pool utilisation at 100%, connection wait time rising, upstream 5xx/Unavailable errors.

## Diagnosis
1. Check `db_pool_utilization` and `db_connection_wait_ms` for the service.
2. On PostgreSQL run `SELECT state, count(*) FROM pg_stat_activity GROUP BY state;` to spot idle-in-transaction leaks.
3. Look for slow queries or a traffic spike that started just before the onset.

## Remediation
- Short term: increase the pool size (action `increase_db_pool`) if the database has spare `max_connections`.
- Restart the service to release leaked connections (action `restart_service`).
- Long term: fix connection leaks, add statement timeouts, add pool metrics alerts.

## Verification
Pool utilisation below 80%, wait time back to baseline, error rate of dependants back to baseline.

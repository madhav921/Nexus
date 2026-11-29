# Runbook: Service crash / crash loop
category: service_crash

## Symptoms
- Availability drops, restarts increase, callers log "connection refused" / "Unavailable".
- Panic, SIGSEGV, or non-zero exit codes in container logs.

## Diagnosis
1. `docker ps -a` / `kubectl get pods` for restart counts and exit codes.
2. Read the last log lines before each crash for the panic/stack trace.

## Remediation
- Restart the service (action `restart_service`); if it crash-loops, roll back the last change.

## Verification
Availability = 1, restarts stop, callers' connection-refused errors disappear.

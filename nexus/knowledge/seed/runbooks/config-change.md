# Runbook: Bad configuration change
category: config_error

## Symptoms
- "invalid configuration", "missing required setting" errors right after a config change.

## Remediation
- Revert to the last known good configuration (action `revert_config`).

## Verification
Configuration errors stop and the error rate returns to baseline.

# Runbook: Suspected deployment regression
category: deployment_regression

## Symptoms
- New exception types appear immediately after a release; errors confined to the new version.

## Diagnosis
1. Compare error onset with the deployment timestamp. Errors that started *before* the deploy rule it out.
2. Diff the release (commit range, config, dependencies). Check whether unaffected services share the change.
3. If a canary exists, compare canary vs stable error rates.

## Remediation
- Roll back to the previous version (action `rollback_deployment`, requires approval).
- Freeze further deploys to the service until fixed.

## Verification
Error rate and new exception signature disappear after rollback.

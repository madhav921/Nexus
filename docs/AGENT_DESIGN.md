# Agent design

## Principles
- Agents are functions over a typed shared state (`nexus/orchestration/state.py`), not chatbots exchanging messages.
- Agents act only through the `ToolRegistry`. Every tool has Pydantic input/output models, a minimum role, a
  timeout, budget accounting and an audit record. Tools are read-only except `create_incident`.
- Deterministic analysis produces the evidence; an optional LLM may critique and propose hypotheses but cannot
  invent evidence, change scores of rule-based hypotheses, approve actions, or execute anything.

## Agents
| Agent | Tools | Output |
|---|---|---|
| Triage | `get_service_topology`, `get_metric_anomalies`, `query_zeek_events`, `query_suricata_alerts`, `get_log_patterns` (no-metrics fallback) | `InvestigationPlan`: domain, severity, affected services, windows, specialists |
| Logs | `get_log_patterns` | evidence per (template, service): signature tags (`log:sig:db_pool`…), `log:novel`, `log:error_spike`, failing dependency named in the message |
| Metrics | `get_metric_anomalies` | anomalous **and normal** checks (`metric:X:anomalous|threshold|trend_up|normal`) — normal checks enable contradictions |
| Traces | `analyze_traces` | `trace:origin` (where failures originate: failing span with no failing child), `trace:slow` (slowest service without slow dependencies), propagation paths |
| Network | `query_zeek_events`, `query_suricata_alerts` | confirmed IDS alerts vs heuristic indicators, Community-ID cross-sensor merge |
| Change intelligence | `get_deployment_history` | change evidence; aggregation tags them `precedes`, `precedes_far`, `after_onset` relative to the changed service's own onset |
| Root cause | `search_historical_incidents` (+ LLM optional) | ranked `RootCauseHypothesis` list + `HypothesisEvaluation` |
| Remediation | `search_runbooks`, `generate_remediation_plan` | allowlisted `RemediationPlan` (pending approval) |
| Verification | `verify_recovery` | `VerificationResult`: recovered / partial / not_recovered / inconclusive |

## Hypothesis engine (`nexus/intelligence/causal_analysis.py`)
Each rule lists weighted *support* and *contradiction* clauses over evidence tags with a scope:
`self` (evidence about the component), `ref` (another service's error names the component), `caller`
(evidence on direct callers) or `host` (network source). A hypothesis is only created when at least one *required*
clause holds. Scoring adds each satisfied clause's weight once, subtracts contradictions, then applies causal
adjustments, all recorded as notes:

- **upstream bonus** — the component has failing dependents and no failing dependency;
- **symptom penalty (×0.6)** — the component's own dependency failed no later than it did;
- **temporal precedence (+0.5)** — earliest failure onset (explicitly labelled correlation, not proof);
- **history (+0.5)** — similar past incidents share the category.

Log lines that name a failing dependency count as evidence about that dependency, not about the caller that echoed
them. More specific causes contradict generic ones (CPU saturation contradicts "dependency timeout" for the same
service). Confidence is a qualitative label (high/medium/low/insufficient) from score, signal diversity and
contradictions — never a probability. A hypothesis becomes `verified` only after an approved action targeting it
restores the degraded signals.

## Bounded loops and budgets
`root_cause → widen → dispatch` repeats only while no hypothesis is medium/high, iterations < `NEXUS_MAX_INVESTIGATION_ITERATIONS`
and >30 s of deadline remain. Widening lengthens the baseline and brings all known services and the network agent
into scope (the incident window is never moved earlier). The tool budget, per-tool timeouts, investigation deadline
and LLM token budget all fail soft: the report states what could not be checked.

## Human in the loop
`approval` calls LangGraph `interrupt()` with the proposed actions. Resume values are filtered to known action IDs
and `approved|rejected`; anything else is ignored. Only admins can decide via the API. The investigation resumes on
the first approval or when everything is rejected; actions still undecided at that moment are marked `expired`
(never executed, no longer decidable), and the UI hides the approve/reject controls.

## LLM usage
- Triage: classification with a structured schema (`LlmTriage`); used only if deterministic triage found nothing.
- RCA review: `LlmReview` (critique, up to 3 extra hypotheses citing evidence IDs, injection flag). Unknown IDs are
  dropped and reported; hypotheses without valid support are discarded; accepted ones are `AI hypothesis`,
  `low` confidence, `needs_evidence`.
- All untrusted content is redacted and wrapped in nonce-delimited `<untrusted-data>` blocks with a system guard.

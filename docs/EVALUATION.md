# Evaluation

Nexus is evaluated in three ways. They answer different questions. The procedure is in [HOW_IT_WORKS.md](HOW_IT_WORKS.md).

| | Data | Question |
|---|---|---|
| [IoT-23](../reports/iot23.md) | public, Zeek logs of real malware | Does it notice infected devices from families it has not seen? F1 **0.967** on 12 held-out captures, a tie with a simple connection-count rule |
| [OpenRCA 2.0](../reports/openrca2.md) | public, 455 injected faults, authors' scorer | How often is the root cause right on cases Nexus has not seen? **66.5%** exact match on 296 held-out cases |
| Synthetic suite (below) | Nexus' own simulator, 80 scenarios | Did a change break something that used to work? |

```bash
nexus eval-iot23 --split dev                      # tuning happens here only
nexus eval-iot23 --split test --out out           # held out; do not tune on it
python scripts/iot23_report.py                    # tables behind reports/iot23.md

pip install -e ".[openrca2]"
nexus eval-openrca2 --split dev                   # tuning happens here only
nexus eval-openrca2 --split test --out out        # held out; do not tune on it
python scripts/openrca2_report.py                 # tables behind reports/openrca2.md
```

## Synthetic suite: what is measured
`nexus benchmark` (also `POST /api/v1/evaluations/run`, and the `evaluation.yml` workflow) runs every scenario
through three approaches on identical telemetry:

1. **direct_log** — direct log analysis: the most frequent error signature in the window decides category and
   component (with an LLM configured, the LLM reads the top 150 warning/error lines directly).
2. **rag** — retrieval-only: the root-cause category of the most similar historical incidents, component = service
   with most errors.
3. **nexus** — the full multi-signal agentic investigation, including approval (auto-approve of the first action in
   benchmark mode only) and post-action verification in the simulated environment.

| Tier | Scenarios | What makes it hard |
|---|---|---|
| standard | 60 | 14 fault categories (10 reliability, 5 network security… see `nexus/simulation/scenarios.py`), background noise, distractor deploys/flags/noisy errors |
| hard | 15 | weaker faults (intensity 0.35–0.5), distractor deploys *to symptom services*, and signal dropout: no traces, no target metrics, no target logs, or no change events |
| control | 5 | healthy systems with distractors only — measures false positives |

Each scenario has a scenario ID, injected telemetry, expected category, known root cause component, expected affected
services and expected resolution actions.

## Metrics
- **Root-cause top-1 / Recall@3 / MRR** — rank of (category, component) among non-rejected hypotheses.
- **Classification accuracy** — reported incident category.
- **Evidence precision** — share of the top hypothesis' supporting evidence (excluding historical) that concerns the
  true component or an expected affected service.
- **Unsupported causal attribution rate** — wrong top answer stated with medium/high confidence (for baselines, which
  have no confidence, any wrong top answer).
- **False-positive rate** — controls where a medium/high hypothesis was produced (baselines never abstain → 1.0).
- **Retrieval Recall@5** — a retrieved historical incident has the true category.
- **Completion rate, latency, tokens, cost, remediation verification success.**

## Latest results (2026-11-30T08:52:09.831695+00:00, deterministic, 80 scenarios)

| metric | direct_log | rag | nexus |
|---|---|---|---|
| root_cause_top1 | 0.533 | 0.48 | 1.0 |
| root_cause_recall_at_3 | 0.64 | 0.507 | 1.0 |
| mrr | 0.589 | 0.496 | 1.0 |
| classification_accuracy | 0.707 | 0.653 | 1.0 |
| evidence_precision | None | None | 1.0 |
| unsupported_causal_attribution_rate | 0.467 | 0.52 | 0.0 |
| false_positive_rate | 1.0 | 1.0 | 0.0 |
| retrieval_recall_at_5 | None | 0.787 | 0.973 |
| investigation_completion_rate | 1.0 | 1.0 | 1.0 |
| remediation_verification_success | None | None | 0.973 |
| latency_p50_s | 0.004 | 0.002 | 0.94 |
| latency_p95_s | 0.013 | 0.003 | 2.375 |
| tokens_per_investigation | 0 | 0 | 0 |
| cost_per_investigation_usd | 0.0 | 0.0 | 0 |

### standard

| metric | direct_log | rag | nexus |
|---|---|---|---|
| root_cause_top1 | 0.583 | 0.5 | 1.0 |
| root_cause_recall_at_3 | 0.667 | 0.533 | 1.0 |
| mrr | 0.628 | 0.52 | 1.0 |
| classification_accuracy | 0.717 | 0.667 | 1.0 |
| evidence_precision | None | None | 1.0 |
| unsupported_causal_attribution_rate | 0.417 | 0.5 | 0.0 |

### hard

| metric | direct_log | rag | nexus |
|---|---|---|---|
| root_cause_top1 | 0.333 | 0.4 | 1.0 |
| root_cause_recall_at_3 | 0.533 | 0.4 | 1.0 |
| mrr | 0.433 | 0.4 | 1.0 |
| classification_accuracy | 0.667 | 0.6 | 1.0 |
| evidence_precision | None | None | 1.0 |
| unsupported_causal_attribution_rate | 0.667 | 0.6 | 0.0 |

## How to read this
- The scenarios are produced by Nexus' own simulator and the hypothesis rules were written by the same author. Nexus
  scoring 1.0 here shows the pipeline is internally consistent and robust to the simulated distractors and signal
  dropout; it is **not** evidence of 100% accuracy on real incidents. Treat it as a regression suite.
- The baselines show why single-signal approaches fail on these scenarios: they blame the loudest service (often a
  downstream symptom) or the most similar past incident, and they never abstain on healthy systems.
- Remaining Nexus verification misses (see `reports/benchmark.md`) are honest outcomes: e.g. a crash scenario where
  restarting the crashed service left residual errors classified as *partial*.
- LLM-assisted runs are only produced when a provider key is configured (CI secret `NEXUS_ANTHROPIC_API_KEY`); no LLM
  numbers are reported until such a run exists. Semantic LLM evaluations (DeepEval/Ragas) are planned for that mode.

## Reproduce
```bash
nexus benchmark --out reports                      # all tiers, all approaches
nexus benchmark --tiers hard --approaches nexus    # a subset
```

## CIC-IDS2017 flow-level evaluation (real labelled traffic)
`nexus eval-cicids` measures the deterministic network analytics on the labelled CIC-IDS2017 flows. The dataset is
not redistributed; download the *GeneratedLabelledFlows* (TrafficLabelling) CSVs, which include the Source and
Destination IP columns, from https://www.unb.ca/cic/datasets/ids-2017.html (cite Sharafaldin et al., ICISSP 2018).

```bash
nexus eval-cicids data/cicids2017/*.csv --window-minutes 5 --out reports   # -> reports/cicids2017.{json,md}
nexus eval-cicids data/cicids2017/Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv --limit 200000
```

Method:
- Flows are bucketed into fixed windows and `analyze_network` runs per window, as during an investigation.
- A flow is predicted malicious when a finding in its window names its source IP (and destination, if the finding
  has one). Ground truth is the `Label` column (anything but `BENIGN`).
- Reported: precision, recall, F1, false-positive rate, accuracy, confusion matrix, flag rate per label and finding
  counts per detector, overall and per file (each CSV is one capture day).
- CICFlowMeter does not record TCP state, so `conn_state` is approximated (no backward packets → `S0`, reset with at
  most one reply → `REJ`, otherwise `SF`) and marked `conn_state_derived`.

Expected coverage: the scan heuristic targets `PortScan`; brute-force detection needs authentication outcomes, which
flow records lack, so `FTP-Patator`/`SSH-Patator` are not expected to be caught, and nothing targets DoS/DDoS floods,
web attacks or botnet C2. Per-label flag rates make that visible rather than averaging it away.
No CIC-IDS2017 numbers are published here yet: the dataset could not be downloaded in the build environment, so the
script has only been run on synthetic CIC-format fixtures (`tests/unit/test_cicids_eval.py`).

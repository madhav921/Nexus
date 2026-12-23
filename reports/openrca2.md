# Nexus on OpenRCA 2.0

**Nexus names the exact root cause (service and fault type) in 66.5% of 296 held-out cases (95% CI 61.0–71.7%), with no
LLM.** A baseline that blames the loudest service gets 14.5%. Nexus with its new call-path analysis switched off gets
21.6%. The correct service is named in 88.2% of cases.

These are injected faults in three open-source microservice systems, not production incidents, and Nexus' rules were
tuned on other cases from the same three systems. See [Limitations](#limitations).

## Reproduce

```bash
pip install -e ".[openrca2]" && nexus eval-openrca2 --split test --out out
```

It downloads the pinned dataset (2.9 GB for both splits), needs no API key, and took 20 minutes on a 4-core GitHub runner
with `--workers 4`. `python scripts/openrca2_report.py --compare out/openrca2_test.json` checks every answer and score
against the committed results. The [`openrca2`](../.github/workflows/openrca2.yml) workflow does both.

## Results

Held-out test split, 296 cases, run once on the frozen commit `73a6020`.

| | Loudest service | Nexus, call-path analysis off | Nexus |
|---|---|---|---|
| **Exact match** (service + fault type) | 14.5% | 21.6% | **66.5%** |
| 95% confidence interval | 11.0–19.0% | 17.3–26.7% | 61.0–71.7% |
| Correct service named | 48.0% | 68.2% | **88.2%** |
| F1 over (service, fault type) | 14.5% | 23.4% | **68.6%** |
| Path from root cause to an alarm is correct | 14.5% | 21.9% | **65.7%** |
| Propagation graph, node F1 / edge F1 | 68.5% / 43.8% | 73.9% / 60.5% | **85.0% / 75.6%** |
| Evidence SQL that runs and returns rows | 99.7% | 94.9% | 98.7% |
| Median time per case | 0.2 s | 4.5 s | 4.4 s |

Against the ablation, call-path analysis fixed 137 cases and broke 4.

| System | Cases | Exact match | Correct service |
|---|---|---|---|
| Hotel Reservation (Go, gRPC) | 96 | 85.4% | 96.9% |
| TrainTicket (Java, REST) | 179 | 61.5% | 87.7% |
| OpenTelemetry Demo (polyglot) | 21 | 23.8% | 52.4% |

The development split (159 cases) scores 72.3% exact match. The 6-point gap to the test split is the cost of tuning on it.

**For context, not as a ranking:** the [OpenRCA 2.0 paper](https://arxiv.org/abs/2606.27154) reports 20.7% exact match on
average over 11 LLM agents, and 29.4% for the best. Those agents saw no development cases, worked from raw tables, and ran
on an earlier 500-case version with different labels. Nexus' rules were written with 159 labelled cases at hand. The two
numbers answer different questions.

## Method

**Dataset.** [`anon-ops/ops-lite`](https://huggingface.co/datasets/anon-ops/ops-lite), revision `581eba39`: 455 recorded
fault injections, each with five minutes of normal and five minutes of faulty traces, metrics and logs. The full set is used,
with no sampling. It replaces `lincyaw/openrca2-v1-500`, which is no longer publicly accessible, and marks which injected
faults actually took effect.

**Licence.** The dataset card says Apache-2.0; the paper says CC BY-SA 4.0. No telemetry is redistributed here. The
result files contain case names, labels and Nexus' answers.

**No access to the answers.** The loader can open only the ten telemetry files of a case. `label.json`, `injection.json`,
`causal_graph.json`, `env.json` and the manifest raise an error. Case names often spell out the fault
(`hs1-search-delay-…`), so Nexus sees a hash instead. Tests cover this: deleting the answer files and renaming the case
does not change the diagnosis ([`tests/unit/test_openrca2.py`](../tests/unit/test_openrca2.py)).

**Split.** Before any case was inspected, cases were ordered per system by a salted hash of their name: 35% development, 65%
test. Tuning used development cases only. Exact match there went 52.2% → 66.0% → 72.3% → 72.3% over four full runs, then the
code was frozen and the test split was run once.

**Scoring.** `evaluate_v2` from the authors' `rcabench-platform` 0.4.46, unmodified. That version predates the dataset's
`label.json`, so two rules from the dataset card are applied around it: only faults marked `required` must be named, and
`optional` ones are not penalised. Without them, against every injected fault including those with no effect, exact match is
41.9% (baseline 8.1%, ablation 12.5%). The scorer's LLM-judged evidence score was not run because it needs a paid API.

**Baseline.** Blame the service with the largest error-rate increase, or the largest p95 latency increase if nothing errs. Its
fault type is the most common one for that symptom in the development split.

**What changed in Nexus.** Before, trace analysis saw failed spans and raw durations from the first 4,000 spans of a window.
It now covers the whole window and compares both ends of every call
([`call_analysis.py`](../nexus/intelligence/call_analysis.py)):

- time lost *between* two services points to the network or a proxy; time lost *inside* one points to that service
- a caller that records an error while the callee answered normally points to an altered response
- calls that never arrive point to a crashed callee or a blocked path
- each finding is weighed by its share of the total time or errors lost, so side effects do not outvote the cause

This is part of the engine and works on any OpenTelemetry traces. Only the last step, translating a diagnosis into the
benchmark's fault names, is specific to this benchmark.

## Where it fails

99 of 296 test cases are not exact matches. The five largest groups cover 87 of them.

**1. Right service, wrong network mechanism — 36 cases.** Corrupted packets are dropped and resent, so they look like packet
loss: all 17 corruption faults were missed, 10 of them reported as loss.
*Example* `ts0-ts-order-other-service-corrupt-wkdp68`: median database call 0.29 → 0.50 ms, p95 445 ms. Nexus answered
packet loss; the fault was corruption.

**2. A pod crashed and another service was blamed — 16 cases.** In half of them Nexus proposed the crash but ranked it below
another cause. In the other half it found no crash evidence.
*Example* `otel-demo3-payment-pod-kill-7sm7nz`: `payment` was killed. Nexus saw 4 of 7 calls from `checkout` fail without
arriving and blamed the path from `checkout`.

**3. Heap exhaustion reported as a pod failure — 13 cases.** The JVM runs out of memory and the container restarts. Nexus sees
the restart, not the reason.
*Example* `ts7-ts-basic-service-stress-2tntmq`: one restart of `ts-basic-service`, no memory evidence.

**4. Network fault, wrong service or no answer — 13 cases.** Mostly faults on rarely used paths, or a waiting caller that looks
slow itself.
*Example* `batch-01KQMCQNSYDKHR8QW5WHPQDTPX`: `checkout` was partitioned. Nexus blamed `frontend`, which was waiting for it.

**5. Two faults at once, only one named — 9 cases.** Nexus reports one initiating cause, except when several services are
down together.
*Example* `batch-01KQNVW1CKHX0QRAH6TN15A58M`: it found the crashed `geo` but not the memory stress on `reservation`.

## Limitations

- **Same systems in both splits.** The test cases are unseen, the three systems are not. This does not measure performance on a
  new system. OpenTelemetry Demo, the smallest group with 11 development cases, is also the weakest.
- **Injected faults only.** There are no bad deployments, configuration mistakes, traffic changes or human causes, and every
  case has a clear start and a clean five-minute baseline.
- **Tuned rules.** The rules were written knowing the benchmark's fault types.
- **Some fault types are never identified:** corruption, bandwidth limits, heap exhaustion and memory stress all score zero.
- **Case names in the result files** come from the dataset. They are used for scoring and never shown to Nexus.
- **No LLM was tested.** Whether one would improve on these results is unknown.

Full tables, including every fault type and the development split: `python scripts/openrca2_report.py`.

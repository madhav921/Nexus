# How Nexus works without an LLM

**NEXUS: Network Event eXamination and Understanding System.**

Nothing in the default setup calls a language model, and no model is trained. Findings come from counting, comparing and
rules that can be read in the source. An LLM is optional and only reviews what the rules produced.

## Procedure

| Step | What happens | Where |
|---|---|---|
| 1. Collect | Zeek turns packets into connection, DNS and HTTP logs. Suricata adds signature alerts. Services send traces, metrics and logs. | outside Nexus |
| 2. Normalise | Every record becomes one event format. A Community ID links Zeek and Suricata records of the same connection. | `nexus/ingestion/` |
| 3. Window | Pick the incident window and, for services, a normal period before it to compare with. | `nexus/agents/triage.py` |
| 4. Detect | Rules run on the events (next two tables). Each finding keeps the IDs of the records behind it. | `nexus/intelligence/` |
| 5. Weigh | Each possible cause has a list of evidence for it and against it, with weights. The scores rank the causes. | `causal_analysis.py` |
| 6. Report | Ranked causes with evidence, proposed fixes, a human approval step, and a check afterwards that the signals recovered. | `nexus/agents/`, `nexus/remediation/` |

LangGraph runs steps 3 to 6 as a fixed graph. Without an LLM, the "agents" in it are ordinary functions.

### Between a device and the network: `network_analysis.py`

| Finding | Rule |
|---|---|
| Port scan | half or more connections fail, and the source tries one port on 15+ hosts or 25+ ports on one host (DNS and NTP ignored) |
| C2 beaconing | 4+ connections to the same outside address and port that stay empty, or that carry the same few bytes each time |
| Traffic flood | 100+ connections to one address and port, 90% of them empty |
| DNS tunnelling | 30+ queries to one domain, over 80% unique, with long or random-looking names |
| Brute force | 15+ failed logins from one source; scored higher if one then succeeds |
| Lateral movement | one internal host opens admin sessions (SMB, RDP, SSH, WinRM) to 5+ internal hosts |
| IDS alert | a Suricata or Zeek signature matched |

### Between two services: `call_analysis.py`

A call is recorded at both ends. Comparing them says where the time or the error came from:

| Seen at the caller | Seen at the callee | Conclusion |
|---|---|---|
| slow | fast | time was lost **on the network** between them |
| slow | slow, its own work is slow | the callee is the problem |
| error | success | the reply was dropped or altered **on the way** |
| no answer | never arrived | the connection is broken or the callee is down |
| error | error, its own calls fine | the callee fails by itself |

## How each part was tested

Both tests follow the same steps, so the scores are not tuned to the answers:

1. Take a public dataset with known answers, and hide them from Nexus.
2. Split it with a fixed hash into development and held-out cases.
3. Write and adjust rules on the development cases only.
4. Commit the code, then run the held-out cases once.
5. Publish that score next to simple baselines, with the failures. Keep the raw results in git.
6. Re-run in GitHub Actions and compare every answer.

| | [IoT-23](../reports/iot23.md) | [OpenRCA 2.0](../reports/openrca2.md) |
|---|---|---|
| Tests | device traffic (`network_analysis.py`) | calls between services (`call_analysis.py`) and the ranking of causes |
| Data | Zeek logs of real malware and clean devices | recorded faults injected into three microservice systems |
| Held out | 12 captures, 6 unseen malware families | 296 cases |
| Result | F1 0.967, was 0.716; ties a simple connection-count rule | exact cause 66.5%, simple baseline 14.5% |
| Frozen commit | `1096eb9` | `73a6020` |
| Raw results | `reports/iot23_{dev,test}.json` | `reports/openrca2_{dev,test}.json` |

## What this approach cannot do

- It finds the patterns it has rules for. A new kind of attack without one is missed.
- It reads Zeek and Suricata output. It does not capture or decode packets itself.
- Thresholds are fixed numbers, so a busy but healthy device can trigger them.
- Scores are weights, not probabilities.

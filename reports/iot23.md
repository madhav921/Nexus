# Nexus on IoT-23: real malware traffic

**On six malware families it had never seen, Nexus flagged 96.7% of the 5-minute windows in which an infected device was
misbehaving (1,183 of 1,223), with 96.6% precision and no LLM.** Before this work the same analytics found 56.0%.

**It does not beat a simple rule at that.** Flagging any device that opens 20 or more connections in five minutes scores the
same: F1 0.966 against 0.967. An infected device in this dataset is nearly always a noisy one. What Nexus adds is a reason
with evidence: its "port scan" was right every time (682 of 682), but its "C2 beaconing" label was right only 287 of 814
times. See [What the results mean](#what-the-results-mean).

## Reproduce

```bash
pip install -e . && nexus eval-iot23 --split test --out out
python scripts/iot23_report.py --compare out/iot23_test.json
```

It streams the logs from the dataset authors' server, needs no API key, and is also the
[`iot23`](../.github/workflows/iot23.yml) workflow.

## Results

Held-out captures, run once on the frozen commit `1096eb9`. 12 captures, 1,200,046 connections, 2,314 device-windows.

| | Found | Missed | False alarms | Precision | Recall | F1 |
|---|---|---|---|---|---|---|
| **Nexus** | 1,183 | 40 | 42 | 96.6% | 96.7% | **0.967** |
| Nexus before this work | 685 | 538 | 5 | 99.3% | 56.0% | 0.716 |
| 20+ connections in 5 min | 1,180 | 43 | 40 | 96.7% | 96.5% | 0.966 |
| 50+ connections | 900 | 323 | 23 | 97.5% | 73.6% | 0.839 |
| 100+ connections | 691 | 532 | 20 | 97.2% | 56.5% | 0.715 |
| 300+ connections | 676 | 547 | 0 | 100.0% | 55.3% | 0.712 |

| Capture | Family or device | Malicious windows | 20+ connections | Nexus |
|---|---|---|---|---|
| Malware 1-1 | Hide and Seek | 466 of 836 | 458 found, 0 false | 456 found, 0 false |
| Malware 3-1 | Muhstik | 432 of 441 | 431 found, 0 false | 431 found, 0 false |
| Malware 8-1 | Hakai | 276 of 291 | 274 found, 0 false | 275 found, 0 false |
| Malware 39-1 | IRCBot | 18 of 21 | 13 found, 0 false | 13 found, 0 false |
| Malware 42-1 | Trojan | 2 of 103 | 1 found, 32 false | 1 found, 21 false |
| Malware 60-1 | Gafgyt | 29 of 258 | 3 found, 0 false | 7 found, 0 false |
| Honeypot 5-1 | Amazon Echo Dot, clean | 0 of 246 | 8 false | **21 false** |
| Honeypot 7-2 to 7-6 | Somfy door lock, clean | 0 of 118 | 0 false | 0 false |

How often Nexus gave the right *name* to a window:

| Finding | Windows with that label | Nexus used the name | Right |
|---|---|---|---|
| Port scan | 909 | 682 | 682 |
| C2 beaconing | 299 | 814 | 287 |
| Traffic flood | 24 | 2 | 2 |

Development captures (15, three million connections): Nexus F1 0.953, best simple rule 0.829, Nexus before 0.624. The
advantage over the simple rule seen there did not carry over to the held-out families.

## What the results mean

- **The gain is over the old Nexus, not over the simple rule.** The comparison with the 20-connection rule was fixed before
  the held-out run, and it is a tie.
- **"C2 beaconing" is over-used.** Of the 527 wrong uses, 485 are on windows that really are malicious: Muhstik and Hide and
  Seek retry each scan target several times, which looks like calling a dead control server. The other 42 are false alarms.
- **Clean devices can look like beacons.** All 21 false alarms on the Echo Dot are this finding. It is worse than the simple
  rule there (8), and the first thing to fix, on new data rather than on these captures.
- **Quiet floods are missed.** Gafgyt's windows hold one to three flood-labelled connections each. Nothing that counts
  connections can see those; packet or byte rates would be needed.

## Method

**Dataset.** [IoT-23](https://www.stratosphereips.org/datasets-iot23) v2 by Garcia, Parmisano and Erquiaga (Stratosphere
Laboratory, CTU Prague, [doi:10.5281/zenodo.4743746](https://doi.org/10.5281/zenodo.4743746)): traffic of Raspberry Pis
infected with real malware, and of three clean smart-home devices. The packets were turned into connection logs with Zeek by the
dataset authors, and labelled by them. Nexus reads those Zeek logs; it does not parse the packet captures itself. The page of
version 1 links a CC BY licence; the authors call version 2 a work in progress. No traffic is redistributed here.

**One capture is left out.** In v2, "benign" Honeypot-Capture-7-1 has the date, host address, size and duration of
Malware-Capture-7-1. It was excluded from its description, before anything was scored.

**Split by malware family.** A fixed hash puts whole families on one side. Development: Mirai (with Okiru, the same binary),
Hajime, Torii, Kenjiro, Philips Hue. Held out: Hide and Seek, Muhstik, Hakai, IRCBot, Trojan, Gafgyt, Echo Dot, Somfy lock.

**No access to the labels.** The two label columns are cut from every line before it reaches the parser. A unit test checks it.

**Unit.** One device in one 5-minute window. It counts as malicious when at least one of its connections is labelled malicious.

**Sampling.** Logs up to 48 MB are read whole. From larger ones, twelve evenly spaced 4 MB pieces are read. On the held-out side
that applies to captures 1-1, 39-1 and 60-1.

**What was changed on the development captures.** Two detectors were added (repeated empty connections to one outside address,
and floods), and the scan rule now counts hosts per port and skips DNS and NTP. No threshold was changed after the first run.

## Limitations

- Six malware families from one lab, all 2018 to 2019, on one kind of device. This is not evidence about other networks.
- Three families supply 96% of the malicious windows, so the overall score mostly describes them.
- Labels contain errors. On the development side, 16 of 17 false alarms are windows with thousands of scan-like connections
  labelled benign. They were counted against Nexus.
- Only connection logs were used, so the DNS, brute-force and IDS-alert detectors were not tested here.
- Encrypted or slow C2 (fewer than four calls in five minutes) is out of reach of these rules.

# PCAP to Detection

Detection content built from public packet captures, one case at a time. Every rule is run against the capture it came from, and the measured result is recorded next to it.

**Walkthroughs** [404secnotfound.github.io/PCAP-2-Detection](https://404secnotfound.github.io/PCAP-2-Detection/)

> Personal research by DJR (404SecurityNotFound). Views and rules are my own and do not represent my employer.

## Who this is for

- **Detection engineers** who want rules with a known, measured result against real traffic.
- **SOC analysts and threat hunters** who want to see how one intrusion looks at each stage, and what to search for.
- **Anyone working through the malware-traffic-analysis.net exercises** who wants a worked answer to check against.

## Credit

Every case in this series starts from the work of **Brad Duncan**, who publishes free traffic analysis exercises, packet captures and notes at [malware-traffic-analysis.net](https://www.malware-traffic-analysis.net/). The captures, the scenarios and the exercise notes are his. This repository only adds analysis and detection content on top. If you find this useful, read the original exercises and support his site.

Captures are never redistributed here. Each case links back to the original exercise page.

## Cases

| Date | Case | ATT&CK techniques | Detections | Status |
|---|---|---|---|---|
| 2026-11-16 | [Unidentified ClickFix pushes NetSupport RAT](cases/2026-11-16-clickfix-netsupport/) | 11 | KQL, SIEM spec | Suricata, YARA, Sigma and the walkthrough to follow |

## What each case contains

| Path | What you get |
|---|---|
| `README.md` | Summary, headline timings, techniques and links |
| `analysis/` | Timeline, stage-by-stage breakdown and the static decode, with an evidence label on every claim |
| `iocs/` | Indicators as CSV, a STIX 2.1 bundle and a hash list |
| `attack-layer.json` | ATT&CK Navigator layer scored by detection coverage |
| `detections/` | Suricata, YARA, Sigma, KQL and a vendor-neutral SIEM spec |
| `tests/` | Expected alert counts and an offline test runner |
| `media/` | Screenshots from the analysis |

## Using a case

**Read the attack.** Start with the case README, then `analysis/stages.md`. Each stage ends with the detection opportunity it creates.

**Load the indicators.** Import `iocs/iocs.stix.json` into a threat intelligence platform, or use `iocs/iocs.csv` directly. The `value_raw` column in the CSV and the patterns in the STIX bundle hold live indicators. Do not click them.

**View the coverage.** Open [ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/), choose "Open Existing Layer", then upload `attack-layer.json`.

**Run the tests.** Download the capture from the original exercise page into a folder outside this repository. You need `suricata`, `yara` and `python3` installed.

```bash
cases/2026-11-16-clickfix-netsupport/tests/run_tests.sh --pcap /path/outside/repo/capture.pcap
```

Add `--mp4 /path/to/0909.mp4` to test the YARA rules too. Export the file from the capture's HTTP objects first. The runner prints PASS, FAIL or SKIP for each check and exits non-zero on any failure. It refuses inputs stored inside the repository.

## Method

1. Start from a published capture and the exercise notes.
2. Rebuild the timeline from the capture with tshark.
3. Decode every stage statically. Nothing is executed, detonated or replayed against a live host.
4. Write detections for each stage (Suricata, YARA, Sigma, KQL and SIEM logic).
5. Run the network and file rules against the capture and the extracted carrier, then record the measured results in `tests/expected-alerts.json`.

## Evidence labels

Every factual claim in an analysis file carries one of four labels, so you can tell what was observed from what was reasoned.

| Label | Meaning |
|---|---|
| `[PCAP]` | Seen directly in the packet capture |
| `[Decoded]` | Recovered by static decoding of content carried in the capture |
| `[Notes]` | Stated in the exercise author's notes on malware-traffic-analysis.net |
| `[Inference]` | My reasoning from the evidence, not directly observed |

## Validation

GitHub Actions checks every push and pull request.

- Sigma rules pass `sigma check` and convert to Splunk, Elasticsearch and Microsoft Defender queries.
- YARA rules compile.
- Suricata rules load with `suricata -T`.
- STIX bundles pass the STIX 2.1 validator and rebuild identically from `iocs.csv`.
- ATT&CK layers and expected-alert files have the required fields.
- No captures, archives, executables, libraries or video files are committed, and no Markdown contains em dashes.

CI does not replay captures. Measured alert counts come from running `tests/run_tests.sh` locally.

## Repository layout

```
cases/<date>-<slug>/     analysis, IOCs, detections, tests and media for one case
docs/                    GitHub Pages site with the walkthroughs
tools/                   tshark extraction, static decoders and the STIX builder
.github/workflows/       CI that validates every rule and data file
```

## Safe handling

- Download captures only from the original source. This repository never hosts them.
- Analyse captures and any extracted content inside an isolated virtual machine with no route to production networks.
- Decoded output from the tools in `tools/` is malicious source code. Read it, never run it.
- `.gitignore` and CI both block captures, archives, executables, libraries and video carriers from being committed.

## Contributing

Corrections and new cases are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md) for the case layout, rule naming, sid range and the tests a case needs before it is merged. To report an error in a rule or an analysis file, open an issue.

## Licence

Detection content under `cases/*/detections/` is released under the [Detection Rule License 1.1](LICENSE-DRL). Write-ups, data files and media are released under [CC BY 4.0](LICENSE-CC-BY). See [LICENSE](LICENSE) for the details.

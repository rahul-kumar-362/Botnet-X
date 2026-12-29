# Botnet-X | Phase 0 audit and submission plan

**30 December 2026 (IST) · Baseline [v0.11.0](https://github.com/rahul-kumar-362/Botnet-X/tree/cb13dd51c02935d8cc21d32d09d373fa77dcc14c) · Phase 1 pending approval**

The project aims to detect botnet activity across multiple devices, recognise when a flow is unfamiliar, explain decisions and recommend a proportionate response. The two contributions to demonstrate are class-conditional conformal gating and cost-aware response. Keep authentication, trusted host checks and simulated containment. BotShield is a read-only reference.

## What works and what is missing

| Area | Evidence | Gap to close |
| --- | --- | --- |
| Detection | [Model](../core/model.py) implements XGBoost, Mondrian prediction sets, 5-NN/GMM novelty checks and native TreeSHAP. [Engine](../core/engine.py) combines rules, behaviour, EWMA host risk and four cost-based recommendations. | [Feature replay](../core/detector.py) calls the engine. Live/Scapy observations use capture rules and optional shadow scores. That path does not use the AI decision to update risk and recommend an action. |
| Proposed AI patch | Dry-run patch check succeeded on the baseline. Only the proposed change was inspected. | Fixed score floors do not integrate cost or risk. Its mock tests use pytest, which the current unittest CI does not install or discover as functions. Align the gated class and explanation target when a singleton differs from the probability leader. Keep unfamiliar and ambiguous cases in review and preserve independent rule alerts. |
| Network | The local console, incident reviews, authenticated ingestion, PCAP/Zeek imports and IPv4 TCP/UDP monitoring are implemented. | The selected adapter limits visibility. No evidence yet demonstrates both clients are visible. The [existing simulated response](operations.md) has sensor-specific restrictions. A visible client must not imply enforcement support. |
| Data | A saved revised CIC archive has five daily CSVs with 91 fields each, including timestamps and endpoints. Its SHA-256 matches [the pinned source](../lab07/archive.json). All three packaged v0.7 arrays match their saved validation hashes. | v0.6 has 259,616 rows with 34 features. v0.7 has 1,000,000 real rows with 23 features and 300,000 synthetic fit variants. Separate kits cannot establish a fair comparison. Preserve row IDs and split groups from the revised source. Exclude identifiers from model inputs and synthetic data from calibration and evaluation. |
| Research evidence | Prior Botnet-X studies found 442 real Bot fit rows, 70 of 73 unseen web brute-force rows assigned benign by the v0.7 guard and 8 of 4,513 positive distinct UDP examples found in v0.9. | [v0.11](v11.md) reported rule findings on 285,970/310,074 positive and 43,610/47,859 negative TCP rows, and 0/24 positive UDP rows. Shared host context limits interpretation. None establishes live accuracy or a benefit from augmentation. |

## Checks and scope

The original source comparison found 176 of 183 GitHub blobs identical, including the tested code. Three workflow files and history documentation were absent locally. README, development guide and gitignore differed. The baseline GitHub checks succeeded. The earlier frontend build passed. No changes to the detector, model or application were made during this audit.

On 30 Dec the packaged v0.11.0 source was compared with the saved source snapshot across 104 Python files, including every test module. The full Linux rerun included the packaged kit, model checks and a disposable PostgreSQL 16.2 database. Output was `Ran 150 tests in 15.883s` and `OK (skipped=2)`. **148 passed, zero failed.** Windows socket attribution and collector locking require Windows. This supersedes the initial run with seven skips. Test duration measures the suite only.

Local v0.7 data kit SHA-256 `5e8e3521b8467dec4ebb4f82f02766a9a2e43979f517a5196abc80c56b6d4e5d` and v0.6 NPZ `741f74ce222c1ee6679ad5317688a76bdcf52f73fb7bd158f02758a405849651`.

Use Python 3.12 with the pinned dependencies. To reproduce the database checks, point `BX_TEST_DATABASE_URL` at a blank disposable PostgreSQL database. Run from the project root. A source-only checkout skips the two tests requiring packaged study files.

```sh
python -m unittest discover -s tests -v
npm --prefix web run build
git apply --check /path/to/botnetx-ai-alerts.patch
```

The last command requires the separately supplied patch. It checks applicability only. The [bounded PCAP reader](../training/pcap.py) loads the live collector code, and the [native audit](../lab11/native.py) runs capture rules without AI. Agreement between those wrappers alone would not prove that the original training extractor matches the live collector.

## Submission deadline · 8 January 2027 (IST)

The target is a runnable, reproducible multi-device IDS demonstration with measured limitations. Each phase requires approval before the next starts. These are targets, and any unmet criterion stays open. Training, evaluation and replay stay offline. Only consenting devices generate ordinary traffic for the visibility check.

| Date (IST) | Phase and evidence required |
| --- | --- |
| 30 Dec | 0 · Audit the software and data, choose compact PCAP candidates, agree on the visibility check and prioritise the deadline. |
| 31 Dec–1 Jan | 1 · One seeded CPU command on common real rows with data hashes, config, split manifest and timing. Compare 34 features with the 23-feature candidates. Record Bot precision/recall, unfamiliar misses and benign review burden. Select on development data only. Confirm on a second machine or independent runtime before closing this phase. |
| 2 Jan | 2 · Integrate the reviewed patch with risk, explanations, simulated costs and explicit review for uncertainty. Require one end-to-end test with a real model and preserve rules if scoring fails. |
| 3 Jan | 3 · Agree on feature tolerances before measurement. Compare the same development capture using independent extraction paths and check the two clients separately. Keep unverified scoring in shadow. |
| 4–5 Jan | 4 · Freeze models, thresholds and split groups before the final source. Measure per-class performance, leave-one-family-out behaviour, false alerts per hour and ablations. Compare wrong blocks, misses and sensitivity to the cost matrix against log-only and always-block. Generate tables and plots from saved results. Record latency, throughput and memory on the laptop. |
| 6 Jan | 5 · A teammate runs the five-minute offline demo three times. Include replay labels, known and unfamiliar decisions, SHAP, changing host risk, different simulated actions by host criticality, undo, reset and a recorded backup. |
| 7 Jan | 6 · Reconcile results with the report, diagrams, verified citations, user guide, slides, poster and viva sheet. Have each teammate explain the whole path. |
| 8 Jan | Submission · Rerun installation, tests and the demo from a clean copy. Check the Windows-only cases, package the verified revision and record remaining gaps. Keep keys and private captures out of the package. |

**If a check fails, narrow the claim.** If live feature agreement or phone visibility fails, present verified labelled offline replay and keep unverified scoring in shadow. If independent labels are missing, state that live accuracy is unknown. Do not use an offline score as a production guarantee. Design for an 8 GB CPU-only setup with bounded reads, sequential model runs and no dependency on large PCAP archives. Keep raw data and host identifiers outside GitHub.

## Public capture candidates

The following [IoT-23](https://www.stratosphereips.org/datasets-iot23) scenarios already appear in [the project's study manifest](../lab07/flow_sources.json). Use only for development. The publisher metadata lists time-ordered classic Ethernet PCAPs. These are publisher checksums for uncompressed files. Local PCAP bytes have not yet been downloaded or verified.

| Scenario | Files and approximate size | Published SHA-256 |
| --- | --- | --- |
| 4-1, benign device | [PCAP archive](https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset/IndividualScenarios/CTU-Honeypot-Capture-4-1/2018-10-25-14-06-32-192.168.1.132.pcap.xz) · [Labels](https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset/IndividualScenarios/CTU-Honeypot-Capture-4-1/bro/conn.log.labeled) · [4.6 MB after extraction](https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset/IndividualScenarios/CTU-Honeypot-Capture-4-1/2018-10-25-14-06-32-192.168.1.132.capinfos) | `f770897e6cc3fa45857aee25ef7d3ab39dba39127b5bb813e0e0d48d3b905347` |
| 34-1, Mirai scenario | [PCAP](https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset/IndividualScenarios/CTU-IoT-Malware-Capture-34-1/2018-12-21-15-50-14-192.168.1.195.pcap) · [Labels](https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset/IndividualScenarios/CTU-IoT-Malware-Capture-34-1/bro/conn.log.labeled) · [126 MB](https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset/IndividualScenarios/CTU-IoT-Malware-Capture-34-1/2018-12-21-15-50-14-192.168.1.195.capinfos) | `92ec7e2f6658ee4b007d0b816986c46cc0338bc5e2bec6ceaaca566c695e4699` |

Use offline file reads only. Match labels by direction, endpoints, ports, protocol and time. Count unmatched or mixed windows separately. Use `unknown` for a mixed file in the file-level validator. Never transmit captured packets or execute payloads. [CTU-IDSEVAL-6](https://doi.org/10.5281/zenodo.21027042) is a candidate final source. Only catalogue metadata was consulted. Check provenance against previous CTU captures, file hashes and label compatibility before designating it independent. Reject any overlap. Keep its records sealed until the evaluation protocol is frozen.

## Two-client visibility check

Use a [Windows Mobile Hotspot](https://support.microsoft.com/en-us/windows/experience/connectivity-networking/use-your-windows-device-as-a-mobile-hotspot) if available. Connect two consenting phones. Select the client-facing IPv4 adapter if Npcap exposes it. Keep the API on loopback. Have each phone open an ordinary webpage separately and record the time. Require a distinct private source address and a corresponding outbound flow with a reply for each phone in its own interval. Report the number observed out of two. A shared translated address, discovery broadcast or laptop-only flow is insufficient. Record laptop activity separately if it uses another interface. If this fails, use an authorised gateway capture or labelled offline multi-host replay and report the visibility limit. A pass applies only to the tested clients and intervals.

## Viva

1. **Why is a passing software suite insufficient?** It checks programmed behaviour. Measuring missed threats and false alerts requires independently labelled traffic.
2. **Why can the model abstain?** Per-class calibration can admit no class or multiple classes. Unusual observations can also fail the novelty check. Those cases require review.
3. **Why use expected costs?** Missing an attack and disrupting a critical service have different costs. Compare all four simulated actions, explain the assumptions and retain analyst control.

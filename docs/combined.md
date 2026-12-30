# Botnet-X · Phase 1 combined baseline

**31 December 2026 · Offline research · 8 January 2027 submission**

**Recommendation** — Carry B, the combined real model, into offline integration tests only. The predeclared rule chose B before test scoring. All three have material misses. Keep live scoring in shadow mode, retain authentication and host checks, and leave containment simulated.

[Per-class results, unknown families, source checks and inventory](combined-tables.md) · [Machine-readable evidence](combined-evidence.json) · [Earlier feature comparison](phase-1.md)

## Reproduce

Use the `research/phase-1-combined` branch in a clean Python 3.12 environment. Install once with `python -m pip install -r requirements.txt scipy==1.17.0 threadpoolctl==3.6.0`. From the repository root, one command fetches the public summary samples, checks hashes, rebuilds the data, trains and reloads all three models and verifies the recorded results.

```sh
python -m training.combined --compare docs/combined-evidence.json
```

Each run needs a fresh output path. The default is `research-runs/combined`. For a repeat, append `--out research-runs/combined-r2`. To reuse local inputs append `--sources PATH_TO_37_FILES` and either `--archive PATH_TO_REVISED_ZIP` or `--prepared PATH_TO_PRIOR_PHASE1_DATA`. The prepared option expects the earlier verified `real.npz`, `columns34.npz` and `synthetic.npz`. The local option reports all missing paths before training. Do not substitute another release with a different digest.

The download uses [the revised archive](../lab07/archive.json) and [37 manifest entries](../lab07/flow_sources.json) including file prefixes. Exclude `cic23.csv` from this experiment. CICIoT2023 aggregates windows with a different schema. The input checks cover all 13 CTU-13 summaries, 20 IoT-23 malware scenario summaries, three IoT-23 benign capture summaries and one ToN-IoT CSV. All required files were available for the measured run. [Source attribution and terms](../lab07/SOURCES.md).

**Untouched final source** — The entire [UNSW BoT-IoT dataset](https://research.unsw.edu.au/projects/bot-iot-dataset) is reserved. Only the catalogue description was consulted. No file from this dataset was fetched, inspected, calibrated on, scored, or used for selection. Freeze the mapping and decision rules before opening it. If its schema proves incompatible, document that without inventing fields. Previous studies already used CTU-13, IoT-23, ToN-IoT and CIC. They cannot serve as independent final sources.

## Field crosswalk

| Model field | Revised CIC | CTU-13 | IoT-23 | ToN-IoT |
|---|---|---|---|---|
| Transport | Protocol | Proto | proto | proto |
| Destination port | Dst Port | Dport | id.resp_p | dst_port |
| Seconds | Flow Duration divided by 1,000,000 | Dur | duration | duration |
| Total packets | Total Fwd Packet + Total Bwd packets | TotPkts | orig_pkts + resp_pkts | src_pkts + dst_pkts |

Only TCP and UDP enter. Transport and port have compatible representations, assuming direction is correct. Duration and packet totals are comparable summaries, with no guarantee of identical flow expiry, retransmission handling or direction. Recorded durations below one millisecond follow the existing one millisecond floor. Missing timing is excluded even for a single packet. Timings, bytes, standard deviations, TCP flags and initial windows absent from a source are never filled. Only the four fields above reach the model. No address, capture ID, label, timestamp or source ID is a predictor.

- Revised CIC retains the existing eight known labels and eight withheld families. The full archive had 2,099,976 rows. The earlier lab07 filtering, conflict removal, deduplication and sampling yielded one million. The inventory starts with that sample for the matched CIC counts and lists raw archive labels separately.
- CTU-13 contributes explicit From-Normal and From-Botnet with forward or bidirectional markers. From-Botnet is a proxy tied to a labelled originator. It cannot prove that every individual flow is malicious. Background, uncertain directions and reverse-only labels are excluded.
- IoT-23 contributes explicit benign and DDoS. Missing duration or packet counts and recorded missed bytes disqualify a row. Generic malicious, command-and-control and horizontal scan labels are not silently relabelled as Bot or PortScan.
- ToN-IoT contributes normal and ddos after the existing label consistency check. Rows with missed bytes are excluded. Other families do not enter. Narrow label mapping reduces coverage but avoids conflating different attack objectives.

## Protocol

All arms reuse the core CPU XGBoost model, class-conditional split conformal thresholds and the 5-neighbour plus Gaussian mixture novelty check. Settings are fixed at 220 rounds, depth 6, learning rate 0.1, model seed 42, conformal alpha 0.03 and novelty alpha 0.01. Sampling uses seed 701. The training variants use seed 707.

| Arm | Real fit | Synthetic fit | Calibration | Development | Identical test |
|---|---:|---:|---:|---:|---:|
| A · Revised CIC | 390,448 | 0 | 89,756 | 48,884 | 204,028 |
| B · Combined real | 439,068 | 0 | 99,747 | 48,884 | 204,028 |
| C · Combined + synthetic | 439,068 | 212,785 | 99,747 | 48,884 | 204,028 |

CIC reuses [the earlier chronological split](phase-1.md) within day and class. Monday, the later known rows and all eight withheld families enter evaluation. External rows are grouped by the hash of the same float32 inputs used by the classifier. Remainders modulo 100 assign groups to fit (0–64), calibration (65–79), development (80–89) or evaluation (90–99). This split does not isolate hosts or entire external scenarios. The common eligibility screen uses all sources to prevent identical inputs crossing partitions. When a group spans boundaries we keep only its latest partition by priority, with test highest. A fits and calibrates on CIC alone. B and C share calibration. A versus B therefore also measures a calibration population change.

The overlap check dropped 319,848 earlier observations. Repeated and conflicting observations within a partition are retained, so these are row-weighted results. The test contains 129,453 distinct four-field inputs. Only 97 real PortScan rows remained in training and 18 in development versus 9,425 in evaluation. Only three IoT-23 DDoS rows survived into evaluation. Low information and highly uneven support limit generalisation.

C reuses the earlier CIC time-scaled variants only for retained training parents. It samples half the eligible external training rows with multiple packets and duration above 1 ms and rescales duration by a log-uniform factor between 0.8 and 1.25. It drops invalid durations, projected matches to any real input and duplicate variants. The script checks each parent, label, source, port, protocol and packet count. Variants inherit labels and do not count as independent evidence.

Selection maximizes development gated macro F1 on the eight known classes. Ties prefer lower benign false positive rate, then A, B, C order. Selection is written before any test decision. Abstention counts as a missed known class. Unknown recall requires an explicit unfamiliar decision, excluding ambiguous decisions and wrong attack guesses. All 30,000 withheld examples come from revised CIC. Infiltration port scans supply 24,670 of them. The family-weighted metric exposes that imbalance.

## Interpretation

B achieved 77.58% development F1 and 63.91% evaluation F1. A performed slightly better on evaluation F1 and substantially better on unknown recall. Changing the frozen choice after seeing that result would contaminate evaluation. B recovered 79 of 107 CTU-13 Bot proxies while A recovered zero. B also made 337 false Bot predictions across all labels, including 41 on withheld attacks. Its Bot precision across all rows was 31.08%.

B called 17,423 withheld attacks benign. C reduced this to 9,677, with more benign reviews (19,440 versus 12,244). Neither B nor C marked a single web brute-force, XSS or SQL injection example unfamiliar. This is insufficient evidence for deployment. The previous 23-feature score uses a different cohort and cannot be compared directly. No live accuracy, network coverage or false alerts per hour was inferred.

## Verification and artifacts

The [independent GitHub Actions run](https://github.com/rahul-kumar-362/Botnet-X/actions/runs/52855741968/job/163624412205) rebuilt the public inputs on Ubuntu at [3080924](https://github.com/rahul-kumar-362/Botnet-X/commit/30809248970367731e6df8c0062011acbabc088f). It ran the one-command comparison in 500.74 seconds including downloads. The log ended with the following line.

```text
MATCH: data inventory, common splits, choice, decisions and metrics
```

The separately delivered research ZIP passed extraction and hash checks. The three reloaded models reproduced the 204,028 evaluation decisions each, for 612,084 matching predictions in total. The reference JSON and the table generator can be used without the model archive.

The prepared-data run and a fresh rebuild from the original ZIP returned identical inventories, splits, ordered decisions and metrics. The clean rebuild took 202.32 s on the Linux workspace with local files. The full suite included the earlier model fixtures, the lab07 kit and a disposable PostgreSQL instance. It reported 167 tests in 11.966 s, 165 passed, two Windows skips (socket attribution and collector locking), zero failures. A fresh checkout may skip additional tests without the optional service and fixtures.

```sh
python -m unittest discover -s tests -v
python -m training.combined_report research-runs/combined/evidence.json research-runs/combined/tables.md
```

The output includes separate `cic`, `pooled` and `augmented` model folders, checked manifests, source and code digests in `config.json`, numeric partitions and decisions, count tables, a frozen selection, aggregate evidence and file hashes. The research-only `flows4` format leaves the live registry unchanged. No raw flows or model files are committed.

## Viva

1. **Why only four measurements?** They were recorded across the four sources. Missing TCP flags or byte statistics cannot be recovered reliably.
2. **Why did the number of rows fall?** A projection can make different flows identical. Keeping the same input in training and evaluation would overstate performance.
3. **Why keep the weaker result visible?** The development rule froze the choice before evaluation. A poor result tells us which risks remain, especially on withheld families.

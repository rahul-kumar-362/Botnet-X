# Botnet-X · Phase 1 offline baseline

**31 December 2026 · AI-driven anti-botnet IDS and risk-adaptive response**

Select **real23** for the next integration test. It had the highest development macro F1 after the model was allowed to withhold uncertain predictions. It uses 23 measurements and no synthetic training rows. The small lead does not establish superiority. No active model, live policy, authentication, host checks or response actions changed.

**Main limitation.** The selected candidate accepted every one of the 73 withheld web brute-force flows as benign. It identified all 73 known Bot evaluation rows, from a different class. Neither result measures accuracy on a new network. An unfamiliar prediction means review. It cannot establish an infection or justify blocking.

## Run from the repository root

Use this research branch in a clean checkout with a Python 3.12 virtual environment. Install dependencies once.

```sh
python -m pip install -r requirements.txt scipy==1.17.0 threadpoolctl==3.6.0
```

One command downloads the pinned public archive, checks the SHA-256 digest, prepares the data, trains three classifiers and the guard, checks saved models, scores all four candidates and verifies the [reference results](phase-1-evidence.json).

```sh
python -m training.baseline --compare docs/phase-1-evidence.json
```

For an offline run after installing dependencies, supply the publisher's ZIP. Change the path for your machine. Every run requires a new output folder.

```sh
python -m training.baseline --archive "CICIDS2017_improved.zip" --out research-runs/rerun --compare docs/phase-1-evidence.json
```

Use the [revised CIC-IDS-2017 summaries](../lab07/SOURCES.md) specified in [archive.json](../lab07/archive.json). The original eight CSVs and packet captures are different inputs. Use the local archive option if network access is restricted. The default output is `research-runs/phase1`. A successful comparison prints `MATCH` and exits with code 0. A mismatch stops the check. Preserve both runs and compare their configurations before drawing conclusions.

- `config.json` records source and code hashes, versions, seeds, configuration and the selection rule.
- `data/` contains numeric arrays and source audits. `split.npz` records source day, row, group, label and partition. `partitions.json` contains counts by class.
- `core34/`, `real23/` and `augmented23/` each contain a native XGBoost classifier, calibration arrays and a checked manifest. The guard combines both 23-feature models with `support.npz`.
- `selection.json` is written before scoring later rows. `metrics.json` gives all scores. `evidence.json` adds the split digest. Verification compares this digest, the selected name, all reported metrics and 16 ordered decision digests across four candidates and four partitions. It does not require identical elapsed times or identical serialization across platforms.
- `fit-seconds.json`, `runtime.json` and `sha256.json` record elapsed times and file hashes. Keep generated data and models outside Git. The optional offline model ZIP contains the predictors and run summaries only. Never install these research models over a live workspace.

## Fair comparison

All four candidates use the same revised source and record IDs. Of 2,099,976 source rows, 2,085,856 passed initial filters. Dropping 25,648 rows with conflicting labels and 269,865 repeats on the shared 21-feature projection left 1,790,343 distinct inputs. A seeded sample retained 1,000,000. These are sampled flow summaries, not a representative stream.

| Partition | Real rows | Purpose |
|---|---:|---|
| Fit | 600,000 | Train on eight known labels, including 442 Bot examples |
| Calibration | 135,000 | Set thresholds, including 147 Bot examples |
| Development | 67,502 | Choose one candidate, including 74 Bot examples |
| Later known evaluation | 67,498 | Score the frozen choice, including 73 Bot and 37,700 benign |
| Monday | 100,000 | Separate benign review check |
| Withheld families | 30,000 | Check eight attack labels excluded from fit and calibration |

The lab07 builder uses start-time quantiles within each day and known class (60%, 80%) before deduplication and sampling. The earlier portion of the retained known evaluation rows through the lower median timestamp for each day and class goes to development. Later timestamps go to evaluation. This keeps ties together. Days and hosts may overlap across partitions. Earlier research already examined this source, so reserve an independent source for the final study.

The 34-feature model is a fresh fit of the core pipeline. It shares all 23 normalized measurements with real23 and adds five standard deviations and six TCP flag counts. Row identifiers, timestamps and addresses never enter the classifier. All models use XGBoost on CPU with 220 rounds, depth 6, learning rate 0.1 and seed 42. They use class-conditional conformal thresholds at alpha 0.03 and a 5-neighbour and Gaussian mixture novelty check at 0.01. These parameters are not live error guarantees.

Sampling uses seed 701. Only augmented23 adds 300,000 time-scaled variants from distinct training parents, using seed 707. Parent membership and projected overlap are checked. No synthetic rows enter calibration or evaluation. The guard retains real23 attack decisions but can withhold a benign decision for incomplete evidence, disagreement or low Extra Trees support. The summary files lack live TCP state, so the guard uses the available packet and byte counts and an unknown state, as in lab07.

The rule fixed before scoring selects the first candidate within 0.5 percentage points of the best development gated macro F1, in the order real23, core34, augmented23, guard23. The order favours single models trained on real examples and then fewer required measurements. No thresholds were changed using the later rows.

## Measurements

Macro F1 gives equal weight to the eight known classes. A withheld or ambiguous decision counts as a miss for the true class. The raw classifier must always choose a class. The table counts Monday review requests separately from attacks called benign.

| Candidate | Dev gated F1 | Later raw accuracy | Later gated F1 | Monday reviews / 100,000 | Withheld attacks called benign / 30,000 |
|---|---:|---:|---:|---:|---:|
| core34 | 98.151% | 99.884% | 97.830% | 4,025 | 377 |
| **real23** | **98.476%** | 99.884% | **98.014%** | 3,877 | 496 |
| augmented23 | 98.456% | 99.886% | 97.739% | 4,068 | 511 |
| guard23 | 98.399% | 99.884% | 97.936% | 5,048 | 449 |

All four made 73 Bot predictions on the later known rows and all 73 were correct. Development was harder for Bot. The selected model identified 72 of 74. The extra measurements in core34 reduced withheld attacks called benign by 119 relative to real23, at the cost of 148 more Monday reviews. Keep core34 as a comparator. The synthetic arm did not improve gated F1 here.

On the later known benign rows, real23 withheld 1,110 of 37,700 (2.94%) and assigned zero attack classes. On withheld attacks it marked 25,719 unfamiliar (85.73%), assigned 3,785 a known attack class and called 496 benign (1.65%). The 496 include 419 infiltration port scans, 4 infiltration rows and 73 web brute-force rows. Infiltration port scans accounted for 24,670 of all 30,000 withheld rows. This imbalance hides the failure on web brute force. A known attack guess on a withheld family cannot establish the correct family.

## Reproduction record

The [independent Ubuntu job](https://github.com/rahul-kumar-362/Botnet-X/actions/runs/52828857924/job/163533147629) checked out [ee6a9ca](https://github.com/rahul-kumar-362/Botnet-X/commit/ee6a9ca0853c16aeb41e7b46ec2ddbedf0add7a2), fetched the publisher's archive and finished successfully. A fresh local rebuild used a verified copy of the same archive. Both printed the following result.

```text
MATCH: split, model choice, decision hashes and all reported metrics
```

The local Linux rebuild spent 40.16 seconds preparing the data, 229.06 fitting and checking the models and 77.21 scoring. The GitHub runner reported 25.12, 112.93 and 38.91 seconds respectively. These phase timers exclude installation and download. They do not estimate latency or throughput on a Windows laptop.

The split digest is `4dfd59f456d2041d37efa695ed49c112ef4534aa65fbedbac81ce0c45f1ec672`. The fresh local run matched the original training arrays, classifier files, gates and guard support byte for byte. The separately delivered offline archive passed extraction, checksum and prediction checks on 256 development records for each candidate. It excludes the raw source, training tables and live observations.

## Checks and boundaries

```sh
python -m unittest discover -s tests -p "test_paired.py" -v
python -m unittest discover -s tests -p "test_baseline.py" -v
python -m unittest discover -s tests -v
```

The first two commands run eight new tests without downloading data. The full Linux suite included the existing lab07 kit, local model fixtures and a disposable PostgreSQL database. It ran 158 tests in 8.949 seconds, with 156 passes, zero failures and two Windows-only skips for socket attribution and collector locking. A fresh checkout can skip additional fixture or database tests. The [reproduction workflow](../.github/workflows/phase-1.yml) runs the eight focused tests and the full offline experiment.

A laptop can only monitor traffic that reaches its capture interface. Neither a two-phone visibility test nor a college lab deployment has been demonstrated here. Keep the current live rules and shadow scoring until the end-to-end and feature agreement tests pass. Leave containment simulated.

## Viva

1. **Why use the same records?** Different traffic mixes could explain a score gap. Holding the rows fixed makes the feature comparison interpretable.
2. **Why count abstention as a miss?** An analyst still needs to resolve that observation. Giving credit to the hidden prediction would exaggerate automated performance.
3. **Why keep a web failure beside a high score?** Known-class accuracy covers familiar labels. The withheld test asks whether an unfamiliar family slips through as benign.

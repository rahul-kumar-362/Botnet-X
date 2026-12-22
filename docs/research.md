# Model laboratory

Use matching Python and dependency versions for training and serving. New bundles store XGBoost in its native UBJSON format inside the joblib package, avoiding platform-specific XGBoost memory snapshots. The other fitted estimators still use joblib. Do not load pickle or joblib artifacts from third parties. These formats can execute code. Restrict writes to models/ and data/ to trusted local operators.

## Reproduce a run

~~~sh
python train.py --synthetic --autoencoder
~~~

The smoke test is explicitly synthetic. It trains XGBoost with per-class conformal thresholds and a 5-nearest-neighbour plus diagonal Gaussian mixture novelty score. The optional small bottleneck network measures benign reconstruction error separately. No synthetic candidate can be activated. The dashboard lists the ten newest local reports in the private Model lab.

For a real experiment, obtain [CIC-IDS-2017](https://www.unb.ca/cic/datasets/ids-2017.html) under its usage terms. Put the eight MachineLearningCSV files with the ISCX headers directly in CIC-IDS-2017/. Keep originals private. Use a clean working directory when changing source datasets.

~~~sh
python train.py --autoencoder
python -m eval.evaluate
~~~

Training validates the expected known and held-out families, rebuilds a class-capped cache and writes a versioned bundle and report. The evaluation suite separately retrains for ablations and writes eval/results.json. Review unknown recall, false unknowns, family counts, macro F1 and coverage. Compare with the current model on identical splits. The activation step is manual. Replace the example ID with a real directory name printed by training.

~~~sh
python train.py --activate 20261220T123456123456
~~~

Restart the service. Select the previous candidate and restart to roll back. Move models/active aside while stopped to return to rules only. A training run alone does not replace the active model.

## Offline feature replay

With an active CIC-IDS-2017 model, run `python replay_cic.py --file data/cic_replay_sample.jsonl` in a second terminal. Supply a trusted local JSON Lines file with one object per line containing `label` and `features` (the normalized 34-feature schema in core/schema.py). The private sample is distributed separately, if available. The importer accepts a bounded batch, checks the active model and posts only feature observations to the loopback replay endpoint. It reads local role keys without printing them. It creates a new replay batch on every run, so run it once per experiment. The final per-family report is saved under data/.

The CIC MachineLearningCSV files omit source/destination addresses, protocol and timestamps. This importer assigns documentation addresses, infers a placeholder protocol from TCP window features and uses a synthetic clock. Device counts, temporal behaviour and topology in this replay cannot be interpreted as a reconstruction of the original network. It generates no attack traffic and does not use the live endpoint. Class labels are kept in the local evaluation file and excluded from requests. The per-batch report reflects the full detection pipeline, including rule overrides, and must not be substituted for the classifier's held-out benchmark or live accuracy.

## Evaluation boundaries

- The baseline uses a seeded stratified 60/20/20 train/calibration/test split of sampled known flows. Entire withheld families are used as a novelty proxy. Metrics on these flows do not establish performance on new networks. Duplicates and device/day leakage can inflate random-split results.
- The leave-one-family-out temporal exercise assigns synthetic hosts and timing to a subset of records. Its result is specific to that scenario. The cost matrix is illustrative. Costs are not money or measured savings.
- Conformal coverage depends on exchangeability. The low-count fallback is heuristic. The OOD tail rank reuses calibration statistics. Do not claim universal coverage or guaranteed detection.
- TreeSHAP explains the highest-scoring classifier class, which may differ from the final finding after rule or temporal overrides. The 0–100 score combines smoothed risk and finding-specific minimums. It is not a calibrated probability.
- The Model lab compares two consecutive 200-flow samples for the latest collector, model and detection policy using a smoothed flow-size population stability index. A threshold of 0.25 is a review heuristic. It neither proves accuracy loss nor triggers retraining.
- The offline hybrid-learning experiment is distinct from automatic feedback training. No case note becomes training data. No external benchmark scores have been copied into the product.

## Release gates still open

The CIC classifier and novelty gate run in shadow mode for live and packet-capture observations. Their scores do not contribute to live host risk, incidents or response recommendations. The separate capture-v2 policy uses observed packet evidence. Validate collector feature parity, chronological and host-disjoint holdouts, other datasets, false alarms per hour and analyst feedback before enabling ML-based operational alerts. Measure dropped flows, end-to-end latency and resource use on actual target hardware. Graph neural networks, automatic model promotion and enforcement remain outside this release.

## Running on a laptop

The loader reads the label column, selects row numbers with the seeded class caps, and then streams the required features in 25,000-row chunks. The label vector still scales with the largest CSV. For a CPU-only Windows laptop, use the native launcher, close memory-intensive apps, and train separately from the full evaluation. No GPU or Ollama is required. Use this in Command Prompt at the repository root after setup:

~~~bat
set OPENBLAS_NUM_THREADS=1
set MKL_NUM_THREADS=1
set OMP_NUM_THREADS=2
.venv\Scripts\python.exe train.py
~~~

Model lab in Replay or Live shows the share of each held-out family marked unknown by the gate. The overlap check compares the exact normalized feature vectors of known-class test rows with training and calibration rows combined, ignoring labels. Its additional accuracy excludes those matches, without removing duplicates within the test subset. It does not establish deployment accuracy or replace validation on independent hosts.

To install a trusted offline candidate, copy only its models/<candidate-id> directory into the local models directory, preserving the ID. Never replace the whole directory or existing candidates. Compare the package and runtime versions and use the activation command above with the virtual environment's Python. Stop and restart the console after selecting a candidate. Open Replay → Model lab to check the active ID. Protect model bundles like data, as the nearest-neighbour index includes transformed training samples.

## Interpreting the live comparison

Model lab shows a hypothetical review workload. A singleton BENIGN prediction set accepted by the novelty gate counts as benign. An accepted non-benign class, multiple candidate classes, an empty set or an out-of-distribution result suggests review. The leading XGBoost class can differ from the accepted prediction set. TreeSHAP explains that leading class. The novelty score is a comparison with the training reference and cannot prove an attack.

The reviewed-outcome table uses independently labelled, retained live capture observations for the active model and evidence policy. Each flow counts once. For each label group it displays the proportion that triggered a live alert and the proportion the model would have referred for review. Empty denominators show no estimate. Changing the time selector affects the queue and sample counts only. Counts are per observation, not per person, device or incident.

The review queue is subject to selection bias, duplicated sessions and capture loss. This release neither retrains nor automatically adjusts detection thresholds from user reviews. For a live evaluation, collect independent labels spanning different applications, hosts, times and both expected and malicious activity in an authorized test environment. Keep later hosts and time periods separate for final evaluation. Report coverage, capture losses, false alarms per hour and missed confirmed events before considering deployment changes.

## Testing unseen Bot traffic

Use only a trusted cache built locally by this project's loader from the original CIC-IDS-2017 CSVs. Python pickle files can execute code. Keep the cache and models private.

```sh
python -m eval.reliability --friday
```

This experiment excludes every Friday file and all Bot examples from the reference pool. It uses the existing training routine and its internal train, calibration and test split on the remaining known classes. It compares Friday morning's Bot and BENIGN rows after removing exact 34-feature matches with the entire reference pool. A second table removes duplicate feature vectors within each test label. No candidate is saved or activated. A review suggestion includes an attack class, abstention or ambiguous prediction.

In a run on the capped sample, the reference pool contained 54,335 rows. Removing 75 cross-pool matches left the following results.

| Friday morning label | Rows | Suggested review | Share |
| --- | ---: | ---: | ---: |
| Bot | 1,966 | 45 | 2.29% |
| BENIGN | 4,425 | 224 | 5.06% |

All 45 Bot suggestions were unfamiliar. The other 1,921 Bot rows received the benign category. After within-label deduplication there were 45 suggestions among 1,953 Bot rows and 223 among 4,418 BENIGN rows. The unfamiliarity score performed poorly as a detector of this unseen family. The installed model includes Bot in its classes, so this experiment answers a different question from its known-class test. The corpus shares a network across days. Independent captures and host-disjoint tests remain necessary.

## Comparing flag measurements

The [KU Leuven analysis of CIC-IDS-2017](https://intrusion-detection.distrinet-research.be/WTMC2021/extended_doc.html) documents a flag-counting defect in the original extractor. The experiment substitutes the FIN, SYN, RST, PSH, ACK and URG bits from the first observed TCP packet into a copy of the 34 features. Clipping a whole-flow count to one can retain flags observed only later. All other features, the model and the window stay fixed. Segmentation, timing and capture gaps can still differ from the dataset.

In Live, open **Model lab** and check **TCP flag comparison**. Only eligible TCP windows with first-packet metadata participate. Older rows and UDP have no paired result. Use **Changed result** to inspect disagreements. Live rules, the original score and its explanation still use full counts. A reduction in unfamiliarity by itself cannot measure accuracy. Export counts includes the most recent session report alongside selected sample counts and retained review totals. These have different time spans.

For an optional private diagnostic file, replace the filename below with the one printed by the collector. This offline tool uses the active trusted model and writes aggregate counts to standard output. It accepts older files but leaves their paired output empty. It cannot recover missing packets, recreate temporal rules or determine truth from an unlabelled sample.

```sh
python -m eval.reliability --sample data/live-baseline.jsonl
```

## Version 0.4 experiments

### Packet measurement check

The capped CIC cache contains 6,352 forward and 1,177 backward rows with exactly two packets of unequal lengths in that direction. Standard deviation divided by the length difference was approximately 0.7071 in both groups. This matches sample standard deviation for two values. The packet collector computes population standard deviation (0.5 of the difference for two values). The extra comparison uses sample standard deviation in a copy of the first-flag input. Multiply by sqrt(n/(n-1)) for n > 1. Directional packet counts determine the number of size measurements. For timings, n is the relevant packet count minus one. Extending this conversion to interarrival times is an experiment. Other timing, segmentation and measurement differences may remain.

The dashboard compares all three versions only on TCP windows with all three scores. Unfamiliar results are split into outside the calibration reference, empty prediction set, both, or insufficient detail. These measure support for the model decision. Changing the features can reduce the unfamiliar count while also increasing missed threats. The active alert policy, saved model and human reviews are unchanged.

### One-class packet shape baseline

Run `python -m eval.novelty` with a locally generated and trusted CIC cache. This fits a separate 5-nearest-neighbour index on unique Monday through Wednesday benign shapes, without addresses, time, ports, flags or labels as features. Its ten features are packet count, bytes, minimum, maximum and mean payload size in each direction. The score is mean neighbour distance after log1p and standardization fitted on that reference. Thursday benign shapes supply empirical upper-tail ranks. Exact shape matches with the fitting set are excluded from calibration. The code excludes Friday from both stages.

The capped-cache run used 5,569 fitting shapes and 2,550 calibration shapes. After the existing 75 full-feature exclusions, 4,241 more test rows shared shapes with the benign reference or calibration pool. The results below apply only to the remaining Friday morning rows.

| Friday sample | Rows | Suggested at 1% | Suggested at 5% |
| --- | ---: | ---: | ---: |
| Bot | 738 | 44 | 51 |
| BENIGN | 1,412 | 14 | 70 |
| Unique Bot shapes | 71 | 43 | 46 |
| Unique BENIGN shapes | 1,336 | 14 | 68 |

Repeated shapes dominate the Bot sample. Counting unique shapes alone would substantially overstate coverage of the actual rows. These subsets differ from the earlier Friday experiment. The candidate stays offline.

### Independent traffic sources for timing checks

`python -m eval.iot23 path/to/conn.log.labeled` reads a small [IoT-23](https://www.stratosphereips.org/datasets-iot23) connection log locally. Multiple paths are allowed. Each file has its own tracker. Only text connection metadata is needed. The tool requires the labeled Zeek format, at most 100,000 records per file and 16 KiB per line. Inputs are sorted by observed start time. No active model, adapter, packet replay or network access is needed.

In this experiment, Zeek history supplies proxies for an initial SYN, a reply, a refusal or unanswered activity. Only IPv4 TCP rows of at most 60 seconds with no reported missing bytes and a recognized attempt are eligible. Missing durations on single attempts count as zero. A successful exchange also needs nonzero bytes in both directions for the periodic check. The offline tracker has no Windows application, sensor or gateway identity. All eligible rows enter the tracker in time order. Labels score the triggering row only. C2 includes malicious rows with detail C&C or a C&C- prefix. A group may include both benign and malicious activity. One trigger is a matching observation, and a single group can produce many triggers.

Reproduction used nine small text logs from [this pinned third-party mirror](https://github.com/Esperosa/salticus/tree/efb56905f9276e6f6e4ac85eff8a6c936cbdcd74/labs/datasets/iot23). The first seven informed development. The last two were evaluated after the timing checks were written. This convenience sample is exploratory and cannot estimate home-network accuracy.

| Capture | SHA-256 prefix | C2 eligible / total | C2 retry / periodic triggers | Benign eligible / total | Benign triggers |
| --- | --- | ---: | ---: | ---: | ---: |
| Honeypot 4 | aebe40ea0e | 0 / 0 | 0 / 0 | 133 / 452 | 0 |
| Honeypot 5 | f36db06e7d | 0 / 0 | 0 / 0 | 252 / 1,374 | 0 |
| Honeypot 7 | fb37fb3839 | 0 / 0 | 0 / 0 | 0 / 130 | 0 |
| 20 | ef48ad72f6 | 13 / 16 | 3 / 0 | 0 / 3,193 | 0 |
| 21 | b63db259ae | 11 / 14 | 3 / 0 | 0 / 3,272 | 0 |
| 42 | 269fa1b22d | 2 / 3 | 0 / 0 | 1,990 / 4,420 | 0 |
| 44 | 12cd99bcda | 13 / 25 | 7 / 0 | 0 / 211 | 0 |
| 34 | d69e49b2aa | 6,698 / 6,706 | 0 / 38 | 99 / 1,923 | 41 |
| 8 | 4877ca8f0f | 8,222 / 8,222 | 8,206 / 0 | 0 / 2,181 | 0 |

The table omits other attack types, reported separately in the CLI. Capture 8 contributes 8,206 repeated triggers for just two source/destination/service groups. Capture 34 has 41 benign retry triggers for one group. Capture 42 had no C2 match. Scheduled requests, legitimate retries, capture loss, long-lived connections and unsupported protocols limit applicability. These checks remain review-only. A separate test with independently labeled endpoint captures, varied applications and a frozen configuration is still needed.

## Version 0.5 experiments

### Paired TCP analysis

Run diagnostics.cmd or use the offline sample command above. Format 2 keeps the existing counts and adds paired_tcp.by_state for responded, unanswered, refused and partial TCP windows when first flags are available. UDP and legacy rows remain in the full counts. A missing paired result means the flags were unavailable. For each group compare full_counts, first_packet and first_plus_sample_sd. The transitions count which windows remained unfamiliar, left the unfamiliar group or entered it. Offsetting changes can hide behind identical totals.

The sensitivity section separates the out-of-distribution cutoff from an empty prediction set. On standardized log features, find the closest individual member of the fitted neighbour reference. Count the largest absolute coordinate gap per outside row, with ties recorded separately. Independently replace one feature group at a time with that same neighbour's coordinates and rerun the existing five-neighbour and mixture-density score. Record both directions of threshold crossing. Groups cover flags, initial windows, time and rates, packet counts, destination port and payload statistics. Counts overlap. No addresses, original rows, reference rows or applications are exported. This is an offline stress test. Hybrid rows need not describe feasible packets. A change is evidence of sensitivity only. It cannot verify the capture, identify malware or establish accuracy. Full-count evidence, model artifacts and alert thresholds stay unchanged.

### Repeated connections

The review screen now distinguishes a subsequent TCP reply from a later observed exchange with payload both ways. At least five retry groups with all inter-group intervals within 15% of the median receive a regularity annotation. A second review pattern allows five gaps close to one median period and two gaps close to two periods, all within 10% of one period of their target, with seven comparable payload sizes. Remaining duration and interval limits are unchanged.

Rerunning the nine pinned IoT-23 logs above added no double-period matches. Regular retry annotations occurred on 8,190 C2-labeled triggering rows in capture 8 and **17 benign triggering rows** in capture 34. Repeated observations share endpoints and overlapping histories. The original screen still missed capture 42. These checks are for review only.

### Cross-file Mirai holdout

The [CICIoT2023 dataset description](https://www.unb.ca/cic/datasets/iotdataset-2023.html) lists Mirai as an attack category. This small experiment uses two public third-party CSV extracts with compatible headers. Their sampling and upstream capture independence are unverified.

- [Extract A](https://github.com/Lonixndu/ZTS-for-IoT/blob/3cedbba397c6a7be8827296dfb1977bfd2ff6d7a/ai-engine/results/offline_demo/balanced/sample.csv), 200 rows, SHA-256 prefix 7aa53b00b286
- [Extract B](https://github.com/BigJonP/IOT-ensemble-trainer/blob/cb7e613e0af5c0b1410bba3dcf47e6adbd77b9cd/samples/data_samples/test_small.csv), 532 rows, SHA-256 prefix 9c615d5a727b

Run `python -m eval.family path/to/sample.csv path/to/test_small.csv`. Each direction fits an independent, fixed random forest on ten numeric features, excluding every Mirai label. The test retains only benign and three named Mirai variants and removes exact training feature matches. The script reports both raw and per-label deduplicated counts. No training overlaps were found in these test rows.

| Fit → test | Training rows | Benign flagged | Mirai greeth flagged | Mirai greip flagged | Mirai udpplain flagged |
| --- | ---: | ---: | ---: | ---: | ---: |
| A → B | 195 | 0/14 | 16/16 | 4/4 | 1/13 |
| B → A | 493 | 29/100 | 2/2 | 1/1 | 0/2 |

The udpplain misses, tiny samples and variable false alarms preclude deployment. This screen has its own feature schema. It measures neither the deployed XGBoost model nor the live rules. A stronger evaluation needs independent captures with verified labels, held-out devices and collection periods, and sufficient benign support. Nothing is downloaded, activated or persisted by this experiment.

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

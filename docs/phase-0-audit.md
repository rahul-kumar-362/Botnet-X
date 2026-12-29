# Phase 0 — Botnet-X recovery audit (30 Dec 2026)

**Objective:** Network-wide AI-driven anti-botnet IDS and risk-adaptive response framework. Headline contributions: conformal known/unknown gating and cost-aware recommendations. Monitor an authorized multi-device network, detect known and unfamiliar patterns, correlate host risk, explain decisions, and recommend Log, Rate Limit, Quarantine or Block. Blocking stays simulated. BotShield is read-only reference; no original accuracy claims are carried over.

**Baseline:** main at `cb13dd51c02935d8cc21d32d09d373fa77dcc14c` (v0.11.0). Compared all 183 GitHub blob hashes against the saved source: 176 identical, 4 absent (three CI workflows and history documentation), 3 differing (README, development guide, gitignore). All tested code, frontend sources, tests and study JSON files matched. Read the remote documentation and CI definitions separately.

| Area | Evidence and gap |
| --- | --- |
| AI/response | `core/model.py` implements XGBoost, Mondrian sets, 5-NN/GMM OOD and native TreeSHAP. `core/engine.py` combines rules, sliding-window behaviour, EWMA and four expected-cost actions. `core/detector.py` uses this for feature replay; live/Scapy uses a different capture tracker and shadow model instead. The live path does not feed AI outcomes into risk or cost recommendations. |
| Patch | `git apply --check` passes against the baseline detector. Patch not applied. It toggles alerts using fixed risk floors and a mocked model test; does not integrate cost/risk, does not cover ambiguous outcomes, and keeps shadow metadata. It uses top probability class even when the singleton conformal set selects a different class; TreeSHAP likewise explains the top probability class. Phase 2 must preserve the gated class, explain the right prediction, route unknown/ambiguous to review, and keep rules independent of failed inference. |
| Network and capture | IPv4 TCP/UDP adapter capture, PCAP/Zeek imports, authenticated loopback API, review console and persistence exist. No guarantee of full LAN visibility on a switched/Wi-Fi network; no verified deployment capturing all intended devices. Capture windows, TCP flag counts, spread measurements and training feature definitions differ. Agree on authorized sensor placement and feature agreement tolerances in Phase 3. |
| Data and evidence | Found local revised CIC five-day CSV archive, v0.6 prepared NPZ, v0.7 data kit and two candidate model bundles. GitHub excludes generated model/data artifacts. v0.7 split: 600k fit, 135k calibration, 135k known test, 100k benign Monday, 30k unseen; 300k synthetic fit-only. Bot fit support 442. Saved studies do not establish benefit from augmentation. The v0.6 and v0.7 partitions and feature profiles differ; neither is an identical-split 34-vs-23 comparison. Rebuild from row-aligned raw data with grouped splits, new untouched holdout and saved hashes; previous cross-source reports are exploratory only. |
| Research weakness | Saved v0.7 guard called 70/73 held-out web brute-force examples benign. Saved v0.9 distinct UDP study found 8/4,513 positive examples across three datasets. Saved v0.11 TCP rule associations: 285,970/310,074 positive-labelled and 43,610/47,859 negative-labelled rows with findings; UDP 0/24 positive-labelled. These are historical Botnet-X study counts, not new training results or measured live accuracy. |

**Fresh checks:** `PYTHONPATH=../../bxdeps python -m unittest discover -s tests -v` in saved matching source: 150 ran, 143 passed, 7 skipped (2 Windows, 3 PostgreSQL without disposable DB, 2 missing package artifacts). Reran both artifact tests against saved v0.11 release: 2 passed (data partition/synthetic-parent checks, guarded model smoke check). `npm --prefix web run build` passed. GitHub reports both Verify Botnet-X and Windows model compatibility successful on baseline push. No malware, malicious traffic transmission, training, new real-world accuracy measurement or physical network coverage test performed. No production code modified. Local v0.7 data kit SHA-256: `5e8e3521b8467dec4ebb4f82f02766a9a2e43979f517a5196abc80c56b6d4e5d`; v0.6 NPZ: `741f74ce222c1ee6679ad5317688a76bdcf52f73fb7bd158f02758a405849651`.

## Dated plan (provisional; adjust after deadline/specs)

| Target date (IST) | Exit evidence |
| --- | --- |
| 30 Dec 2026 | Phase 0: audit, confirm scope, laptop, data, deadline, sensor access. |
| 31 Dec–2 Jan 2027 | Phase 1: one-command, hashed, seeded aligned baseline; second machine verification; model choice. |
| 3–4 Jan | Phase 2: gated alert → EWMA → correct explanation → protected cost recommendation; end-to-end tests. |
| 5–7 Jan | Phase 3: same authorized PCAP extractor comparison; agreed pass tolerances; network visibility test. |
| 8–13 Jan | Phase 4: grouped/source-held-out tests, family metrics, ablations, cost sensitivity, resource benchmark. |
| 14–15 Jan | Phase 5: repeatable offline demo, reset, teammate runs and backup capture. |
| 16–18 Jan | Phase 6: checked references, figures, report, viva and slides. |

Dates are working targets, not verified estimates or promises; data availability, cross-host access, independent test machine and hardware may change them. Approve each phase before starting next. If time runs short, prioritize required two contributions and honest evaluation.

**Needed from team:** actual deadline; laptop CPU/RAM/GPU/disk; original CIC CSV and PCAP availability; independently labeled external/native PCAPs and permission to observe intended devices; available second machine and router/switch/sensor setup. Avoid uploading private raw traffic to the public repo. Save only safe aggregate results, source and versioned manifests. 

**Viva:** (1) Why is 99% offline classification insufficient? Training-domain accuracy cannot establish reliability on live traffic. (2) What is conformal gating? Class-conditional thresholds admit a prediction set; empty or OOD inputs require review. (3) Why cost-aware response? Different containment actions have different security and disruption costs; minimize illustrative expected loss while retaining analyst control.

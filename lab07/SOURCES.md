# Data sources and attribution

These public research sources were used for the offline study. Exact downloaded URLs, byte counts, sampling types and SHA-256 hashes are in flow_sources.json and ../assets07/improved_audit.json. The source archives and raw records containing addresses are excluded from this kit. Availability and redistribution terms can change. Check the original providers' terms before publishing derived datasets.

| Source | Use in this study |
|---|---|
| [CIC-IDS-2017](https://www.unb.ca/cic/datasets/ids-2017.html), Sharafaldin, Lashkari and Ghorbani (2018), Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization | Original source of the five-day study. The earlier v0.6 experiments use the original CSV sample |
| [Revised CIC-IDS-2017](https://intrusion-detection.distrinet-research.be/CNS2022/Dataset_Download.html), [Liu et al., Error Prevalence in NIDS datasets (IEEE CNS 2022)](https://intrusion-detection.distrinet-research.be/CNS2022/index.html) | All five revised daily CSV files. Numeric features, cleaned sample and training parents |
| [CTU-13](https://www.stratosphereips.org/datasets-ctu13), García, Grill, Stiborek and Zunino (2014), An empirical comparison of botnet detection methods, DOI 10.1016/j.cose.2014.05.011 | Flow summaries from all 13 scenarios, some limited to file prefixes. Aggregate distributions and four-feature transfer experiment |
| [IoT-23](https://www.stratosphereips.org/datasets-iot23), Parmisano, García and Valeros (2020) | Flow summaries from all 23 scenarios, some limited to file prefixes. Aggregate distributions and four-feature transfer experiment |
| [ToN-IoT](https://research.unsw.edu.au/projects/toniot-datasets), UNSW Canberra, [public mirror](https://huggingface.co/datasets/codymlewis/TON_IoT_network) | One network CSV sample, aggregate distributions and four-feature transfer experiment |
| [CICIoT2023](https://www.unb.ca/cic/datasets/iotdataset-2023.html), [public mirror](https://huggingface.co/datasets/bencorn/CIC-IoT-2023/tree/main/CSV/MERGED_CSV) | A prefix of a CSV sample used for protocol proportions only |

The external records do not supply the complete Botnet-X feature schema. External experiments are separate from the 23-feature model comparison. Synthetic training labels inherit the source labels and are proxies. These checks cannot guarantee dataset correctness, represent all attack families or establish production detection performance.

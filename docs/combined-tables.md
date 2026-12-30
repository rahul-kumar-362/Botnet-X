# Phase 1 · Combined dataset results

Generated from saved counts. [Method and reproduction](combined.md) · [Reference JSON](combined-evidence.json)

A uses revised CIC only. B pools the eligible real rows. C adds training-only variants to B. A dash means the denominator is zero.

## Comparison

| Arm | Dev F1 | Known F1 | Benign FP | Benign FPR | Benign reviews | Known attacks called benign | Unknown recall | Family mean |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| A | 65.40% | 64.87% | 3,457 | 2.41% | 5,488 | 1,170 | 54.77% | 25.02% |
| B | 77.58% | 63.91% | 1,940 | 1.35% | 12,244 | 6,329 | 19.74% | 19.31% |
| C | 76.45% | 62.88% | 1,714 | 1.20% | 19,440 | 1,208 | 39.50% | 22.31% |

Gated macro F1 counts abstentions as misses for the true known class. A benign false positive is an attack decision on a benign row. Review includes unfamiliar and ambiguous decisions. Unknown recall counts only an explicit unfamiliar decision. The family mean weights all eight withheld families equally.

## A · cic

| Class | Rows | TP | FP known | Precision known | Recall | FP all | Precision all |
|---|---:|---:|---:|---:|---:|---:|---:|
| BENIGN | 143,211 | 134,266 | 1,170 | 99.14% | 93.75% | 9,761 | 93.22% |
| Bot | 180 | 73 | 15 | 82.95% | 40.56% | 41 | 64.04% |
| DDoS | 10,337 | 4,339 | 643 | 87.09% | 41.98% | 653 | 86.92% |
| DoS GoldenEye | 757 | 152 | 771 | 16.47% | 20.08% | 3,115 | 4.65% |
| DoS Hulk | 9,425 | 9,014 | 917 | 90.77% | 95.64% | 932 | 90.63% |
| FTP-Patator | 397 | 390 | 0 | 100.00% | 98.24% | 0 | 100.00% |
| PortScan | 9,425 | 304 | 1,696 | 15.20% | 3.23% | 2,907 | 9.47% |
| SSH-Patator | 296 | 272 | 0 | 100.00% | 91.89% | 0 | 100.00% |

## B · pooled

| Class | Rows | TP | FP known | Precision known | Recall | FP all | Precision all |
|---|---:|---:|---:|---:|---:|---:|---:|
| BENIGN | 143,211 | 129,027 | 6,329 | 95.32% | 90.10% | 23,752 | 84.45% |
| Bot | 180 | 152 | 296 | 33.93% | 84.44% | 337 | 31.08% |
| DDoS | 10,337 | 4,875 | 1,415 | 77.50% | 47.16% | 3,557 | 57.82% |
| DoS GoldenEye | 757 | 145 | 410 | 26.13% | 19.15% | 2,619 | 5.25% |
| DoS Hulk | 9,425 | 8,621 | 735 | 92.14% | 91.47% | 737 | 92.12% |
| FTP-Patator | 397 | 388 | 0 | 100.00% | 97.73% | 0 | 100.00% |
| PortScan | 9,425 | 148 | 58 | 71.84% | 1.57% | 661 | 18.29% |
| SSH-Patator | 296 | 272 | 0 | 100.00% | 91.89% | 0 | 100.00% |

## C · augmented

| Class | Rows | TP | FP known | Precision known | Recall | FP all | Precision all |
|---|---:|---:|---:|---:|---:|---:|---:|
| BENIGN | 143,211 | 122,057 | 1,208 | 99.02% | 85.23% | 10,885 | 91.81% |
| Bot | 180 | 149 | 324 | 31.50% | 82.78% | 408 | 26.75% |
| DDoS | 10,337 | 4,638 | 1,266 | 78.56% | 44.87% | 2,885 | 61.65% |
| DoS GoldenEye | 757 | 144 | 370 | 28.02% | 19.02% | 2,427 | 5.60% |
| DoS Hulk | 9,425 | 8,468 | 637 | 93.00% | 89.85% | 639 | 92.98% |
| FTP-Patator | 397 | 384 | 0 | 100.00% | 96.73% | 0 | 100.00% |
| PortScan | 9,425 | 24 | 58 | 29.27% | 0.25% | 670 | 3.46% |
| SSH-Patator | 296 | 272 | 0 | 100.00% | 91.89% | 0 | 100.00% |

FP known counts other known labels assigned to that class. FP all additionally counts assignments from withheld families. A false positive for BENIGN is a missed attack. Each withheld family is outside the classifier vocabulary. Only its unfamiliar recall is defined here.

## Withheld families

| Family | Rows | A unfamiliar | A recall | A benign | B unfamiliar | B recall | B benign | C unfamiliar | C recall | C benign |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| DoS Slowhttptest | 1,729 | 1 | 0.06% | 845 | 0 | 0.00% | 114 | 0 | 0.00% | 3 |
| DoS Slowloris | 3,450 | 10 | 0.29% | 451 | 0 | 0.00% | 201 | 0 | 0.00% | 16 |
| Heartbleed | 11 | 11 | 100.00% | 0 | 11 | 100.00% | 0 | 11 | 100.00% | 0 |
| Infiltration | 36 | 12 | 33.33% | 24 | 11 | 30.56% | 22 | 11 | 30.56% | 22 |
| Infiltration - Portscan | 24,670 | 16,397 | 66.47% | 7,180 | 5,899 | 23.91% | 16,990 | 11,827 | 47.94% | 9,547 |
| Web Attack - Brute Force | 73 | 0 | 0.00% | 73 | 0 | 0.00% | 72 | 0 | 0.00% | 71 |
| Web Attack - SQL Injection | 13 | 0 | 0.00% | 0 | 0 | 0.00% | 6 | 0 | 0.00% | 0 |
| Web Attack - XSS | 18 | 0 | 0.00% | 18 | 0 | 0.00% | 18 | 0 | 0.00% | 18 |

## Source checks

| Arm and source | Total | Benign | Benign FP | FPR | Reviews on benign | Bot rows | Bot TP | Bot FP known |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| A · CIC-IDS-2017 | 197,498 | 137,700 | 1,791 | 1.30% | 3,795 | 73 | 73 | 14 |
| A · CTU-13 | 585 | 478 | 67 | 14.02% | 30 | 107 | 0 | 0 |
| A · IoT-23 | 2,914 | 2,911 | 1,594 | 54.76% | 226 | 0 | 0 | 1 |
| A · ToN-IoT | 3,031 | 2,122 | 5 | 0.24% | 1,437 | 0 | 0 | 0 |
| B · CIC-IDS-2017 | 197,498 | 137,700 | 1,611 | 1.17% | 11,588 | 73 | 73 | 288 |
| B · CTU-13 | 585 | 478 | 74 | 15.48% | 130 | 107 | 79 | 2 |
| B · IoT-23 | 2,914 | 2,911 | 98 | 3.37% | 195 | 0 | 0 | 3 |
| B · ToN-IoT | 3,031 | 2,122 | 157 | 7.40% | 331 | 0 | 0 | 3 |
| C · CIC-IDS-2017 | 197,498 | 137,700 | 1,437 | 1.04% | 18,510 | 73 | 73 | 322 |
| C · CTU-13 | 585 | 478 | 70 | 14.64% | 211 | 107 | 76 | 1 |
| C · IoT-23 | 2,914 | 2,911 | 75 | 2.58% | 291 | 0 | 0 | 0 |
| C · ToN-IoT | 3,031 | 2,122 | 132 | 6.22% | 428 | 0 | 0 | 1 |

## CIC-IDS-2017 · matched and retained rows

| Class | Matched | Real fit | Cal | Dev | Test | Removed overlap | Synthetic fit |
|---|---:|---:|---:|---:|---:|---:|---:|
| BENIGN | 668,416 | 262,748 | 52,193 | 23,189 | 137,700 | 192,586 | 126,206 |
| Bot | 736 | 439 | 147 | 74 | 73 | 3 | 235 |
| DDoS | 94,965 | 56,858 | 18,996 | 9,409 | 9,425 | 277 | 29,339 |
| DoS GoldenEye | 7,567 | 4,537 | 1,512 | 757 | 757 | 4 | 2,295 |
| DoS Hulk | 133,753 | 61,610 | 15,490 | 8,110 | 9,425 | 39,118 | 31,719 |
| DoS Slowhttptest | 1,729 | 0 | 0 | 0 | 1,729 | 0 | 0 |
| DoS Slowloris | 3,450 | 0 | 0 | 0 | 3,450 | 0 | 0 |
| FTP-Patator | 3,972 | 2,382 | 794 | 398 | 397 | 1 | 1,250 |
| Heartbleed | 11 | 0 | 0 | 0 | 11 | 0 | 0 |
| Infiltration | 36 | 0 | 0 | 0 | 36 | 0 | 0 |
| Infiltration - Portscan | 24,670 | 0 | 0 | 0 | 24,670 | 0 | 0 |
| PortScan | 57,630 | 97 | 32 | 18 | 9,425 | 48,058 | 44 |
| SSH-Patator | 2,961 | 1,777 | 592 | 296 | 296 | 0 | 919 |
| Web Attack - Brute Force | 73 | 0 | 0 | 0 | 73 | 0 | 0 |
| Web Attack - SQL Injection | 13 | 0 | 0 | 0 | 13 | 0 | 0 |
| Web Attack - XSS | 18 | 0 | 0 | 0 | 18 | 0 | 0 |
| Total | 1,000,000 | 390,448 | 89,756 | 42,251 | 197,498 | 280,047 | 192,007 |

## CTU-13 · matched and retained rows

| Class | Matched | Real fit | Cal | Dev | Test | Removed overlap | Synthetic fit |
|---|---:|---:|---:|---:|---:|---:|---:|
| BENIGN | 9,934 | 3,063 | 705 | 497 | 478 | 5,191 | 1,304 |
| Bot | 1,029 | 647 | 143 | 90 | 107 | 42 | 316 |
| Total | 10,963 | 3,710 | 848 | 587 | 585 | 5,233 | 1,620 |

## IoT-23 · matched and retained rows

| Class | Matched | Real fit | Cal | Dev | Test | Removed overlap | Synthetic fit |
|---|---:|---:|---:|---:|---:|---:|---:|
| BENIGN | 32,329 | 19,641 | 4,536 | 2,823 | 2,911 | 2,418 | 9,732 |
| DDoS | 7,074 | 21 | 8 | 6 | 3 | 7,036 | 3 |
| Total | 39,403 | 19,662 | 4,544 | 2,829 | 2,914 | 9,454 | 9,735 |

## ToN-IoT · matched and retained rows

| Class | Matched | Real fit | Cal | Dev | Test | Removed overlap | Synthetic fit |
|---|---:|---:|---:|---:|---:|---:|---:|
| BENIGN | 42,448 | 18,765 | 3,150 | 2,118 | 2,122 | 16,293 | 6,473 |
| DDoS | 18,761 | 6,483 | 1,449 | 1,099 | 909 | 8,821 | 2,950 |
| Total | 61,209 | 25,248 | 4,599 | 3,217 | 3,031 | 25,114 | 9,423 |

## CIC-IDS-2017 · original label counts

| Label or label group | Input rows |
|---|---:|
| BENIGN | 1,582,566 |
| Botnet | 736 |
| Botnet - Attempted | 4,067 |
| DDoS | 95,144 |
| DoS GoldenEye | 7,567 |
| DoS GoldenEye - Attempted | 80 |
| DoS Hulk | 158,468 |
| DoS Hulk - Attempted | 581 |
| DoS Slowhttptest | 1,740 |
| DoS Slowhttptest - Attempted | 3,368 |
| DoS Slowloris | 3,859 |
| DoS Slowloris - Attempted | 1,847 |
| FTP-Patator | 3,972 |
| FTP-Patator - Attempted | 12 |
| Heartbleed | 11 |
| Infiltration | 36 |
| Infiltration - Attempted | 45 |
| Infiltration - Portscan | 71,767 |
| Portscan | 159,066 |
| SSH-Patator | 2,961 |
| SSH-Patator - Attempted | 27 |
| Web Attack - Brute Force | 73 |
| Web Attack - Brute Force - Attempted | 1,292 |
| Web Attack - SQL Injection | 13 |
| Web Attack - SQL Injection - Attempted | 5 |
| Web Attack - XSS | 18 |
| Web Attack - XSS - Attempted | 655 |
| Total | 2,099,976 |

## CTU-13 · original label counts

| Label or label group | Input rows |
|---|---:|
| Background | 401,594 |
| From-Background | 475 |
| From-Botnet | 9,173 |
| From-Normal | 12,294 |
| Normal | 14 |
| To-Background | 232,671 |
| To-Normal | 87 |
| Total | 656,308 |

## IoT-23 · original label counts

| Label or label group | Input rows |
|---|---:|
| Attack | 1,256 |
| C&C | 15,044 |
| C&C-FileDownload | 43 |
| C&C-HeartBeat | 181 |
| C&C-HeartBeat-FileDownload | 11 |
| C&C-Mirai | 1 |
| C&C-Torii | 30 |
| DDoS | 52,974 |
| FileDownload | 16 |
| Okiru | 80,429 |
| PartOfAHorizontalPortScan | 205,894 |
| benign | 75,830 |
| Total | 431,709 |

## ToN-IoT · original label counts

| Label or label group | Input rows |
|---|---:|
| backdoor | 20,000 |
| ddos | 20,000 |
| dos | 20,000 |
| injection | 20,000 |
| mitm | 1,043 |
| normal | 50,000 |
| password | 20,000 |
| ransomware | 20,000 |
| scanning | 20,000 |
| xss | 20,000 |
| Total | 211,043 |

The CIC input counts cover the full revised archive. The matched column starts at the earlier one-million-row sample. External counts cover the pinned files and prefixes. Unmapped labels do not enter model fitting or metrics. See the source manifest for the sample boundaries.

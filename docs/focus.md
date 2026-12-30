# Three-behaviour audit • 31 December 2026

Run on the research branch in the [baseline environment](phase-1.md). Leave the live model and enforcement unchanged. The following PowerShell commands start at the repository root. The first rebuilds the verified baseline in a new directory. Skip it if that verified run already exists.

```powershell
python -m training.baseline --compare docs/phase-1-evidence.json
python -m training.focus_dev research-runs/phase1
$env:BX_REAL23 = "research-runs/phase1/real23"
python -m unittest discover -s tests -p test_focus.py -v
```

## What the evidence says

The archived paired run selected real23 before evaluation. Both real models used identical rows. Gated macro F1 on development was 98.476% for real23 and 98.151% for core34. Frozen evaluation scores were 98.014% and 97.830%. Prior reproduction checked the same evaluation, so it supplies no new independent observations. The present diagnostic only opened the saved development partition for scoring. The four-field study is excluded. BoT-IoT remains reserved.

On 67,502 revised CIC development rows, 9,220 of 9,425 PortScan and 281 of 296 SSH-Patator were identified, with zero false assignments to those two targets. All 220 misses had empty conformal sets and none tripped the separate novelty threshold. The raw top class was correct in 202 of the 205 withheld scans and all 15 withheld SSH cases. This is evidence about labelled summary rows. It says nothing about packets missing at a sensor. No direct beacon label exists here. Leave calibration unchanged.

The existing capture policy requires failed connection evidence for TCP sweeps. A successful service connection or a partial window may therefore produce no finding. Live model scores are advisory. The existing rhythm monitor records patterns separately. The new offline trace reuses the capture decoder, sweep tracker and rhythm calculation, adds an SSH repetition heuristic and attributes review alerts to rule, AI or both. A Bot score alone cannot identify a beacon. SSH repetition cannot establish authentication failures. Verify with independent server logs.

## Offline regression only

The test writes temporary Ethernet records without network I/O. The first fixture set chose four responded TCP/22 connections in 90 seconds by minimum missed plus false clips among 6, 4 and 8, keeping the earlier candidate on ties. Only that threshold was adjustable. Each second-set target had one positive and three negative clips. Deliberate boundary cases exercise failure paths.

| Second fixture | Decoded packets | Pair windows | Detected | Missed | False alerts | Source |
|---|---:|---:|---:|---:|---:|---|
| Scan | 26 | 13 | 1 | 0 | 0 | Sweep rule |
| SSH repetition | 12 | 3 | 0 | 1 | 0 | Below threshold |
| Beacon | 36 | 9 | 1 | 0 | 1 | Rhythm rule |

The false beacon was ordinary periodic polling with 32 packets and eight windows. The model withheld the last window in every clip, including the normal control. The 23 hand-calculated input values matched the normal fixture. No projection differences exceeded relative 1e-5 and absolute 1e-7 tolerance. These checks do not establish agreement with the independent CIC extractor on real traffic. Capture groups can split after five idle seconds, 60 seconds or 4,096 packets. A paired CIC-style export for identical packets, direction and boundaries is still required.

## Two independent recordings

1. Use a private hotspot with internet sharing and cellular data off. Connect only your own laptop and an authorised phone. Capture on the laptop as an endpoint with the hotspot adapter selected. A third computer on switched Wi-Fi may see neither direction. Keep authentication and firewall protections enabled.
2. In an empty folder containing only a harmless index.html, optionally start a local page with the command below, replacing the address with the laptop's hotspot IPv4. Keep this separate from Botnet-X and its private files. Open that page from the phone. Stop with Ctrl+C. If isolation prevents contact, record the coverage failure.
3. Record a short normal visit and regular refreshes as separate **normal** controls. Save classic Ethernet PCAP, with timestamps and both directions. Compare the phone action time, server access log and capture. Repeated polling is a useful false-alert check. For positives use previously authorised, independently labelled offline recordings. Use the regression fixtures if such recordings are unavailable. Never label a normal refresh or an SSH connection as a confirmed attack.
4. Under data/ create dev.json and test.json with distinct session names, non-overlapping clips and independent labels. Replace the example IPs with actual addresses. Use one behaviour and one directed TCP pair per clip. Add one entry per file. Valid labels are normal, scan, ssh and beacon. Each session needs positives for all three and normal controls to measure all rates. Keep labels and raw files local. Require server authentication evidence for any true SSH brute-force label.
5. Inspect development diagnostics first. Missing decoded packets, zero pair windows, reversed direction, partial TCP and gap flags must be investigated before accepting any tuning. Repeat the controls in a genuinely separate session. Run test once after freezing. Hash checks reject identical files but cannot detect overlapping excerpts. Never retune against test.

```powershell
python -m http.server 8080 --bind 192.168.1.10
```

```json
{"session":"dev-01","clips":[{"path":"normal.pcap","label":"normal","src":"192.168.1.11","dst":"192.168.1.10"}]}
```

```powershell
python -m training.focus data/dev.json research-runs/phase1/real23 data/dev-report.json
python -m training.focus data/test.json research-runs/phase1/real23 data/test-report.json --frozen data/dev-report.json
```

The reports contain sensitive timing and features. Share only totals and redacted evidence. Each behaviour counts once per clip. Missing positives count as missed with a visibility marker. Zero positives means unmeasured. Development defaults to six without visible SSH and normal clips. Recheck label quality before accepting the selection. The tests freeze model files, script digest and SSH threshold. Use the same checkout for both runs.

Each trace includes rule evidence, model decision, conformal classes, novelty p-value and decayed source risk within that clip. Review entries add TreeSHAP for the raw top class, four illustrative simulated costs, and a constrained recommendation. SHAP explains raw class evidence, not the timing rule. Unknown, ambiguous, gap and AI-only cases can only recommend Log. Block requires agreement on a target and remains simulated. Keep the original report read-only and record analyst decisions separately by clip and timestamp. No live actions, database writes or dashboard changes occur.

## Viva

- Why can a correct raw prediction be missed? The conformal set may be empty, so the model abstains.
- Why verify both directions? A missing reply can reflect the observation point or flow window.
- Why review a beacon? Benign software can poll on a regular schedule.

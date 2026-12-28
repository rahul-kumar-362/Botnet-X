# Botnet-X

A local network monitoring and incident review console. Open a flagged connection, inspect the evidence, compare activity across IP endpoints and record a decision. The browser starts with sample data. You choose when to connect to a private workspace.

**0.11.0 · Local pilot.** Rules raise live incidents. AI runs in shadow mode. Quarantine is simulated. Keep the service on loopback.

[Read the v0.11 guide](docs/v11.md) for protocol-aware live detection, native validation and training, and the limits of the current release.

[Read the v0.10 guide](docs/v10.md) for hourly alerts, write recovery, and the offline UDP study.

[Read the v0.9 guide](docs/v09.md) for the sensor self-test, grouped retries, UDP direction, capture limitations and results of the new offline protocol study.

## Using this GitHub checkout

[Browse the release history, lessons and diffs](docs/history.md) · [Build and test from source](docs/development.md)

For a fresh clone, follow **Fresh installation** below. On Windows run `start.cmd` first. The upgrade launcher, Preview.html and pre-trained research bundles are packaged ZIP features. A GitHub source download omits those generated files. The dashboard can run with sample data and the local sensor supports rule-only monitoring.

## Upgrade from 0.7 through 0.10 on Windows

[Follow these steps](START-HERE.txt). Extract the release separately, stop the old collector and server, then drag the original installation folder onto **launch-v11.cmd**. Check the location and accept the backup. Your original environment, model, keys and database stay in that installation. Ordinary monitoring and reviews continue to write records there.

The Windows launcher checks exclusive collector access and local TCP app lookup before capture. After a normal stop, check the delivery summary in the original data folder. The [session report guide](docs/v08.md#session-reports) explains the three possible results.

Open **Preview.html → Review desk** for a working example without installing anything. Use **Model lab → Protocol study** to see how the experimental models performed outside their training sources. The [0.8 guide](docs/v08.md) covers the new dashboard, checks, study and pilot plan.

The [0.7 guide](docs/v07.md) explains the held-out results, known weaknesses, data provenance, export and optional Colab run. The older [v0.6 experiments](docs/v06.md) remain available in the connected Model lab. The offline candidates do not trigger incidents. Use diagnostics.cmd for the active model.

## Fresh installation

Install **Python 3.12** and **Node.js 22.12+** with npm. Extract the release, or use a matching source checkout.

| Platform | Start |
| --- | --- |
| Windows | Double-click **start.cmd**. Install the Python launcher when installing Python. |
| Linux / macOS | Run **sh start.sh** from the repository root. Set PYTHON to your Python 3.12 executable if needed. |
| Docker Compose | Run **docker compose up --build -d** and open [localhost](http://127.0.0.1:8765). |

First launch downloads dependencies, builds the UI and creates local role keys. Later launches reuse that installation until inputs change. In Demo mode, open **Periodic connections**, choose **Investigate**, and add a note. The demo is illustrative and resets on reload. No sensor is started by the launcher.

### Monitor an installed Windows computer

After initial setup, check that a collector is not already running. With Npcap installed, open **monitor.cmd**. Choose the number beside an authorized network adapter. Press Y to include the local Windows executable name when a TCP socket can be matched, or press Enter to skip app lookup. At the separate diagnostics prompt, press Y only if you want a private local sample of up to 2,000 flow summaries. Press Enter to skip. The launcher uses the existing Python environment and built UI. After a source update, use **start.cmd** once to build the UI unless the update already includes a matching web/dist.

Open the private **Live sensor** workspace using the analyst key from `data/access.json`. Keep this key private. The console and collector run in separate windows. To stop, press Ctrl+C in the collector window and wait for its final delivery report. Then stop the server with Ctrl+C. Keep both running while you review live traffic. If only the collector was stopped, open monitor.cmd again. It can offer to reuse a verified, idle 0.11 console. See [recovery and simulation limits](docs/operations.md#collector-recovery).

| Where | What you can check |
| --- | --- |
| Overview | Expand **Collector health** to check delivery, queue drops and diagnostic progress. See the adapter address and gateway |
| Review desk | Group repeated activity, compare with earlier traffic and inspect one flow at a time |
| Devices | Local-range, other and group addresses. Add optional IP labels for the current browser session |
| Traffic | Matched Windows TCP applications, regular connections, repeated failures and per-flow evidence |
| Response | Preview the recent impact of a specific 15-minute outbound TCP simulation and withdraw it |
| Model lab | Compare flag counts and standard deviations on matched TCP windows. Inspect why the model abstained. **Export counts** includes the latest collector report |

A sensor observes the traffic visible to its selected adapter. Other clients on a home router may be invisible. Quarantine remains a simulation. See [the operating guide](docs/operations.md) for privacy, review and troubleshooting.

The [offline evaluation guide](docs/research.md#testing-unseen-bot-traffic) includes a day-held-out Bot test and a feature comparison. Investigate missed replies with the collector counters visible. Driver loss remains unknown.

### Try a real import without capturing your network

Keep the server running. Open another terminal at the project root. Choose one command.

~~~sh
# Windows
.venv\Scripts\python.exe capture.py --zeek examples/connections.ndjson

# Linux or macOS
.venv/bin/python capture.py --zeek examples/connections.ndjson

# Docker
docker compose exec console python capture.py --zeek examples/connections.ndjson
~~~

1. Read **only the analyst value** from the private file `data/access.json`. In Docker, run `docker compose exec console python -c "import json; print(json.load(open('data/access.json'))['analyst'])"` in a private terminal. Never paste keys into issues or screenshots.
2. Click **Demo mode**, enter that key and choose **Replay**. The example contains 18 synthetic Zeek-format observations. The backend computes the detections during import.
3. Open **Coordinated periodic traffic**. Review the three-host evidence, open a peer on the network map, and try an investigation note. Reconnect after a refresh to see persisted changes.

### Choose a workspace

| Mode | Data | What it means |
| --- | --- | --- |
| Demo | Browser-generated example | Explore without credentials. All actions are temporary. |
| Replay | Imported Ethernet PCAP, Zeek JSON Lines, or labelled CIC feature records | Persistent review anchored to the latest recorded flow. Separate from live events. |
| Live | Recently received sensor observations | Persistent review, refreshed every five seconds outside dialogs. No recent traffic means coverage is unknown. |

### Local operations

Use your virtual environment's Python for commands below. Run the console as an ordinary user. Give packet capture permissions only to a dedicated sensor on a network you administer or have permission to observe. The sensor accepts a separate `BX_SENSOR_KEY` environment variable. Windows live capture also requires a working Npcap installation.

~~~sh
python capture.py --pcap authorized-ethernet.pcap
python capture.py --zeek conn.ndjson
python capture.py --iface eth0
~~~

The live collector requires Ethernet IPv4 TCP/UDP traffic and a suitable interface. It observes only what reaches that interface. It does not discover all devices on a switched network. No packet payloads are stored in the incident database. Observed byte totals for packet capture count transport payload, not wire traffic. The IP endpoint total includes remote Internet peers, not just LAN clients. Addresses, metadata, notes and exported files can be sensitive.

## How decisions are made

~~~mermaid
flowchart LR
  A[Packet capture / PCAP] --> B[Features and observed TCP reply state]
  B --> C[Capture evidence policy]
  B --> D[Optional CIC model in shadow]
  R[CIC feature replay] --> E[Classifier and novelty gate]
  Z[Zeek replay] --> F[Research rules and behaviour]
  E --> F
  C --> H[SQLite or PostgreSQL]
  D --> H
  F --> H
  H --> I[React investigation console]
  I --> J[Notes and simulated response]
  J --> H
~~~

The live capture policy flags observed unsuccessful TCP connection patterns, sustained SYN-rate evidence and local watchlist matches. Successful web connections to many servers, partial packet windows, periodic traffic and model novelty alone do not create live incidents. The watchlist reads one IP per line from `data/indicators.txt` at startup. The trained CIC model remains available for feature replay with its TreeSHAP and expected-cost evidence. On captured traffic it runs in **shadow mode**, providing diagnostic scores without creating incidents or recommending quarantine. Capture feature parity and live accuracy have not been established. A flag is a reason to investigate, not proof of compromise. An unflagged flow is not guaranteed safe. See the operations guide for the current-policy filter and optional diagnostics.

- [Operations, permissions, backup and limitations](docs/operations.md)
- [Model training, evaluation and research scope](docs/research.md)
- [Build, test and host the static demo](docs/development.md)

## Origin

The feature schema, rules, temporal tracker, classifier, cost model and evaluation code are adapted from [BotShield](https://github.com/rahul-kumar-362/BotShield-Anti-Botnet-IDS/tree/1a347b685bc602d69b9b45b760f671235da0c8a9). Botnet-X is developed independently in this repository. The original dataset and model binaries are not bundled. No previous benchmark is represented as a measurement of this version.

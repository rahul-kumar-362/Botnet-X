# Botnet-X

A local network monitoring and incident review console. Open a flagged connection, inspect the evidence, compare activity across IP endpoints and record a decision. The browser starts with sample data. You choose when to connect to a private workspace.

**0.5 · Local preview · TCP diagnostics and response simulation** · No cloud account or paid API required. Quarantine is a simulation. Keep the service on loopback. This build has not been validated for unattended production use.

## Upgrading from 0.4 on Windows

**Compare before installing.** Extract the full update to a separate folder. Keep your current collector and dashboard running. In File Explorer drag your existing, trusted Botnet-X installation folder (the one containing monitor.cmd, .venv, data and models) onto **check-baseline.cmd** in the extracted update. Pick the number beside the exact sample name recorded in Collector health. Check the output path for the new comparison JSON. A second capture is unnecessary if the saved sample is complete. The report stays in the existing data directory. The helper uses that installation’s Python and trusted active model. It does not replace application files.

**Install when you can pause monitoring.**

The 0.5 update preserves the existing database, model and sensor configuration. There are no new Python dependencies. Leave both windows open until you have the update ready. During the update, monitoring will pause. Stop the collector first and allow final delivery, then stop the server. Back up the installation privately. Merge the updated files into the folder containing monitor.cmd. Never remove or share data, models, or .venv. For a source-only checkout, rebuild the UI with start.cmd, then stop that server before opening monitor.cmd. The Windows package already contains the built UI.

Start **monitor.cmd** once. Confirm **Settings → Console version** shows 0.5.0 and **Overview → Collector health** shows recent delivery. Keep the dashboard and collector running. Open **Traffic → Connection patterns** to review regular exchanges and repeated failures. Each pattern is a lead for investigation. It cannot raise an incident. Review [the new experiments and their limitations](docs/research.md#version-05-experiments) before interpreting the results.

If you selected diagnostics at startup, expand **Collector health** for the exact file name. Double-click **diagnostics.cmd** in File Explorer to generate a local report without interrupting capture. **Model lab → Export counts** works without any diagnostic files.

## Start here

Install **Python 3.12** and **Node.js 22.12+** with npm. Download the [source ZIP](https://github.com/rahul-kumar-362/Botnet-X/archive/refs/heads/main.zip) and extract it, or clone this repository.

| Platform | Start |
| --- | --- |
| Windows | Double-click **start.cmd**. Install the Python launcher when installing Python. |
| Linux / macOS | Run **sh start.sh** from the repository root. Set PYTHON to your Python 3.12 executable if needed. |
| Docker Compose | Run **docker compose up --build -d** and open [localhost](http://127.0.0.1:8765). |

First launch downloads dependencies, builds the UI and creates local role keys. Later launches reuse that installation until inputs change. In Demo mode, open **Periodic connections**, choose **Investigate**, and add a note. The demo is illustrative and resets on reload. No sensor is started by the launcher.

### Monitor an installed Windows computer

After initial setup, check that a collector is not already running. With Npcap installed, open **monitor.cmd**. Choose the number beside an authorized network adapter. Press Y to include the local Windows executable name when a TCP socket can be matched, or press Enter to skip app lookup. At the separate diagnostics prompt, press Y only if you want a private local sample of up to 2,000 flow summaries. Press Enter to skip. The launcher uses the existing Python environment and built UI. After a source update, use **start.cmd** once to build the UI unless the update already includes a matching web/dist.

Open the private **Live sensor** workspace using the analyst key from `data/access.json`. Keep this key private. The console and collector run in separate windows. To stop, press Ctrl+C in the collector window and wait for its final delivery report. Then stop the server with Ctrl+C. Keep both running while you review live traffic. If only the collector was stopped, open monitor.cmd again. It can offer to reuse a verified, idle 0.5 console. See [recovery and simulation limits](docs/operations.md#collector-recovery).

| Where | What you can check |
| --- | --- |
| Overview | Expand **Collector health** to check delivery, queue drops and diagnostic progress. See the adapter address and gateway |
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

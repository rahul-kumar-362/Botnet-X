# Operating the local service

## Trust boundary

The app is intended for one trusted workstation and one server process. Default URL is http://127.0.0.1:8765. Do not open its port to the LAN or Internet. The Compose port maps only to loopback. Keep untrusted containers off the Compose network. Do not run the web application as root. Never expose data/, models/, .env, PCAP files, sensor logs or report exports on a static host.

Four random role keys are generated locally on first startup. Limit file access to the owner, including Windows ACLs. For key rotation, stop the service, securely move the old file out of the application, restart and redistribute keys privately. Browser keys are in memory. Reload or disconnect to end the browser session. Audit entries identify a role, not an individual person. A role key cannot provide individual accountability or two-person separation.

| Role | Permissions |
| --- | --- |
| viewer | Read observations, reports, incidents and audit history |
| analyst | Viewer plus review, notes, simulation requests and withdrawal |
| admin | Analyst plus approval of quarantine simulations |
| sensor | Submit flow observations and collector health |

API requests use an Authorization header with the Bearer scheme. GET /health checks database connectivity. GET /api/overview/live and /api/overview/replay return snapshots. GET /api/incidents/{id} returns retained evidence. POST to the same incident path with JSON fields action, version and optional note. Stale versions return 409. POST /api/flows/live or /api/flows/replay requires JSON matching Flow in core/detector.py. Live timestamps are Unix seconds within 120 seconds in the past or five seconds in the future. Reuse the same uid on retries. All POST requests require Content-Length up to 16 KiB and application/json. Per-minute limits are shared by role, 6,000 sensor flow requests, 30 separately limited sensor reports to POST /api/collector/health and 300 requests per reader role. These limits are not throughput guarantees.

## Storage

By default, SQLite uses data/console.db with WAL. Optional PostgreSQL uses the SQLAlchemy psycopg driver. For Compose put BX_PG_PASSWORD in a private .env file with a long random alphanumeric value, then run:

~~~sh
docker compose -f compose.yaml -f compose.postgres.yaml up -d --build
~~~

Use the same Compose file options for future commands. PostgreSQL starts with a new database. Switching backends does not migrate history. On a native installation supply BX_DATABASE_URL as a postgresql+psycopg connection URL. The app creates missing tables on first use. Existing schema upgrades require a separate migration plan. Back up before updating.

~~~sh
python manage.py backup data/snapshot.db
python manage.py restore data/snapshot.db data/recovered.db
~~~

Both commands verify SQLite integrity and refuse to overwrite a file. To recover, stop the service, preserve the old database and corresponding WAL/SHM files together, then move the verified restored file to data/console.db. Start the service and verify a known incident. For PostgreSQL use pg_dump and restore to a new database with pg_restore, then test before switching. Back up trusted model files and local configuration separately. Store backups encrypted and restrict access. Do not use docker compose down -v unless you intend to erase the volumes.

The local database grows until you prune. Run `python manage.py prune live --days 30` to preview counts without deleting records. Check the source and cutoff. After a verified backup, `python manage.py prune replay --days 30 --apply` permanently removes replay flows older than 30 days by event timestamp. Summaries, latest evidence, addresses and audit notes remain. This is not a complete privacy erasure. Pruning also removes old idempotency keys.

## How to interpret coverage

[Review desk](v08.md) uses a separate fixed one-hour snapshot with up to 5,000 recent and 10,000 comparison records. Select Refresh snapshot to include new flows. The following limits apply to the original overview views.

- The traffic selector affects metrics, topology and charts. Incident views use the latest 200 cases with unresolved cases first, across all dates. Cards, flow rows, app-filtered charts and topology sample the latest 1,000 observations of the last hour. The unfiltered activity chart uses five-second totals for the selected period and visible policies. Timelines show 50 recent retained events. Audit views show the last 100 entries. The data export is a snapshot, not a backup.
- Presentation mode hides addresses, session labels, application names and notes in the UI. It is not access control. The browser still receives private data. JSON export is disabled while masking.
- A source and finding under the same detection policy within ten minutes merge into an unresolved incident. New events after resolution open a fresh incident. Temporal state lives in memory and resets after a restart. A large timestamp reversal also resets replay tracking. Review imports in timestamp order. Re-importing the same file creates new observations. Recordings share the replay workspace.
- The trackers retain at most 1,024 records per source and 4,096 sources. The CIC and Zeek replay research tracker keeps its original temporal behaviour. Live and packet-capture replay instead use capture-v2, based on observed TCP attempts. Responses do not count as failed attempts; partial windows and UDP lack equivalent handshake evidence. Periodic responded connections are context only. Failed connections can be normal or reflect lost capture packets, and the policy can miss threats that use successful connections.
- Full-feature capture uses transport payload byte counts, bounded sessions and approximate direction and timing. Zero payload bytes can describe TCP control packets. The live sensor sends queued observations in order on a separate thread. Busy links can lose traffic. Zeek import expects JSON Lines with IP byte and packet counts and bypasses ML. Never infer safety from missing observations.
- Quarantine plans and expected-cost decisions have no effect on the network. Withdraw a plan before resolving its incident. There is no operating-system firewall adapter.
- To enable local draft summaries, install and start Ollama on the same machine and set BX_OLLAMA_MODEL to a locally available model name before starting the native service. Up to eight events' findings, protocol, port, risk and model evidence go to loopback. IP addresses and notes are omitted. Verify generated text manually. The assistant cannot take actions. This integration is optional and disabled by default.

## Collector health

Update the console, web build and collector together. Keep the existing database and active model. Version 0.8 keeps the 0.7 Python dependencies and database schema. See [offline model comparison](v07.md). Run one live collector per server. Overview shows the last session reported to this server process. The dashboard counts traffic in a separate rolling sample that can include previous sessions.

- **Running** means the collector is reporting. Monitor the delivered count and last flow separately. A quiet link, wrong interface or upstream loss can leave a running collector without observations.
- **Capture gaps** indicates a queue drop, a delivery without confirmation or an early capacity flush during this session. Expand Collector health to distinguish them. Zero queue drops cannot establish complete capture. Npcap, network adapter and driver losses remain unknown.
- **Heartbeat lost** means the server has not received an update for 20 seconds while the collector was running or draining. Check the collector window. **Finishing** means queued work is draining. **Stopped** or **Collector failed** ends that session. Reports normally arrive every five seconds, stay in memory and clear on server restart. After a forced stop the last report may be incomplete.
- **Diagnostics** shows the number of local summaries saved if enabled. Windows monitor.cmd asks at startup and prints the exact data/live-baseline-*.jsonl filename. A freshly opened file stays empty until the first flow closes. Each line is flushed as it is written. A file write error is reported separately. Monitoring continues after 2,000 summaries. Diagnostics include locally completed flows even if the sender queue dropped one. They are private and are never automatically submitted for training.

Live capture decodes Ethernet IPv4 TCP/UDP headers into a queue of 8,192 entries. A single worker assembles up to 8,192 flows and 131,072 buffered packet summaries. It splits individual flows at 4,096 packets or 60 seconds and closes idle windows after five seconds. A separate queue holds up to 512 observations for ordered delivery. When a running queue is full, new items are dropped and counted. Recent queue loss adds context to flows for 90 seconds. Sending retries reuse the same observation ID. Persistent delivery failure stops capture and reports unconfirmed rows when the server is reachable.

For a fan-out or port-sweep alert, check the separate no-reply, reset and responded counts for distinct targets. An older reply or failure cannot replace a newer result. A case can contain many more observations than distinct targets. Traffic offers **Periodic only** when regularly spaced successful exchanges appear. Such traffic can include scheduled software. Timing alone never opens a case.

## Capture-v2 rollout

Stop the collector before stopping the service. Back up the database and update the backend, collector and frontend together. Restart both. Previously retained observations and incidents are not deleted or relabelled. Live views show current-policy records by default; use **Show earlier records** to inspect previous-policy results, and use the time selector for fresh activity. The counts refer to the bounded snapshot rather than all historical records. Review previous alerts before making response decisions.

The IP endpoint card counts observed unique source and destination addresses. Local/private address classification is not a router inventory. A workstation capture cannot enumerate all Wi-Fi clients.

For optional diagnostic sampling on a network you administer, use:

~~~sh
python capture.py --iface eth0 --diagnostics data/live-baseline.jsonl
~~~

The diagnostic file is created locally (use a new filename each time). It contains up to 2,000 observations with protocol, observed reply state, numeric flow features and an optional first-packet TCP flag mask. It omits addresses, application names, absolute timestamps, credentials and packet payloads. Keep it private; traffic characteristics can still be sensitive. A normal-activity sample is not proof that traffic is benign, and must not be automatically used as a training label.

## Device context and Windows app matching

Version 0.2 adds a flow_reviews table on startup without replacing any existing table. Back up first. No retraining or new Python dependencies are needed for an existing installation. Update the collector, service and built frontend together. Restart the sensor if you change networks or renew your IP address. Adapter configuration is sampled at collector startup.

The interface address and default route come from Scapy for the selected IPv4 adapter. A gateway is listed only if the routing table provides a matching default route. The gateway can appear under Devices even if it has no observed flow. A group address may refer to multiple recipients. Local-range addresses can belong to infrastructure, virtual adapters or forwarded traffic. Session labels are manual hints tied to an IP. They disappear on reload or workspace switch and can become stale if the address is reassigned. Use your router's client inventory to verify a phone or other device before labelling it.

Run the installed **monitor.cmd** launcher, or pass `--apps` alongside `--iface` when starting capture.py in a second Windows terminal. Without the flag, no application lookups are attempted. Matching uses the local Windows IPv4 TCP owner table for both endpoint addresses and ports. The executable file name is stored only for a successful lookup. Remote programs, UDP owners and browsing history are not inferred. Table snapshots and process names are cached briefly. Short sessions, process exit, permission restrictions, tuple reuse and missed packets can prevent or misattribute a match. Treat this metadata as a clue, never proof of identity. Do not elevate the whole console to increase matches.

App names, adapter addresses, gateway metadata and labels from the model review workflow may be sensitive. Local observations, incident evidence and raw JSON exports can include them. Process paths and IDs stay out of the observation schema. The optional feature-only diagnostic file omits app and interface details. The collector never queries remote devices for identities. The opaque role keys must stay private. Halting capture does not delete historical records.

## Model review workflow

Select **Model lab** in Live. Check the selected time window, the number of eligible scores and the actual rule-alert count. Only newly scored packet observations with prediction sets for the active model and policy qualify for the queue. Older records continue to appear in Traffic. The displayed sample is time-filtered after the hourly 1,000-record cap. To review a specific app, select it in Traffic, open a flow and check the timestamps and socket attribution. The chart and rows both follow the application selection.

Analyst and admin roles may mark an individual eligible flow as expected or a confirmed threat when independent evidence supports it. Leave uncertain observations unreviewed. Clear a mistaken label in the same drawer. Concurrent changes are version-checked. The last label, reviewer role and time are stored locally for each reviewed observation. This is separate from incident resolution. Pruning the underlying live flow also removes its review. Retained review totals cover all dates for the active model and policy. Export counts provides a summary without addresses, app names or individual records.

## Reviewing connection patterns

Open **Overview → Connection patterns** or **Traffic**. The server keeps a separate in-memory review list across all apps for 30 minutes. It is independent of the selected chart window, app filters and the latest 1,000 dashboard flows. The counters below the explanations are cumulative for this collector session. A new session or server restart clears the list. A reported gap on an observation clears tracking history. Unreported driver losses remain possible.

The checks use outgoing IPv4 TCP attempts tied to this sensor. The group key includes source, destination, service port and the estimated local app when available. Incomplete app matches can split evidence. Connections to the sensor itself and its known gateway are excluded. The service counts a submitted flow once per committed identifier. It estimates start times from end time and duration.

- Regular exchanges require eight connections with replies and nonzero payload in each direction spanning at least three minutes. The median gap must be 15–240 seconds. At least six of seven gaps must fall within 20% of the median, with no gap under half or over 2.2 times that median. At least six of eight total payload sizes must fall within 40% of their median. Check backups, polling, sync and updates.
- Repeated failures require at least six unanswered or reset attempts to one service over 60–600 seconds. There must be at least three groups separated by 20 seconds or more. A reply ends that run. A recent matched episode can still show a later reply. Check connectivity, retries and sensor drops before escalating.
- Histories are bounded to 4,096 keys for each check, eight successful exchanges and up to 64 attempts per key. Only the latest matching record per kind and key is shown, capped to 25 rows overall. An irregular new exchange may clear a periodic match. Age and capacity limits can remove evidence. No match does not establish safety.

The rules that open incidents remain separate. A retry pattern to one service is different from a fan-out incident across several targets. Treat app names as estimates. A monitoring session cannot establish who else is on the router. No network action is taken.

## Private diagnostic comparison

Keep the collector and server open. Expand **Overview → Collector health**. In a session started with monitor.cmd and diagnostics enabled, this shows the exact generated name outside presentation mode. Custom paths stay in the terminal. An empty sample can occur before the first completed flow. If the sample is still being written, wait for 2,000 rows for a stable summary. A stopped shorter sample can also be used.

Double-click **diagnostics.cmd** separately in the project folder. It lists original timestamped monitor samples in data, newest first. Check the date and size, then enter the matching number. It uses the current active trusted model and writes data/comparison-*.json. The Windows helper requests that Explorer select the finished report. The terminal always prints its location. Repeating the operation creates another report. Older manually named files stay accessible via the offline CLI in the research guide. No sample is fabricated when missing. The summary records the sample and report times, model identifier and aggregate counts. Raw samples can still reveal traffic characteristics. Keep them private.

An active sample includes the first 2,000 completed observations from its session. **Model lab → Export counts** summarizes the selected part of the latest 1,000 hourly observations and includes a separate pattern count for 30 minutes. These numbers can differ. The counts export omits addresses, app names and diagnostic filenames. The ordinary Overview export contains sensitive data.

## Collector recovery

If the dashboard shows Running with recent activity, leave it and the collector open. To analyze an existing file, open diagnostics.cmd separately. There is no need to interrupt capture.

If collection has stopped but the 0.10 dashboard is still open, repeat the launch-v10.cmd command you used to start it. On a standalone 0.10 installation use monitor.cmd. Before asking to reuse it, the launcher checks a fresh, version-specific HMAC challenge against the installation's sensor key. No bearer token is sent for this check. The unprivileged loopback endpoint returns a busy indication and a proof. This check helps prevent accidental attachment to a different listener. Keep the machine and local accounts trusted. The check cannot protect against a compromised workstation or a replacement process after verification.

Answer Y to restart only the collector, choose the adapter and select the two optional settings again. The Windows collector holds an exclusive byte-range lock on data/collector.lock while running. The file may remain after exit. Leave it in place. The lock is scoped to one installation. A running or draining heartbeat, including a stale one, prevents automatic reuse. Check the existing windows. For a stale session whose collector has exited, stop the known dashboard, then run monitor.cmd once. Older versions cannot answer the challenge. Never terminate an unidentified process.

## Live response simulation

The incident drawer uses the latest event at proposal time. Eligible evidence is an outbound sensor TCP attempt with an observed state, a known gateway and a public IPv4 destination. The sensor address, gateway, partial records, reported capture gaps, unsupported collectors and nonpublic targets are excluded. Verify the observed asset manually. Local IPs can be reassigned.

The preview estimates impact on all applications using the same source, destination and TCP port in up to 1,000 recent live records from the last hour. App names are estimates. This preview can be empty on a historical case. It only describes past observations. Presentation mode hides addresses and disables new proposals and approvals in the UI.

Analysts and admins may propose or withdraw. An admin can approve a pending simulation. The server freezes the scope, checks the case version and rejects a changed destination at approval. Approval begins a new 15-minute window. Proposals also expire after 15 minutes. Expiry is checked on the next live overview, incident read or incident change and logged once. Reopen a stale drawer to refresh its snapshot. Withdrawing or expiring clears the plan without resolving the case. Older unscoped plans must be withdrawn before starting again. Scope and sampled counts enter the private audit log. No firewall rule, quarantine command or background task is installed.

For Docker deployments use Model lab to inspect the included aggregates or import comparison JSON. The private session scoring action requires a native loopback connection with the model files and diagnostic on the same machine. Use compare-v07.cmd on Windows.

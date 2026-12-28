import { useState } from "react";
import {
  ArrowRight,
  AppWindow,
  CircleHelp,
  Globe2,
  Laptop,
  Network,
  Router,
  Radio,
  Pencil,
  Smartphone,
  Monitor,
  Check,
  X,
  Download,
  ChevronRight,
} from "lucide-react";
import {
  CollectorHealth,
  Rhythms,
  EventRow,
  Review,
  Sensor,
  Validation,
  ago,
  bytes,
  date,
  localRange,
  save,
} from "./data";

type IP = (address: string) => string;
type Host = { addr: string; rows: EventRow[]; risk: number; volume: number };
export type Labels = Record<string, { name: string; kind: string }>;
export const isGroup = (s: string) =>
  s.startsWith("ff") ||
  s === "255.255.255.255" ||
  (!s.includes(":") && +s.split(".")[0] >= 224 && +s.split(".")[0] <= 239);
export function deviceRole(a: string, sensor?: Sensor) {
  if (a === sensor?.address) return "Sensor computer";
  if (a === sensor?.gateway) return "Default gateway";
  if (isGroup(a)) return "Group address";
  if (localRange(a)) return "Local-range peer";
  return "Other IP address";
}
export const observedSensor = (events: EventRow[]) =>
  events.find((e) => e.identity)?.identity;
export const appStatus = (e: EventRow, mask: boolean) => {
  if (!e.identity) return "No app data";
  if (e.identity.app) return mask ? "Hidden app" : e.identity.app;
  return {
    off: "Lookup off",
    unsupported: "Windows only",
    unavailable: "Lookup unavailable",
    unmatched: "Unknown",
    restricted: "Restricted",
    other: "Other endpoint",
    datagram: "UDP · unknown",
    matched: "Unknown",
  }[e.identity.lookup];
};
export const hasLoss = (h: CollectorHealth) =>
  !!(
    h.packet_drops ||
    h.flow_drops ||
    h.unconfirmed ||
    h.early_flushes ||
    h.fragments ||
    h.incomplete_frames
  );

export function collectorStatus(h: CollectorHealth) {
  if (h.stale) return "Heartbeat lost";
  if (h.phase === "stopped") return "Stopped";
  if (h.phase === "failed") return "Collector failed";
  if (h.phase === "draining") return "Finishing";
  return hasLoss(h) ? "Capture gaps" : "Running";
}

function SessionHealth({
  mask,
  h,
  offline,
}: {
  mask: boolean;
  h: CollectorHealth;
  offline: boolean;
}) {
  const summary = offline ? "Last report" : collectorStatus(h);
  const diagnostics = h.diagnostic_error
    ? "Write failed"
    : h.diagnostics == null
      ? "Off"
      : h.diagnostics.toLocaleString() + " / 2,000";
  const entries = [
    ["IPv4 TCP/UDP packets", h.packets],
    ["Flows delivered", h.delivered],
    ["Packet queue drops", h.packet_drops],
    ["Flow queue drops", h.flow_drops],
    ["Unconfirmed flows", h.unconfirmed],
    ["Forced early flushes", h.early_flushes],
    ["Packet queue · now / peak", h.packet_queue + " / " + h.packet_peak],
    ["Flow queue · now / peak", h.flow_queue + " / " + h.flow_peak],
    ["Peak packet wait", h.max_lag_ms + " ms"],
    ["Skipped IPv4 TCP/UDP fragments", h.fragments ?? "Unknown"],
    ["Incomplete or invalid frames", h.incomplete_frames ?? "Unknown"],
    ["IPv6 frames outside scope", h.ipv6_seen ?? "Unknown"],
  ] as const;
  return (
    <details className="sessionHealth">
      <summary>
        <span>
          <ChevronRight size={15} /> Collector health <b>{summary}</b>
        </span>
        <span>
          Queue drops{" "}
          <b>
            {h.packet_drops} packets · {h.flow_drops} flows
          </b>
        </span>
        <span>
          Diagnostics <b>{diagnostics}</b>
        </span>
      </summary>
      <div className="healthMetrics">
        {entries.map(([label, value]) => (
          <div key={label}>
            <small>{label}</small>
            <b>{value.toLocaleString()}</b>
          </div>
        ))}
      </div>
      <p>
        Session totals · {Math.floor(h.seconds / 60)} min {h.seconds % 60} s at
        last report. Only losses inside Botnet-X are counted. Adapter and driver
        losses are unknown.
      </p>
      {!!(h.incomplete_frames || h.fragments) && (
        <p>
          Some frames could not be counted as complete observations. Check the
          adapter and capture settings before interpreting missing replies.
        </p>
      )}
      {!!h.ipv6_seen && (
        <p>
          IPv6 traffic was visible on the adapter. This sensor analyzes IPv4 TCP
          and UDP only.
        </p>
      )}
      {h.diagnostics != null && (
        <p>
          {h.diagnostic_file && !mask ? (
            <>
              Private sample ·{" "}
              <code style={{ overflowWrap: "anywhere" }}>
                data/{h.diagnostic_file}
              </code>
              . Open <b>diagnostics.cmd</b> to compare this file locally.{" "}
            </>
          ) : (
            "Private sample · Check the collector window for the file name. "
          )}
          Collection continues after 2,000 rows. Keep both windows open.
        </p>
      )}
    </details>
  );
}

export function Coverage({
  health,
  offline,
  events,
  hosts,
  ip,
  mask,
  online,
  onDevices,
  onApps,
  onModel,
  hasModel,
  onHelp,
}: {
  events: EventRow[];
  hosts: Host[];
  ip: IP;
  health?: CollectorHealth | null;
  offline: boolean;
  mask: boolean;
  online: boolean;
  hasModel: boolean;
  onDevices: () => void;
  onApps: () => void;
  onModel: () => void;
  onHelp: () => void;
}) {
  const sensor = observedSensor(events);
  const peers = hosts.filter(
    (h) => h.addr !== sensor?.address && h.addr !== sensor?.gateway,
  );
  const local = peers.filter((h) => localRange(h.addr)).length;
  const groups = peers.filter((h) => isGroup(h.addr)).length;
  const apps = new Set(events.map((e) => e.identity?.app).filter(Boolean));
  const lookup = events.find(
    (e) => e.identity && !["other", "datagram"].includes(e.identity.lookup),
  )?.identity?.lookup;
  return (
    <section className="panel coverage">
      <div className="coverageHead">
        <div className="coverageIcon">
          <Laptop size={24} />
        </div>
        <div className="coverageTitle">
          <h2>{sensor ? "Sensor computer" : "Monitoring coverage"}</h2>
          <small>
            {sensor
              ? [
                  sensor.platform === "Darwin" ? "macOS" : sensor.platform,
                  ip(sensor.address),
                  sensor.gateway
                    ? "Gateway " + ip(sensor.gateway)
                    : "Gateway unknown",
                ].join(" · ")
              : "Waiting for interface details from the live collector"}
          </small>
        </div>
        <button className="helpLink" onClick={onHelp}>
          <CircleHelp size={16} />
          What’s monitored?
        </button>
      </div>
      <div className="coverageGrid">
        <button onClick={onDevices}>
          <Network />
          <span>
            <b>
              {local} other local-range {local === 1 ? "IP" : "IPs"}
            </b>
            <small>
              {peers.length - local - groups} other peers · {groups} group{" "}
              {groups === 1 ? "address" : "addresses"}
            </small>
          </span>
          <ChevronRight />
        </button>
        <button onClick={onApps}>
          <AppWindow />
          <span>
            <b>
              {mask
                ? "App names hidden"
                : apps.size
                  ? apps.size + " matched " + (apps.size === 1 ? "app" : "apps")
                  : lookup === "off"
                    ? "App lookup off"
                    : "No app matches"}
            </b>
            <small>Windows TCP activity</small>
          </span>
          <ChevronRight />
        </button>
        <button onClick={onModel}>
          <Radio />
          <span>
            <b>{online ? "Monitoring only" : "Coverage unknown"}</b>
            <small>
              {hasModel ? "AI in shadow mode" : "No active AI model"} · No
              blocking
            </small>
          </span>
          <ChevronRight />
        </button>
      </div>
      {health && <SessionHealth mask={mask} h={health} offline={offline} />}
    </section>
  );
}
export function Directory({
  hosts,
  sensor,
  ip,
  filter,
  find,
  anchor,
  mask,
  labels,
  update,
  focus,
}: {
  hosts: Host[];
  sensor?: Sensor;
  ip: IP;
  filter: string;
  find: React.ReactNode;
  anchor: number;
  mask: boolean;
  labels: Labels;
  update: (labels: Labels) => void;
  focus: (a: string) => void;
}) {
  const [scope, setScope] = useState("Local");
  const [editing, setEditing] = useState("");
  const [kind, setKind] = useState("Device");
  const [name, setName] = useState("");
  const group = (a: string) =>
    isGroup(a)
      ? "Group"
      : localRange(a) || a === sensor?.address || a === sensor?.gateway
        ? "Local"
        : "Other";
  const sorted = [...hosts];
  for (const addr of [sensor?.address, sensor?.gateway]) {
    if (addr && !hosts.some((h) => h.addr === addr))
      sorted.push({ addr, rows: [], volume: 0, risk: 0 });
  }
  const rank = (a: string) =>
    a === sensor?.address ? 0 : a === sensor?.gateway ? 1 : 2;
  const visible = sorted
    .sort((a, b) => rank(a.addr) - rank(b.addr))
    .filter(
      (h) =>
        (scope === "All" || scope === group(h.addr)) &&
        [
          ip(h.addr),
          deviceRole(h.addr, sensor),
          mask ? "" : labels[h.addr]?.name,
          mask ? "" : labels[h.addr]?.kind,
        ]
          .join(" ")
          .toLowerCase()
          .includes(filter.trim().toLowerCase()),
    );
  function rename(addr: string) {
    const next = { ...labels };
    if (name.trim()) next[addr] = { name: name.trim(), kind };
    else delete next[addr];
    update(next);
    setEditing("");
  }
  return (
    <section className="panel directory">
      <div className="panelhead">
        <div className="scopeTabs">
          {["Local", "Other", "Group", "All"].map((s) => (
            <button
              key={s}
              aria-pressed={scope === s}
              onClick={() => setScope(s)}
            >
              {s}{" "}
              <span>
                {s === "All"
                  ? sorted.length
                  : sorted.filter((h) => group(h.addr) === s).length}
              </span>
            </button>
          ))}
        </div>
        {find}
      </div>
      <p className="explain">
        {scope === "Local"
          ? "Only the sensor computer has a collector here. Local IPs may include gateways, virtual adapters or other devices. Check your router for connected Wi-Fi clients."
          : scope === "Group"
            ? "Multicast and broadcast destinations can reach multiple devices."
            : "Addresses come from observed connections. A server or device may use multiple addresses."}
      </p>
      {visible.map((h) => {
        const saved = mask ? undefined : labels[h.addr];
        const Icon =
          rank(h.addr) === 0
            ? Laptop
            : rank(h.addr) === 1
              ? Router
              : group(h.addr) === "Other"
                ? Globe2
                : group(h.addr) === "Group"
                  ? Radio
                  : saved?.kind === "Phone"
                    ? Smartphone
                    : saved?.kind === "Computer"
                      ? Monitor
                      : Network;
        const role = deviceRole(h.addr, sensor);
        return (
          <div className="deviceRow" key={h.addr}>
            <div className="deviceName">
              <span className="deviceIcon">
                <Icon size={18} />
              </span>
              <div>
                <b>{saved?.name || role}</b>
                <small>
                  {ip(h.addr)}
                  {saved ? " · " + saved.kind + " · Your label" : ""}
                </small>
              </div>
            </div>
            <div>
              <b>
                {h.rows.length
                  ? h.rows.length + (h.rows.length === 1 ? " flow" : " flows")
                  : "Adapter settings"}
              </b>
              <small>
                {h.rows.length
                  ? bytes(h.volume) + " · " + ago(anchor, h.rows[0].ts)
                  : "No flow in this window"}
              </small>
            </div>
            <div className="deviceActions">
              {!mask && group(h.addr) === "Local" && rank(h.addr) === 2 && (
                <button
                  className="btn"
                  onClick={() => {
                    setEditing(h.addr);
                    setKind(saved?.kind || "Device");
                    setName(saved?.name || "");
                  }}
                >
                  <Pencil />
                  Label
                </button>
              )}
              {!!h.rows.length && (
                <button className="link" onClick={() => focus(h.addr)}>
                  Connections <ArrowRight size={15} />
                </button>
              )}
            </div>
            {editing === h.addr && !mask && (
              <form
                className="deviceEdit"
                onSubmit={(e) => {
                  e.preventDefault();
                  rename(h.addr);
                }}
              >
                <input
                  aria-label="Device label"
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  placeholder="My phone"
                  maxLength={40}
                  autoFocus
                />
                <select
                  className="btn"
                  aria-label="Device type"
                  value={kind}
                  onChange={(e) => setKind(e.target.value)}
                >
                  {[
                    "Device",
                    "Phone",
                    "Computer",
                    "TV",
                    "Printer",
                    "Other",
                  ].map((k) => (
                    <option key={k}>{k}</option>
                  ))}
                </select>
                <button
                  className="btn primary"
                  type="submit"
                  disabled={!name.trim() && !saved}
                >
                  <Check />
                  {name.trim() ? "Save label" : "Remove label"}
                </button>
                <button
                  className="btn"
                  type="button"
                  onClick={() => setEditing("")}
                >
                  <X />
                  Cancel
                </button>
                <small>
                  Labels apply to this IP in this session. Addresses can be
                  reassigned.
                </small>
              </form>
            )}
          </div>
        );
      })}
      {!visible.length && (
        <p className="pad">No matching addresses in this group.</p>
      )}
    </section>
  );
}
export function Apps({
  events,
  mask,
  selected,
  choose,
}: {
  events: EventRow[];
  mask: boolean;
  selected: string;
  choose: (name: string) => void;
}) {
  const tcp = events.filter(
    (e) => e.identity && e.proto === "TCP" && e.identity.lookup !== "other",
  );
  const otherTcp = events.filter(
    (e) => e.proto === "TCP" && e.identity?.lookup === "other",
  ).length;
  const matched = tcp.filter((e) => e.identity?.app);
  const counts = new Map<string, number>();
  for (const e of matched) {
    const name = e.identity!.app!;
    counts.set(name, (counts.get(name) || 0) + 1);
  }
  const apps = [...counts].sort((a, b) => b[1] - a[1]);
  return (
    <section className="panel pad apps">
      <div className="panelhead">
        <h2>Local applications</h2>
        <small>
          {matched.length} of {tcp.length} local TCP flows matched
        </small>
      </div>
      {mask ? (
        <p>Application names are hidden in presentation mode.</p>
      ) : (
        <>
          {!tcp.length ? (
            <p>
              {otherTcp
                ? `${otherTcp} TCP windows in this sample do not match the sensor address. Check the adapter and current Windows IP. These windows cannot be assigned to local apps.`
                : "Waiting for local TCP traffic. UDP flows have no app match."}
            </p>
          ) : tcp[0].identity?.lookup === "off" ? (
            <p>
              To include executable names, restart the Windows collector with{" "}
              <code>--apps</code>.
            </p>
          ) : tcp[0].identity?.lookup === "unavailable" ? (
            <p>
              Windows could not read the TCP table. Traffic monitoring continues
              without app matches.
            </p>
          ) : tcp[0].identity?.lookup === "unsupported" ? (
            <p>Application lookup is available on Windows.</p>
          ) : (
            <p>
              Matches use a local Windows socket snapshot. Short connections or
              restricted processes can remain unknown.
            </p>
          )}
          {(!!tcp.length || !!selected) && (
            <div className="scopeTabs appTabs">
              <button aria-pressed={!selected} onClick={() => choose("")}>
                All traffic
              </button>
              {apps.map(([a, n]) => (
                <button
                  key={a}
                  aria-pressed={selected === a}
                  onClick={() => choose(a)}
                >
                  {a} <span>{n}</span>
                </button>
              ))}
              {(tcp.length > matched.length || selected === ":unknown") && (
                <button
                  aria-pressed={selected === ":unknown"}
                  onClick={() => choose(":unknown")}
                >
                  Unmatched TCP <span>{tcp.length - matched.length}</span>
                </button>
              )}
              {selected &&
                !apps.some(([n]) => n === selected) &&
                selected !== ":unknown" && (
                  <button onClick={() => choose("")}>
                    {selected} · Clear <X size={14} />
                  </button>
                )}
            </div>
          )}
        </>
      )}
    </section>
  );
}
export const assessmentText = {
  benign: "Benign class",
  class: "Attack class",
  ambiguous: "Multiple possible classes",
  unfamiliar: "Unfamiliar traffic",
};
export function ReviewBox({
  event,
  readonly,
  record,
}: {
  event: EventRow;
  readonly: boolean;
  record: (label: Review["label"]) => Promise<void>;
}) {
  const [busy, setBusy] = useState(false),
    [error, setError] = useState("");
  const review = event.review;
  const current = review?.label ?? "clear";
  return (
    <div className="reviewBox">
      <h3>Review this observation</h3>
      <p>
        Label only activity you verified independently. Leave uncertain flows
        unreviewed. Reviews never retrain the model or block traffic.
      </p>
      <small role="status">
        {current === "clear"
          ? "Unreviewed"
          : current === "expected"
            ? "Marked expected"
            : "Marked confirmed threat"}
        {review ? " · " + review.actor + " · " + date(review.ts) : ""}
      </small>
      {!readonly && (
        <div className="tools">
          {(["expected", "threat", "clear"] as const).map((label) => (
            <button
              className="btn"
              key={label}
              disabled={busy || label === current}
              onClick={async () => {
                setBusy(true);
                setError("");
                try {
                  await record(label);
                } catch (e) {
                  setError(e instanceof Error ? e.message : "Review failed");
                } finally {
                  setBusy(false);
                }
              }}
            >
              {label === "clear"
                ? "Clear label"
                : label === "expected"
                  ? "Expected activity"
                  : "Confirmed threat"}
            </button>
          ))}
        </div>
      )}
      {error && <p role="alert">{error}</p>}
    </div>
  );
}
export function PatternReview({
  patterns,
  mask,
  ip,
}: {
  patterns: Rhythms;
  mask: boolean;
  ip: IP;
}) {
  return (
    <section className="panel pad validation rhythms">
      <div className="panelhead">
        <h2>Connection patterns</h2>
        <small>Last 30 min · All apps · Review only</small>
      </div>
      <div className="patternTotals">
        <div>
          <b>{patterns.periodic}</b> Regular exchanges
        </div>
        <div>
          <b>{patterns.count - patterns.periodic}</b> Repeated failures
        </div>
        {patterns.later_data !== undefined && (
          <div>
            <b>{patterns.later_data}</b> With later two-way data
          </div>
        )}
      </div>
      <p>
        Looks for recurring outbound TCP connections to one address and port. A
        pattern can come from a scheduled app or a service outage. It cannot
        trigger a block or an incident.
      </p>
      {patterns.rows.map((r) => (
        <details
          key={JSON.stringify([r.kind, r.src, r.dst, r.port, r.app])}
          className="patternRow"
        >
          <summary>
            <strong>
              {r.kind === "periodic" ? "Regular exchange" : "Repeated failures"}
            </strong>{" "}
            · {ip(r.dst)} · TCP {r.port} ·{" "}
            {mask ? "App hidden" : r.app || "App unknown"} · {r.samples}{" "}
            attempts
          </summary>
          <p>
            {ip(r.src)} → {ip(r.dst)} · {date(r.first)} to {date(r.last)} ·{" "}
            {r.span} s
          </p>
          {r.kind === "periodic" ? (
            <>
              <p>
                {r.spaced && "Two gaps were about twice the usual interval. "}
                {r.regular} of 7 gaps within 20% of the {r.interval} s median.{" "}
                {r.similar} of 8 payload totals within 40% of{" "}
                {bytes(r.typical_bytes)}.
              </p>
              <p>Gaps in seconds · {r.gaps.join(" · ")}</p>
              <p>
                Compare this timing with your app’s sync or update schedule.
                Confirm the process before deciding what it means.
              </p>
            </>
          ) : (
            <>
              <p>
                {r.bursts} groups of attempts separated by at least 20 s.{" "}
                {r.unanswered} without a visible reply,{" "}
                {r.samples - r.unanswered} reset.{" "}
                {r.data_at
                  ? "Later two-way data observed at " + date(r.data_at) + "."
                  : r.later_reply
                    ? "A later TCP handshake reply was seen. No later two-way payload was recorded."
                    : "No later reply recorded for this group."}
              </p>
              <p>
                {r.regular_bursts && (
                  <>
                    The retry groups recurred about every {r.burst_interval}{" "}
                    seconds. Scheduled retries can do this too.{" "}
                  </>
                )}
                Check network reliability and app retries. Missing packets can
                look like a failure.
              </p>
            </>
          )}
        </details>
      ))}
      {patterns.count > patterns.rows.length && (
        <p>Showing the latest {patterns.rows.length} matches.</p>
      )}
      <details className="patternRow">
        <summary>What was checked?</summary>
        <p>
          Since the session started · {patterns.eligible} exchanges with data
          both ways · {patterns.failed} failed attempts · {patterns.evictions}{" "}
          groups evicted at capacity.
        </p>
        <p>
          This list uses a separate 30-minute history on the server, independent
          of the chart and filters. Only the sensor’s own connections are
          checked, excluding the gateway. App matches are estimates. A restart
          clears the history.
        </p>
        <p>
          Regular exchanges require eight connections over at least three
          minutes. Repeated failures require at least six attempts in three
          groups over one to ten minutes. Slow, continuous or incomplete traffic
          can be missed.
        </p>
      </details>
      {patterns.gap && (
        <p>
          Capture gaps interrupted this session. Earlier patterns were cleared.
        </p>
      )}
    </section>
  );
}

export function ValidationLab({
  patterns,
  events,
  health,
  stats,
  open,
  ip,
  mask,
  minutes,
}: {
  events: EventRow[];
  stats: Validation;
  patterns?: Rhythms | null;
  health?: CollectorHealth | null;
  open: (r: EventRow) => void;
  ip: IP;
  mask: boolean;
  minutes: number;
}) {
  const [group, setGroup] = useState("All");
  const [limit, setLimit] = useState(8);
  const eligible = events.filter(
    (r) => r.assessment && r.model === stats.model && r.policy === stats.policy,
  );
  const paired = eligible.filter((r) => !!r.first_packet_assessment);
  const common = paired.filter((r) => !!r.spread_assessment);
  const spreads = {
    tcp_windows: common.length,
    raw: common.filter((r) => r.assessment === "unfamiliar").length,
    first: common.filter((r) => r.first_packet_assessment === "unfamiliar")
      .length,
    first_plus_sample_sd: common.filter(
      (r) => r.spread_assessment === "unfamiliar",
    ).length,
    changed: common.filter(
      (r) => r.spread_assessment !== r.first_packet_assessment,
    ).length,
  };
  const causes = { outside: 0, empty: 0, both: 0, unspecified: 0 };
  for (const r of eligible) {
    if (r.assessment !== "unfamiliar") continue;
    const empty = r.prediction_set?.length === 0;
    if (r.outside_reference === undefined || !r.prediction_set)
      causes.unspecified++;
    else if (r.outside_reference && empty) causes.both++;
    else if (r.outside_reference) causes.outside++;
    else if (empty) causes.empty++;
    else causes.unspecified++;
  }
  const comparison = {
    tcp_windows: paired.length,
    input_changed: paired.filter((r) => r.flag_input_changed).length,
    full_count_unfamiliar: paired.filter((r) => r.assessment === "unfamiliar")
      .length,
    first_packet_unfamiliar: paired.filter(
      (r) => r.first_packet_assessment === "unfamiliar",
    ).length,
    category_changed: paired.filter(
      (r) => r.assessment !== r.first_packet_assessment,
    ).length,
  };
  const states = ["responded", "unanswered", "refused", "partial", "datagram"]
    .map((state) => {
      const subset = eligible.filter((r) => r.capture_state === state);
      const pairs = subset.filter((r) => !!r.first_packet_assessment);
      return {
        state,
        paired: pairs.length,
        paired_full: pairs.filter((r) => r.assessment === "unfamiliar").length,
        paired_first: pairs.filter(
          (r) => r.first_packet_assessment === "unfamiliar",
        ).length,
        still_unfamiliar: pairs.filter(
          (r) =>
            r.assessment === "unfamiliar" &&
            r.first_packet_assessment === "unfamiliar",
        ).length,
        became_unfamiliar: pairs.filter(
          (r) =>
            r.assessment !== "unfamiliar" &&
            r.first_packet_assessment === "unfamiliar",
        ).length,
        total: subset.length,
        unfamiliar: subset.filter((r) => r.assessment === "unfamiliar").length,
        alerts: subset.filter((r) => r.alert).length,
      };
    })
    .filter((s) => s.total);
  const expected = eligible.filter((r) => r.assessment === "benign");
  const suggested = eligible.length - expected.length;
  const ruleAlerts = eligible.filter((r) => r.alert).length;
  const categories = ["benign", "class", "unfamiliar", "ambiguous"] as const;
  const rows = eligible.filter(
    (r) =>
      group === "All" ||
      (group === "Unreviewed" && (!r.review || r.review.label === "clear")) ||
      (group === "Reviewed" && r.review && r.review.label !== "clear") ||
      (group === "Model only" && r.assessment !== "benign" && !r.alert) ||
      (group === "Rule alerts" && r.alert) ||
      (group === "Changed result" &&
        r.first_packet_assessment &&
        r.assessment !== r.first_packet_assessment) ||
      group === r.capture_state,
  );
  const ratio = (n: number, d: number) =>
    d
      ? n + " / " + d + " · " + ((100 * n) / d).toFixed(1) + "%"
      : "No labels yet";
  const breakdown = categories.map((k) => ({
    category: k,
    flows: eligible.filter((e) => e.assessment === k).length,
  }));
  return (
    <>
      <section className="panel pad validation">
        <div className="panelhead">
          <h2>Live model comparison</h2>
          <button
            className="link"
            disabled={mask}
            onClick={() =>
              save("botnet-x-validation", {
                generated_at: new Date().toISOString(),
                minutes,
                eligible: eligible.length,
                rule_alerts: ruleAlerts,
                model_review_suggestions: suggested,
                breakdown,
                capture_states: states,
                first_packet_experiment: comparison,
                spread_experiment: spreads,
                unfamiliar_reasons: causes,
                pattern_counts_30min: patterns
                  ? {
                      periodic: patterns.periodic,
                      later_data: patterns.later_data,
                      regular_retries: patterns.regular_retries,
                      spaced: patterns.spaced,
                      retry: patterns.count - patterns.periodic,
                      gap: patterns.gap,
                      evictions: patterns.evictions,
                    }
                  : null,
                retained_reviews: stats,
                collector_session: health
                  ? { ...health, diagnostic_file: undefined }
                  : null,
                collector_scope:
                  "Last collector report. Session counters and sample counts cover different intervals. Driver losses are unknown.",
                scope:
                  "Active model and policy, eligible live sensor observations in the selected window of the hourly sample. Reviews cover retained observations. User labels are not a representative test set.",
              })
            }
          >
            <Download size={15} />
            Export counts
          </button>
        </div>
        <p>
          The model suggests review for an attack class, an unfamiliar flow or
          several possible classes. Only the live rules can raise an incident. A
          suggestion alone is inconclusive.
        </p>
        <div className="valStats">
          <div>
            <small>Scored · last {minutes} min</small>
            <strong>{eligible.length}</strong>
          </div>
          <div>
            <small>Model would review</small>
            <strong>{suggested}</strong>
          </div>
          <div>
            <small>Rule alerts in sample</small>
            <strong>{ruleAlerts}</strong>
          </div>
        </div>
        {eligible.length ? (
          <>
            <div className="mixBar">
              {breakdown.map(({ category, flows }) => (
                <span
                  key={category}
                  className={category}
                  style={{ width: (100 * flows) / eligible.length + "%" }}
                />
              ))}
            </div>
            <div className="mixLegend">
              {breakdown.map(({ category, flows }) => (
                <small key={category}>
                  <i className={category} />
                  {assessmentText[category]} <b>{flows}</b>
                </small>
              ))}
            </div>
            <details className="patternRow">
              <summary>Why were flows unfamiliar?</summary>
              <p>
                {causes.outside} outside the model’s reference only ·{" "}
                {causes.empty} with no supported class only · {causes.both} with
                both signals · {causes.unspecified} without enough detail.
              </p>
              <p>
                Unfamiliar means the model lacks support for a decision. The
                cause can include different capture methods or normal traffic
                absent from training.
              </p>
            </details>
          </>
        ) : (
          <p>
            Waiting for newly scored packet observations from this version of
            the live collector and active model.
          </p>
        )}
      </section>
      <section className="panel pad validation">
        <div className="panelhead">
          <h2>TCP flag comparison</h2>
          <small>Shadow experiment</small>
        </div>
        {paired.length ? (
          <>
            <p>
              Unfamiliar results on the same {paired.length} TCP windows. The
              CIC-IDS-2017 comparison uses flags from the first observed packet.
              Live detection still uses full counts.
            </p>
            <div className="comparisonRows">
              {(
                [
                  ["Full counts", comparison.full_count_unfamiliar],
                  ["First packet", comparison.first_packet_unfamiliar],
                ] as const
              ).map(([name, n]) => (
                <div key={name}>
                  <span>{name}</span>
                  <div className="track">
                    <div style={{ width: (100 * n) / paired.length + "%" }} />
                  </div>
                  <b>{ratio(n, paired.length)}</b>
                </div>
              ))}
            </div>
            <p>
              Inputs changed in {comparison.input_changed} windows.{" "}
              {comparison.category_changed} classifications changed. Fewer
              unfamiliar results alone cannot establish accuracy.
            </p>
          </>
        ) : (
          <p>
            Waiting for TCP observations with first-packet flags from the
            updated collector.
          </p>
        )}
        {!!common.length && (
          <details className="patternRow">
            <summary>
              Sample standard deviation test · {common.length} paired TCP
              windows
            </summary>
            <p>
              Unfamiliar on the same windows · {spreads.raw} original ·{" "}
              {spreads.first} first packet flags ·{" "}
              {spreads.first_plus_sample_sd} first packet flags plus sample
              standard deviations.
            </p>
            <p>
              The last step changed {spreads.changed} categories. It adjusts
              packet size and timing spread in a copy of the inputs. No live
              rules or model weights change.
            </p>
          </details>
        )}
        {!!paired.length && (
          <div className="bxExplain">
            <strong>What changed on the same connections?</strong>
            <p>
              Full → First flags compares unfamiliar counts only on paired TCP
              windows. “Still unfamiliar” counts the ones outside the model’s
              coverage in both tests. Use diagnostics.cmd for a breakdown of
              which measurements differ.
            </p>
            {states
              .filter((s) => s.state === "responded" && s.paired > 0)
              .map((s) => (
                <p key={s.state}>
                  <b>TCP replies</b> · {s.paired_full - s.still_unfamiliar} left
                  the unfamiliar group. {s.became_unfamiliar} entered it. A
                  reply alone cannot establish safety.
                </p>
              ))}
          </div>
        )}
        {!!states.length && (
          <div className="scroll stateTable">
            <table>
              <thead>
                <tr>
                  <th>Observation</th>
                  <th>Flows</th>
                  <th>Unfamiliar</th>
                  <th>Full → first flags</th>
                  <th>Still unfamiliar</th>
                  <th>Rule alerts</th>
                </tr>
              </thead>
              <tbody>
                {states.map((r) => (
                  <tr key={r.state}>
                    <td>
                      {
                        {
                          responded: "TCP reply",
                          unanswered: "TCP no reply seen",
                          refused: "TCP reset",
                          partial: "Partial TCP",
                          datagram: "UDP",
                        }[r.state]
                      }
                    </td>
                    <td>{r.total}</td>
                    <td>{r.unfamiliar}</td>
                    <td>
                      {r.paired
                        ? r.paired_full +
                          " → " +
                          r.paired_first +
                          " of " +
                          r.paired
                        : "—"}
                    </td>
                    <td>{r.paired ? r.still_unfamiliar : "—"}</td>
                    <td>{r.alerts}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
      <section className="panel pad validation">
        <div className="panelhead">
          <h2>Reviewed outcomes</h2>
          <small>All retained reviews · active model and policy</small>
        </div>
        <div className="outcomeGrid">
          {(["expected", "threat"] as const).map((k) => (
            <div key={k}>
              <b>
                {k === "expected" ? "Expected activity" : "Confirmed threats"} ·{" "}
                {stats[k].total}
              </b>
              <div className="pair">
                {k === "expected" ? "Rule false alarms" : "Rule detections"}
                <b>{ratio(stats[k].alerts, stats[k].total)}</b>
              </div>
              <div className="pair">
                Model review suggestions
                <b>{ratio(stats[k].suggested, stats[k].total)}</b>
              </div>
            </div>
          ))}
        </div>
        <p>
          These rates describe only the observations you labelled. A
          representative, independently labelled test is still needed to measure
          live accuracy.
        </p>
      </section>
      <section className="panel">
        <div className="panelhead">
          <h2>Review queue</h2>
          <select
            className="btn"
            aria-label="Review queue filter"
            value={group}
            onChange={(e) => {
              setGroup(e.target.value);
              setLimit(8);
            }}
          >
            {[
              "All",
              "Unreviewed",
              "Reviewed",
              "Model only",
              "Rule alerts",
              "Changed result",
              "responded",
              "unanswered",
              "refused",
              "partial",
              "datagram",
            ].map((s) => (
              <option key={s}>{s}</option>
            ))}
          </select>
        </div>
        {rows.slice(0, limit).map((r) => (
          <button className="queueRow" key={r.uid} onClick={() => open(r)}>
            <span>
              <b>
                {ip(r.src)} → {ip(r.dst)}
              </b>
              <small>
                {date(r.ts)} · {appStatus(r, mask)}
              </small>
            </span>
            <span>
              {assessmentText[r.assessment!]}
              <small>
                {r.alert ? r.title : "No rule alert"} · {r.capture_state}
              </small>
            </span>
            <span>
              {r.review?.label === "expected"
                ? "Expected"
                : r.review?.label === "threat"
                  ? "Threat"
                  : "Unreviewed"}
              <ChevronRight size={16} />
            </span>
          </button>
        ))}
        {!rows.length && (
          <p className="pad">No matching observations in this sample.</p>
        )}
        {rows.length > limit && (
          <button className="btn more" onClick={() => setLimit(limit + 12)}>
            Show more
          </button>
        )}
      </section>
    </>
  );
}

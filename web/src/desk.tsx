import { useState, useEffect, useRef } from "react";
import {
  Download,
  RefreshCw,
  ChevronRight,
  ArrowRight,
  FolderSearch,
} from "lucide-react";
import { api, EventRow, save, bytes, clock, date } from "./data";
import { deskDemo } from "./release08";
import "./desk.css";

type Counts = Record<string, number>;
type Member = [number, number, string, string, string | null];
type Group = {
  sensor: string | null;
  src: string;
  dst: string;
  proto: string;
  port: number;
  app: string | null;
  lookup: string | null;
  model: string | null;
  prior: number;
  counts: Counts;
  states: Counts;
  first: number;
  last: number;
  members: Member[];
  volume: number;
  bins: number[];
  focus: string;
};
type Desk = {
  anchor: number;
  scanned: number;
  limited: boolean;
  prior_scanned: number;
  prior_limited: boolean;
  totals: Counts;
  states: Record<string, Counts>;
  bins: number[];
  groups: Group[];
};
const titles: Record<string, string> = {
  alert: "Rule alert",
  gap: "Capture gap",
  suggestion: "Model suggestion",
  failure: "No reply or reset",
  unscored: "Scoring unavailable",
  unfamiliar: "Unfamiliar",
  other: "Other activity",
};
const advice: Record<string, string> = {
  alert:
    "Inspect the rule evidence and incident timeline. Verify the source device before taking action.",
  gap: "Check collector health and packet drops. Recheck this activity with a complete capture.",
  suggestion:
    "Check the application and service against independent logs. The model alone cannot establish an attack.",
  failure:
    "Check the network connection, service availability and app retry logs. A missing response can also reflect capture limits.",
  unscored:
    "Check the server terminal for an inference error. Live rules were still evaluated.",
  unfamiliar:
    "Compare the app and destination with activity you recognize. Leave the flow unlabelled if you cannot verify it.",
  other:
    "Check individual observations before assigning any labels. A response alone cannot establish safety.",
};
const stateNames: Record<string, string> = {
  unanswered: "No reply seen",
  refused: "Reset",
  partial: "Partial TCP",
  responded: "TCP reply",
  datagram: "UDP",
  other: "Other",
};
const fmt = (n: number = 0) => n.toLocaleString("en-US");
const groupFilters = [
  "All groups",
  "Rule alerts",
  "Model suggestions",
  "No reply or reset",
  "UDP",
  "Capture gaps",
  "No prior match",
  "Unlabelled signals",
  "Reviewed",
  "Unfamiliar",
  "Scoring errors",
  ...Object.values(stateNames).map((v) => "State · " + v),
];
function matches(g: Group, f: string) {
  const c = g.counts;
  switch (f) {
    case groupFilters[1]:
      return c.alerts;
    case groupFilters[2]:
      return c.class || c.ambiguous;
    case groupFilters[3]:
      return g.states.unanswered || g.states.refused;
    case groupFilters[4]:
      return g.proto === "UDP";
    case groupFilters[5]:
      return c.gaps;
    case groupFilters[6]:
      return !g.prior;
    case groupFilters[7]:
      return c.pending;
    case groupFilters[8]:
      return c.expected || c.threat;
    case "Unfamiliar":
      return c.unfamiliar;
    case "Scoring errors":
      return c.errors;
    default:
      return (
        f === "All groups" ||
        Object.entries(g.states).some(
          ([k, n]) => n > 0 && f === "State · " + stateNames[k],
        )
      );
  }
}
function Bins({ bins }: { bins: number[] }) {
  const peak = Math.max(1, ...bins);
  return (
    <span
      className="bins8"
      role="img"
      aria-label={"Flows per five minutes, oldest first: " + bins.join(", ")}
    >
      {bins.map((n, i) => (
        <i
          key={i}
          style={{
            height: n ? Math.max(10, (n * 100) / peak) + "%" : "2px",
            background: n ? "var(--accent)" : "var(--line)",
          }}
        />
      ))}
    </span>
  );
}
function Summary({ d, demo }: { d: Desk; demo: boolean }) {
  const c = d.totals;
  return (
    <div className="summary8">
      <div>
        <small>Flows in scope</small>
        <strong>{fmt(c.rows)}</strong>
        <small>
          {demo ? "Illustrative traffic" : "Current policy · last hour"}
        </small>
      </div>
      <div>
        <small>Connection groups</small>
        <strong>{fmt(d.groups.length)}</strong>
        <small>
          {fmt(d.groups.filter((g) => g.prior).length)} with a prior match
        </small>
      </div>
      <div>
        <small>Rule alerts</small>
        <strong>{fmt(c.alerts)}</strong>
        <small>{fmt(c.class)} attack-class suggestions</small>
      </div>
      <div>
        <small>No reply seen</small>
        <strong>{fmt(d.states.unanswered.rows)}</strong>
        <small>{fmt(d.states.refused.rows)} TCP resets</small>
      </div>
    </div>
  );
}
function Breakdown({ d, onState }: { d: Desk; onState: (k: string) => void }) {
  const total = d.totals.unfamiliar || 0;
  const rows = Object.entries(d.states)
    .filter(([, state]) => state.rows)
    .sort((a, b) => (b[1].unfamiliar || 0) - (a[1].unfamiliar || 0));
  if (!rows.length) return null;
  const scored = (d.totals.rows || 0) - (d.totals.no_score || 0);
  return (
    <details className="break8">
      <summary>
        {scored
          ? fmt(total) + " unfamiliar out of " + fmt(scored) + " scored"
          : "No model scores"}{" "}
        · Breakdown by connection state
      </summary>
      <p>
        Counts cover this snapshot. Select a state to see matching groups,
        including their other observations. A flow can have both a rule alert
        and an unfamiliar score.
      </p>
      <div className="row8">
        <b>State</b>
        <b>Flows</b>
        <b>Unfamiliar</b>
        <b>Unscored</b>
        <b>Alerts</b>
      </div>
      {rows.map(([k, c]) => (
        <button key={k} className="row8" onClick={() => onState(k)}>
          <span>{stateNames[k]} ›</span>
          <span>{fmt(c.rows)}</span>
          <span>{fmt(c.unfamiliar)}</span>
          <span>{fmt(c.no_score)}</span>
          <span>{fmt(c.alerts)}</span>
        </button>
      ))}
      {total > 0 && (
        <p>
          {stateNames[rows[0][0]]} accounts for {fmt(rows[0][1].unfamiliar)} of{" "}
          {fmt(total)} unfamiliar observations (
          {((rows[0][1].unfamiliar / total) * 100).toFixed(1)}%). These counts
          show where the model was uncertain. They cannot measure detection
          accuracy.
        </p>
      )}
    </details>
  );
}
function countReport(d: Desk, demo: boolean) {
  const {
    scanned,
    limited,
    prior_scanned,
    prior_limited,
    totals,
    states,
    bins,
  } = d;
  return {
    format: "bx08-desk-counts",
    source: demo ? "demo" : "live",
    window_minutes: 60,
    group_count: d.groups.length,
    matched_groups: d.groups.filter((g) => g.prior).length,
    scanned,
    limited,
    prior_scanned,
    prior_limited,
    totals,
    states,
    bins,
  };
}
function Details({
  g,
  demo,
  inspect,
  busy,
}: {
  g: Group;
  demo: boolean;
  inspect: (m: Member) => void;
  busy: boolean;
}) {
  const [page, setPage] = useState(0);
  const pageSize = 6,
    c = g.counts;
  const activePage = Math.min(page, Math.ceil(g.members.length / pageSize) - 1);
  const direction =
    g.sensor === g.src
      ? "Outbound"
      : g.sensor === g.dst
        ? "Inbound"
        : "Observed";
  return (
    <section className="panel detail8">
      <div className="head7">
        <h2>Group evidence</h2>
        <span className={"tag8 " + g.focus}>{titles[g.focus]}</span>
      </div>
      <div className="route8">
        <b>{g.src}</b>
        <ArrowRight size={15} />
        <b>{g.dst}</b>
      </div>
      <small>
        {direction} · {g.proto} {g.port} · {g.app || "App unknown"}
      </small>
      <div className="time8">
        <Bins bins={g.bins} />
        <small>
          {clock(g.first)} – {clock(g.last)} · {fmt(c.rows)} flows ·{" "}
          {bytes(g.volume)}
        </small>
      </div>
      <div className="info8">{advice[g.focus]}</div>
      <dl>
        {Object.entries(g.states).map(([k, v]) => (
          <div key={k}>
            <dt>{stateNames[k]}</dt>
            <dd>{fmt(v)}</dd>
          </div>
        ))}
        <div>
          <dt>Flows with reverse packets</dt>
          <dd>
            {c.reverse || c.one_way
              ? fmt(c.reverse) +
                " / " +
                fmt((c.reverse || 0) + (c.one_way || 0))
              : "Unknown"}
          </dd>
        </div>
        <div>
          <dt>Rule alerts / model suggestions</dt>
          <dd>
            {fmt(c.alerts)} / {fmt((c.class || 0) + (c.ambiguous || 0))}
          </dd>
        </div>
        <div>
          <dt>Prior matches</dt>
          <dd>{fmt(g.prior)}</dd>
        </div>
        <div>
          <dt>Capture gaps</dt>
          <dd>{fmt(c.gaps)}</dd>
        </div>
        <div>
          <dt>Unfamiliar / unscored</dt>
          <dd>
            {fmt(c.unfamiliar)} / {fmt(c.no_score)}
          </dd>
        </div>
        <div>
          <dt>Reviewed observations</dt>
          <dd>{fmt((c.threat || 0) + (c.expected || 0))}</dd>
        </div>
      </dl>
      <h3>Individual observations</h3>
      <small>
        {demo
          ? "Read-only example · connect a live sensor to inspect flows."
          : "Highest priority first. Labels apply to one observation."}
      </small>
      {g.members
        .slice(activePage * pageSize, (activePage + 1) * pageSize)
        .map((m) => (
          <button
            key={m[0]}
            className="member8"
            disabled={demo || busy}
            onClick={() => inspect(m)}
          >
            <span>
              {clock(m[1])} · {stateNames[m[3]]}
              <small>
                {titles[m[2]]}
                {m[4] ? " · " + m[4] : ""}
              </small>
            </span>
            {!demo && <ChevronRight size={16} />}
          </button>
        ))}
      {g.members.length > pageSize && (
        <div className="pager8">
          <button
            disabled={activePage === 0}
            onClick={() => setPage(activePage - 1)}
          >
            Previous
          </button>
          <small>
            {activePage + 1} / {Math.ceil(g.members.length / pageSize)}
          </small>
          <button
            disabled={(activePage + 1) * pageSize >= g.members.length}
            onClick={() => setPage(activePage + 1)}
          >
            Next
          </button>
        </div>
      )}
    </section>
  );
}
export function ReviewDesk({
  token,
  demo,
  open,
  revision,
}: {
  token: string;
  demo: boolean;
  open: (e: EventRow) => void;
  revision: number;
}) {
  const [data, set] = useState<Desk | undefined>(
      demo ? (deskDemo as Desk) : undefined,
    ),
    [loading, setLoading] = useState(false),
    [error, fail] = useState(""),
    [filter, setFilter] = useState(groupFilters[0]),
    [q, search] = useState(""),
    [chosen, choose] = useState(-1),
    [limit, show] = useState(25),
    [sort, sortBy] = useState("priority");
  const epoch = useRef(0),
    panel = useRef<HTMLDivElement>(null);
  async function reload() {
    if (demo) return;
    const id = ++epoch.current;
    setLoading(true);
    fail("");
    try {
      const report = await api<Desk>("desk", token);
      if (id === epoch.current) set(report);
    } catch (e) {
      if (id === epoch.current)
        fail("Snapshot unavailable. Check the server and retry.");
    } finally {
      if (id === epoch.current) setLoading(false);
    }
  }
  useEffect(() => {
    void reload();
    return () => {
      epoch.current++;
    };
  }, [revision]);
  async function inspect([fid, ts]: Member) {
    const id = ++epoch.current;
    setLoading(true);
    fail("");
    try {
      const flow = await api<EventRow>("desk/flow/" + fid + "?ts=" + ts, token);
      if (id === epoch.current && !document.querySelector("dialog")) open(flow);
    } catch (e) {
      if (id === epoch.current)
        fail("Flow unavailable. Refresh this snapshot.");
    } finally {
      if (id === epoch.current) setLoading(false);
    }
  }
  const list = (data?.groups || []).filter(
    (g) =>
      matches(g, filter) &&
      [g.src, g.dst, g.proto, g.port, g.app, titles[g.focus]]
        .join(" ")
        .toLowerCase()
        .includes(q.trim().toLowerCase()),
  );
  if (sort === "count") list.sort((a, b) => b.counts.rows - a.counts.rows);
  if (sort === "last") list.sort((a, b) => b.last - a.last);
  if (sort === "bytes") list.sort((a, b) => b.volume - a.volume);
  const current =
    list.find((g) => g.members.some((m) => m[0] === chosen)) || list[0];
  function reset() {
    choose(-1);
    show(25);
  }
  return (
    <div className="desk8">
      <section className="panel top8">
        <div className="head7">
          <div>
            <h2>
              <FolderSearch size={18} />{" "}
              {demo ? "Example snapshot" : "Hourly snapshot"}
            </h2>
            <small>
              {data
                ? demo
                  ? "Sample groups · no live data"
                  : date(data.anchor) + " · Refresh to include new flows"
                : "Reading retained observations…"}
            </small>
          </div>
          <div className="tools7">
            {!demo && (
              <button className="btn" onClick={reload} disabled={loading}>
                <RefreshCw size={15} />
                {loading ? "Loading…" : "Refresh snapshot"}
              </button>
            )}
            <button
              className="btn primary"
              disabled={loading || !data || !!error}
              onClick={() =>
                data && save("v08-desk-counts", countReport(data, demo))
              }
            >
              <Download size={15} />
              Save totals
            </button>
          </div>
        </div>
        {error && (
          <p role="alert">
            {error} {data && "Showing the previous snapshot."}
          </p>
        )}
        {data && (
          <>
            <Summary d={data} demo={demo} />
            <Breakdown
              d={data}
              onState={(k) => {
                setFilter("State · " + stateNames[k]);
                search("");
                reset();
                document
                  .querySelector<HTMLSelectElement>(".desk8 .filters8 select")
                  ?.focus();
              }}
            />
            <details>
              <summary>
                Scope and coverage · {fmt(data.scanned)} rows scanned
                {data.limited ? " (capped)" : ""} · {fmt(data.prior_scanned)}{" "}
                earlier rows{data.prior_limited ? " (capped)" : ""}
              </summary>
              <p>
                Groups match sensor, source, destination, protocol, destination
                port, app lookup and model. The hour uses up to 5,000 live rows.
                Earlier matches use up to 10,000 rows from the preceding 24
                hours. Both use the current policy. No prior match may mean
                missing history. Bars show five-minute counts, oldest first.
              </p>
              <p>
                {fmt(data.totals.other_policy)} older-policy rows excluded from
                the current sample. {fmt(data.totals.no_score)} rows without a
                model assessment. Totals export covers the full snapshot and
                excludes addresses, app names, timestamps and identifiers.
              </p>
            </details>
          </>
        )}
      </section>
      {data && (
        <div className="columns8">
          <section className="panel groups8">
            <div className="filters8">
              <input
                aria-label="Search connection groups"
                placeholder="Search app, IP or port"
                value={q}
                onChange={(e) => {
                  search(e.target.value);
                  reset();
                }}
              />
              <select
                aria-label="Group filter"
                value={filter}
                onChange={(e) => {
                  setFilter(e.target.value);
                  reset();
                }}
              >
                {groupFilters.map((f) => (
                  <option key={f}>{f}</option>
                ))}
              </select>
              <select
                aria-label="Sort groups"
                value={sort}
                onChange={(e) => {
                  sortBy(e.target.value);
                  reset();
                }}
              >
                <option value="priority">Priority</option>
                <option value="count">Most flows</option>
                <option value="last">Latest</option>
                <option value="bytes">Most bytes</option>
              </select>
            </div>
            <div className="groupLabel8">
              <span>{fmt(list.length)} groups</span>
              <span>Last hour</span>
              <span>Flows</span>
            </div>
            {list.slice(0, limit).map((g) => (
              <button
                key={g.members[0][0]}
                className="group8"
                aria-pressed={g === current}
                onClick={() => {
                  choose(g.members[0][0]);
                  if (window.innerWidth < 1100)
                    panel.current?.scrollIntoView({ block: "start" });
                }}
              >
                <span className="target8">
                  <span>
                    <b>{g.dst}</b> · {g.proto} {g.port}
                  </span>
                  <small>
                    {g.app || "App unknown"} · {g.src}
                  </small>
                  <span className={"tag8 " + g.focus}>{titles[g.focus]}</span>
                </span>
                <Bins bins={g.bins} />
                <span className="qty8">
                  <b>{fmt(g.counts.rows)}</b>
                  <small>{clock(g.last)}</small>
                </span>
              </button>
            ))}
            {!list.length && (
              <p className="pad">
                {data.groups.length
                  ? "No matching groups. Change the search or filter."
                  : "No live observations for the current policy in this hour. Check the collector in Overview."}
              </p>
            )}
            {list.length > limit && (
              <button className="more8" onClick={() => show(limit + 25)}>
                Show more groups
              </button>
            )}
          </section>
          <div ref={panel} className="holder8">
            {current && (
              <Details
                key={current.members[0][0]}
                g={current}
                inspect={inspect}
                busy={loading}
                demo={demo}
              />
            )}
          </div>
        </div>
      )}
    </div>
  );
}

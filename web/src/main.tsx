import React, { useState, useEffect, useRef } from "react";
import { createRoot } from "react-dom/client";
import {
  LayoutDashboard,
  ShieldAlert,
  Activity,
  Monitor,
  Network,
  FlaskConical,
  History,
  Settings,
  ChevronDown,
  ChevronRight,
  ArrowRight,
  ShieldCheck,
  Search,
  Sun,
  Moon,
  Menu,
  X,
  Download,
  Clock3,
  ArrowUpRight,
  Radio,
  RefreshCw,
  LogOut,
  FileText,
  Eye,
  EyeOff,
  Check,
  TriangleAlert,
  ChartNoAxesCombined,
  Server,
  PanelLeftClose,
  PanelLeftOpen,
  BookOpen,
  Shield,
  Layers,
  Inbox,
} from "lucide-react";
import "@fontsource-variable/inter/index.css";
import "@fontsource-variable/jetbrains-mono/index.css";
import {
  Source,
  Review,
  Snapshot,
  EventRow,
  Incident,
  Log,
  Timeline,
  api,
  demo,
  save,
  caseId,
  playbook,
  levels,
  severity,
  ago,
  date,
  bytes,
  localRange,
  shadowLabel,
} from "./data";
import { Experiments } from "./experiments";
import { ResearchComparison } from "./research";
import { Traffic, Donut, Spark } from "./charts";
import {
  Apps,
  Coverage,
  collectorStatus,
  hasLoss,
  Directory,
  Labels,
  observedSensor,
  appStatus,
  deviceRole,
  ValidationLab,
  PatternReview,
  ReviewBox,
  assessmentText,
} from "./live";
import "./style.css";
import { ReviewDesk } from "./desk";
import "./live.css";
const pages = [
  "Overview",
  "Incidents",
  "Traffic",
  "Devices",
  "Review desk",
  "Network map",
  "Response",
  "Model lab",
  "Audit log",
  "Settings",
] as const;
type Page = (typeof pages)[number];
const icons = [
  LayoutDashboard,
  ShieldAlert,
  Activity,
  Monitor,
  Inbox,
  Network,
  ShieldCheck,
  FlaskConical,
  History,
  Settings,
];
const staticDemo = import.meta.env.MODE === "demo";
const sources = {
  demo: "Demo workspace",
  live: "Live workspace",
  replay: "Replay workspace",
};
const err = (e: unknown) => (e instanceof Error ? e.message : "Request failed");
function Brand() {
  return (
    <div className="brand">
      <svg
        width="34"
        height="38"
        viewBox="0 0 36 40"
        fill="none"
        aria-hidden="true"
      >
        <path
          d="M18 2 33 8v11q0 11-15 19Q3 30 3 19V8Z"
          stroke="#43debf"
          strokeWidth="2.6"
          strokeLinejoin="round"
        />
        <path d="m10 12 15 15m-14 0 15-15" stroke="#48e2c2" strokeWidth="3.6" />
        <path d="m10 12 6 6m4 4 5 5" stroke="white" strokeWidth="3.6" />
      </svg>
      Botnet<span>-X</span>
    </div>
  );
}
function Empty({ children }: { children: React.ReactNode }) {
  return (
    <div className="empty">
      <Inbox size={26} />
      {children}
    </div>
  );
}
function Badge({ value }: { value: string }) {
  return (
    <span className={"badge " + value.split(" ")[0]}>
      <i />
      {value}
    </span>
  );
}
function Drawer({
  title,
  close,
  children,
}: {
  title: string;
  close: () => void;
  children: React.ReactNode;
}) {
  const ref = useRef<HTMLDialogElement>(null);
  useEffect(() => {
    const d = ref.current!;
    d.showModal();
    return () => d.close();
  }, []);
  return (
    <dialog
      ref={ref}
      onCancel={close}
      onClick={(e) => {
        if (e.target === ref.current) close();
      }}
      aria-label={title}
    >
      <div className="drawer">
        <div className="panelhead">
          <h2>{title}</h2>
          <button className="icon" aria-label="Close" onClick={close}>
            <X />
          </button>
        </div>
        {children}
      </div>
    </dialog>
  );
}
function App() {
  const [page, setPage] = useState<Page>("Overview"),
    [data, setData] = useState<Snapshot>(demo),
    [key, setKey] = useState(""),
    [auth, setAuth] = useState(""),
    [notice, setNotice] = useState(""),
    [problem, setProblem] = useState(""),
    [modal, setModal] = useState(""),
    [compact, setCompact] = useState(false),
    [nav, setNav] = useState(false);
  const [minutes, setMinutes] = useState(60),
    [filter, setFilter] = useState(""),
    [level, setLevel] = useState("All"),
    [status, setStatus] = useState("All"),
    [query, setQuery] = useState(""),
    [max, setMax] = useState(40),
    [selected, setSelected] = useState<Incident | null>(null),
    [timeline, setTimeline] = useState<Timeline>({ events: [], history: [] }),
    [summary, setSummary] = useState(""),
    [note, setNote] = useState(""),
    [pending, setPending] = useState(false),
    [drawerErr, setDrawerErr] = useState("");
  const [dark, setDark] = useState(() => {
      try {
        return localStorage.getItem("bx-theme") === "dark";
      } catch {
        return false;
      }
    }),
    [mask, setMask] = useState(false),
    [peer, setPeer] = useState(""),
    [flow, setFlow] = useState<EventRow | null>(null),
    [showEarlier, setShowEarlier] = useState(false);
  const [labels, setLabels] = useState<Labels>({});
  const [chosenApp, setChosenApp] = useState("");
  const { source, anchor, role } = data;
  const [revision, bump] = useState(0);
  const currentPolicy = source === "live" ? data.capture_policy : null;
  const currentOnly = Boolean(currentPolicy && !showEarlier);
  const earlierEvents = currentPolicy
    ? data.events.filter((e) => e.policy !== currentPolicy).length
    : 0;
  const earlierCases = currentPolicy
    ? data.incidents.filter((c) => c.latest.policy !== currentPolicy).length
    : 0;
  const incidents = data.incidents.filter(
    (c) => !currentOnly || c.latest.policy === currentPolicy,
  );
  const active = incidents.filter((c) => c.state !== "Resolved");
  const events = data.events.filter(
    (r) =>
      r.ts >= anchor - minutes * 60 &&
      (!currentOnly || r.policy === currentPolicy),
  );
  const appEvents = events.filter(
    (e) =>
      !chosenApp ||
      (chosenApp === ":unknown"
        ? e.identity &&
          e.proto === "TCP" &&
          e.identity.lookup !== "other" &&
          !e.identity.app
        : e.identity?.app === chosenApp),
  );
  const addresses = [
    ...new Set(
      data.events
        .flatMap((e) =>
          [e.src, e.dst, e.identity?.address, e.identity?.gateway].filter(
            (a): a is string => !!a,
          ),
        )
        .concat(
          (data.rhythms?.rows ?? []).flatMap((e) => [e.src, e.dst]),
          incidents.flatMap((c) => [c.src, c.latest.dst]),
          timeline.events.flatMap((e) => [e.src, e.dst]),
        ),
    ),
  ];
  const ip = (a: string) => (mask ? "Host " + (addresses.indexOf(a) + 1) : a);
  const byHost = new Map<string, EventRow[]>();
  for (const row of events) {
    for (const address of new Set([row.src, row.dst])) {
      if (!byHost.has(address)) byHost.set(address, []);
      byHost.get(address)!.push(row);
    }
  }
  const hosts = Array.from(byHost, ([addr, rows]) => ({
    addr,
    rows,
    risk: Math.max(0, ...rows.filter((e) => e.src === addr).map((e) => e.risk)),
    volume: rows.reduce((n, r) => n + r.bytes, 0),
  })).sort((a, b) => b.risk - a.risk || b.volume - a.volume);
  const sensor = source === "live" ? observedSensor(events) : undefined;
  const endpointName = (a: string) =>
    source === "live"
      ? (!mask &&
          a !== sensor?.address &&
          a !== sensor?.gateway &&
          labels[a]?.name) ||
        deviceRole(a, sensor)
      : "";
  const localApp = (r: EventRow) =>
    source === "live" ? appStatus(r, mask) : "";
  const openReview = (r: EventRow) => {
    setFlow(r);
    openModal("flow");
  };
  const stale =
    source === "live" && (!data.last || data.anchor - data.last > 120);
  const health = source === "live" ? data.collector : null;
  const connected = health
    ? health.phase === "running" && !health.stale
    : !stale;
  const signal = health
    ? collectorStatus(health)
    : stale
      ? "No signal"
      : "Receiving";
  const request = useRef(0);
  const interaction = useRef(0);
  function go(p: Page, q = "") {
    interaction.current++;
    setPage(p);
    setFilter(q);
    setChosenApp("");
    setQuery("");
    setLevel("All");
    setStatus("All");
    setModal("");
    setNav(false);
    setSelected(null);
    setMax(40);
    setFlow(null);
    setPeer("");
    window.scrollTo(0, 0);
  }
  function toast(s: string) {
    setNotice(s);
  }
  useEffect(() => {
    if (notice) {
      const t = setTimeout(() => setNotice(""), 3500);
      return () => clearTimeout(t);
    }
  }, [notice]);
  useEffect(() => {
    document.documentElement.dataset.theme = dark ? "dark" : "light";
    try {
      localStorage.setItem("bx-theme", dark ? "dark" : "light");
    } catch {
      /* Storage may be disabled for a local file. */
    }
  }, [dark]);
  useEffect(() => {
    function hot(e: KeyboardEvent) {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        if (!document.querySelector("dialog")) openModal("search");
      }
      if (e.key === "Escape") setNav(false);
    }
    window.addEventListener("keydown", hot);
    return () => window.removeEventListener("keydown", hot);
  }, []);
  async function refresh(s: Source = source, k = key, connecting = false) {
    const id = ++request.current;
    try {
      const next =
        s === "demo" ? demo() : await api<Snapshot>("overview/" + s, k);
      if (request.current !== id) return;
      setData(next);
      setProblem("");
      if (connecting) {
        setKey(k);
        setAuth("");
        setDrawerErr("");
        go("Overview");
        setMask(false);
        setLabels({});
        setShowEarlier(false);
        setTimeline({ events: [], history: [] });
        setNote("");
        setSummary("");
      }
    } catch (e) {
      if (request.current === id) {
        if (connecting) setDrawerErr(err(e));
        else setProblem(err(e));
      }
    }
  }
  useEffect(() => {
    if (source !== "demo" && !modal) {
      let stopped = false;
      async function tick() {
        await refresh();
        if (!stopped) t = window.setTimeout(tick, 5000);
      }
      let t = window.setTimeout(tick, 5000);
      return () => {
        stopped = true;
        window.clearTimeout(t);
      };
    }
  }, [source, key, modal]);
  function openModal(name: string) {
    request.current++;
    setDrawerErr("");
    setModal(name);
    setNav(false);
    setAuth("");
    setQuery("");
  }
  function detail(c: Incident) {
    interaction.current++;
    setSelected(c);
    setNote("");
    setSummary("");
    setFlow(null);
    setTimeline({ events: [], history: [] });
    openModal("detail");
  }
  useEffect(() => {
    if (!selected || modal !== "detail") return;
    let ignore = false;
    if (source === "demo")
      setTimeline({
        events: data.events.filter((e) => e.case_id === selected.id),
        history: data.history.filter((h) => h.case_id === selected.id),
      });
    else
      api<Timeline>("incidents/" + selected.id, key)
        .then((t) => {
          if (!ignore) setTimeline(t);
        })
        .catch((e) => {
          if (!ignore) setDrawerErr(err(e));
        });
    return () => {
      ignore = true;
    };
  }, [selected, modal]);
  async function change(action: string) {
    if (!selected || pending) return;
    const actionId = interaction.current;
    setPending(true);
    setDrawerErr("");
    try {
      if (source === "demo") {
        const c = { ...selected, version: selected.version + 1 };
        if (action === "Propose") c.plan = "Pending";
        else if (action === "Approve") c.plan = "Simulated";
        else if (action === "Withdraw") c.plan = "None";
        else if (action !== "Note") c.state = action;
        setData({
          ...data,
          incidents: incidents.map((i) => (i.id === c.id ? c : i)),
          history: [
            { ts: Date.now() / 1000, case_id: c.id, actor: role, action, note },
            ...data.history,
          ],
        });
        setSelected(c);
      } else {
        await api("incidents/" + selected.id, key, {
          action,
          version: selected.version,
          note,
        });
        const next = await api<Snapshot>("overview/" + source, key);
        if (actionId !== interaction.current) return;
        setData(next);
        setTimeline({ events: [], history: [] });
        const c = next.incidents.find((i) => i.id === selected.id);
        if (c) setSelected(c);
        else setModal("");
      }
      setNote("");
    } catch (e) {
      setDrawerErr(err(e));
    } finally {
      setPending(false);
    }
  }
  async function recordReview(r: EventRow, label: Review["label"]) {
    const actionId = interaction.current;
    const review = await api<Review>("reviews/live", key, {
      uid: r.uid,
      version: r.review?.version ?? 0,
      label,
    });
    if (actionId !== interaction.current) return;
    bump((v) => v + 1);
    const apply = (event: EventRow) =>
      event.uid === r.uid ? { ...event, review } : event;
    setFlow((previous) => (previous ? apply(previous) : previous));
    setSelected((previous) =>
      previous ? { ...previous, latest: apply(previous.latest) } : previous,
    );
    setTimeline((previous) => ({
      ...previous,
      events: previous.events.map(apply),
    }));
    setData((previous) => ({
      ...previous,
      events: previous.events.map(apply),
    }));
    await refresh();
  }
  function showEvent(e: EventRow) {
    const c = incidents.find((i) => i.id === e.case_id);
    if (c) {
      detail(c);
      setFlow(e);
    } else {
      setFlow(e);
      openModal("flow");
    }
  }
  const search = (s: string, q = filter) =>
    s.toLowerCase().includes(q.trim().toLowerCase());
  const match = (c: Incident, q = filter) =>
    search(
      [c.title, caseId(c.id), ip(c.src), ip(c.latest.dst), c.state].join(" "),
      q,
    );
  function caseTable(items: Incident[]) {
    return items.length ? (
      <div className="scroll">
        <table>
          <thead>
            <tr>
              <th>Incident</th>
              <th>Severity</th>
              <th>Source endpoint</th>
              <th>Events</th>
              <th>Status</th>
              <th>Last seen</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {items.map((c) => (
              <tr key={c.id} onClick={() => detail(c)}>
                <td>
                  <button className="case">{c.title}</button>
                  <small>{caseId(c.id)}</small>
                </td>
                <td>
                  <Badge value={severity(c.risk)} />
                </td>
                <td className="mono">{ip(c.src)}</td>
                <td>{c.count}</td>
                <td>
                  <Badge value={c.state} />
                </td>
                <td title={date(c.ts)}>{ago(anchor, c.ts)}</td>
                <td>
                  <ChevronRight size={16} />
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    ) : (
      <Empty>No matching incidents</Empty>
    );
  }
  function eventTable(rows: EventRow[]) {
    return rows.length ? (
      <>
        <div className="scroll">
          <table>
            <thead>
              <tr>
                <th>Observed</th>
                {source === "live" && <th>Local app</th>}
                <th>Source</th>
                <th>Destination</th>
                <th>Protocol</th>
                <th>Volume</th>
                <th>Finding</th>
              </tr>
            </thead>
            <tbody>
              {rows.slice(0, max).map((r, i) => (
                <tr key={i} onClick={() => showEvent(r)}>
                  <td>{date(r.ts)}</td>
                  {source === "live" && (
                    <td className="appCell" title={localApp(r)}>
                      {localApp(r)}
                    </td>
                  )}
                  <td className="mono">
                    {ip(r.src)}
                    {source === "live" && <small>{endpointName(r.src)}</small>}
                  </td>
                  <td className="mono">
                    {ip(r.dst)} · {r.port}
                    {source === "live" && <small>{endpointName(r.dst)}</small>}
                  </td>
                  <td>{r.proto}</td>
                  <td>{bytes(r.bytes)}</td>
                  <td>
                    <button className={"case " + (r.alert ? "flag" : "")}>
                      {r.title}
                    </button>
                    {r.signals?.periodic && (
                      <small>
                        Periodic · {r.signals.periodic.interval} s mean interval
                      </small>
                    )}
                    {r.model_mode === "shadow" && (
                      <small>
                        AI ·{" "}
                        {r.assessment
                          ? assessmentText[r.assessment]
                          : shadowLabel(r.shadow_status)}
                      </small>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        {rows.length > max && (
          <button className="btn more" onClick={() => setMax(max + 40)}>
            Show more
          </button>
        )}
      </>
    ) : (
      <Empty>No observations in this window</Empty>
    );
  }
  function logs(rows: Log[]) {
    return rows.length ? (
      rows.map((h, i) => (
        <div className="log" key={i}>
          <History size={16} />
          <div>
            <b>
              {h.case_id ? caseId(h.case_id) : "Live flow"} · {h.action}
            </b>
            <small>
              {date(h.ts)} · {h.actor}
            </small>
            {h.note && !mask && <p>{h.note}</p>}
          </div>
        </div>
      ))
    ) : (
      <Empty>No review actions yet</Empty>
    );
  }
  const find = (
    <label className="find">
      <Search size={16} />
      <input
        aria-label="Filter results"
        value={filter}
        onChange={(e) => {
          setFilter(e.target.value);
          setMax(40);
        }}
        placeholder="Filter results…"
      />
    </label>
  );
  const timeWindow = (
    <label className="btn time">
      <Clock3 />
      <select
        aria-label="Traffic window"
        value={minutes}
        onChange={(e) => setMinutes(Number(e.target.value))}
      >
        {[5, 15, 30, 60].map((n) => (
          <option value={n} key={n}>
            Last {n} min
          </option>
        ))}
      </select>
    </label>
  );
  const buckets = Array.from({ length: 20 }, (_, i) =>
    events.filter(
      (r) =>
        Math.min(19, Math.floor(20 - (anchor - r.ts) / (minutes * 3))) === i,
    ),
  );
  const metrics = [
    {
      name: "Observed flows",
      value: events.length.toLocaleString(),
      Icon: Activity,
      color: "#0bb399",
      f: (a: EventRow[]) => a.length,
      target: "Traffic",
    },
    {
      name: source === "live" ? "Observed bytes" : "Data transferred",
      value: bytes(events.reduce((n, e) => n + e.bytes, 0)),
      Icon: ChartNoAxesCombined,
      color: "#6087f4",
      f: (a: EventRow[]) => a.reduce((n, r) => n + r.bytes, 0),
      target: "Traffic",
    },
    {
      name: "IP endpoints",
      value: hosts.length,
      Icon: Monitor,
      color: "#9970dc",
      f: (a: EventRow[]) => new Set(a.flatMap((r) => [r.src, r.dst])).size,
      target: "Devices",
    },
    {
      name: "Flagged flows",
      value: events.filter((e) => e.alert).length,
      Icon: ShieldAlert,
      color: "#ea8053",
      f: (a: EventRow[]) => a.filter((e) => e.alert).length,
      target: "Traffic",
    },
  ] as const;
  const focus =
    hosts.find((h) => h.addr === peer) ??
    hosts.find((h) => h.addr === sensor?.address) ??
    hosts[0];
  const peers = focus
    ? [
        ...new Set(
          focus.rows.map((e) => (e.src === focus.addr ? e.dst : e.src)),
        ),
      ].slice(0, 12)
    : [];
  const current = flow ?? selected?.latest;
  const preview = timeline.preview;
  const previewReady =
    source !== "live" ||
    Boolean(
      preview?.scope &&
      preview.version === selected?.version &&
      !preview.changed &&
      !mask,
    );
  const sampleIds = new Set(events.map((r) => r.case_id));
  const outsideSample = active.filter((c) => !sampleIds.has(c.id)).length;
  function evidence(r: EventRow) {
    return (
      <>
        <div className="connection">
          <span>{ip(r.src)}</span>
          <ArrowRight size={16} />
          <span>
            {ip(r.dst)} · {r.port}
          </span>
        </div>
        <small>
          {date(r.ts)} · {r.proto} · {bytes(r.bytes)} · {r.collector}
        </small>
        {r.forward_packets != null && r.reverse_packets != null && (
          <small>
            {r.forward_packets} forward packets · {r.reverse_packets} reverse
            packets · {r.duration_s?.toFixed(3)} s observed
          </small>
        )}
        {r.identity && (
          <div className="evidenceIdentity">
            <b>
              {deviceRole(r.src, r.identity)} → {deviceRole(r.dst, r.identity)}
            </b>
            <small>Local application · {localApp(r)}</small>
            {r.identity.app && (
              <small>
                Matched by local and remote TCP addresses and ports. Process
                identity is an estimate.
              </small>
            )}
          </div>
        )}
        {r.capture_state && (
          <p>
            {
              (
                {
                  responded: "The initial TCP request received a reply.",
                  refused: "A reset was observed in reply to the TCP request.",
                  unanswered:
                    "No reply was seen before the capture window closed.",
                  partial: "Only part of this connection was visible.",
                  datagram: "UDP has no TCP handshake to check.",
                } as Record<string, string>
              )[r.capture_state]
            }{" "}
            {r.bytes === 0 && "Control packets can have zero payload bytes."}
          </p>
        )}
        {source === "live" && currentPolicy && r.policy !== currentPolicy && (
          <div className="warning">
            Earlier detection policy. Reassess this finding before using its
            severity or recommendation.
          </div>
        )}
        <h3>What triggered this?</h3>
        {r.evidence.length ? (
          r.evidence.map((s, i) => <p key={i}>{s}</p>)
        ) : (
          <p>No detector raised a flag for this observation.</p>
        )}
        {!!r.context?.length && (
          <>
            <h3>Context for review</h3>
            {r.context.map((s, i) => (
              <p key={i}>{s}</p>
            ))}
          </>
        )}
        {source === "live" && (r.reviewable || r.assessment) && r.uid && (
          <ReviewBox
            key={r.uid}
            event={r}
            readonly={role === "viewer" || mask}
            record={(label) => recordReview(r, label)}
          />
        )}
        {r.model && (
          <>
            {r.model_mode === "shadow" && (
              <p>
                <b>Research model in shadow mode</b> ·{" "}
                {shadowLabel(r.shadow_status)}. Unvalidated on captured traffic.
                This score does not trigger incidents or quarantine suggestions.
              </p>
            )}
            <small>
              Model {r.model} · OOD p-value {r.p?.toFixed(4)}
            </small>
            {r.assessment && (
              <div className="evidenceIdentity">
                <b>{assessmentText[r.assessment]}</b>
                <p>
                  {r.outside_reference
                    ? "The flow differs from the model’s calibration sample."
                    : !r.prediction_set?.length
                      ? "No class met the prediction threshold."
                      : "Prediction set · " + r.prediction_set.join(", ")}
                </p>
                <small>
                  Leading class · {r.top_class}{" "}
                  {r.confidence != null &&
                    " · " + (r.confidence * 100).toFixed(1) + "% model score"}
                </small>
              </div>
            )}
            {r.first_packet_assessment && (
              <p>
                First-packet experiment ·{" "}
                {assessmentText[r.first_packet_assessment]}.{" "}
                {r.flag_input_changed
                  ? "TCP flag inputs differed."
                  : "TCP flag inputs matched."}{" "}
                No effect on alerts.
              </p>
            )}
            {r.shap && (
              <>
                <h3>Top contributors · {r.top_class}</h3>
                <p>
                  TreeSHAP contributions to the classifier’s top class.
                  {r.model_mode === "shadow"
                    ? " Diagnostic evidence only."
                    : " Shown before rule and behaviour overrides."}
                </p>
                {r.shap.map(([name, v]) => (
                  <div key={name} className="pair">
                    <code>{name}</code>
                    <b>{v.toFixed(3)}</b>
                  </div>
                ))}
              </>
            )}
            {r.recommendation && (
              <p>
                Cost model suggestion · {r.recommendation.replace("_", " ")}. No
                action applied.
              </p>
            )}
          </>
        )}
      </>
    );
  }
  const close = () => {
    interaction.current++;
    request.current++;
    setModal("");
    setSelected(null);
    setFlow(null);
    setAuth("");
    setDrawerErr("");
  };
  return (
    <div
      className={
        "shell " + (compact ? "compact " : "") + (nav ? "mobileOpen" : "")
      }
    >
      {nav && (
        <button
          aria-label="Close menu"
          className="scrim"
          onClick={() => setNav(false)}
        />
      )}
      <aside>
        <Brand />
        <button className="workspace" onClick={() => openModal("workspace")}>
          <div className="workIcon">
            <Layers size={18} />
          </div>
          <span>
            {sources[source]}
            <small>{source === "demo" ? "Sample data" : role}</small>
          </span>
          <ChevronDown size={15} />
        </button>
        <nav>
          {pages.map((p, i) => {
            const Icon = icons[i];
            return (
              <React.Fragment key={p}>
                {[0, 4, 8].includes(i) && (
                  <div className="group">
                    {i === 0 ? "Monitor" : i === 4 ? "Investigate" : "System"}
                  </div>
                )}
                <button
                  title={p}
                  className={page === p ? "active" : ""}
                  onClick={() => go(p)}
                >
                  <Icon />
                  <span>{p}</span>
                  {i === 1 && active.length > 0 && <b>{active.length}</b>}
                </button>
              </React.Fragment>
            );
          })}
        </nav>
        <div className="asideEnd">
          <button onClick={() => openModal("help")}>
            <BookOpen /> <span>Getting started</span>
          </button>
          <button onClick={() => openModal("workspace")}>
            <div className="avatar">{role[0].toUpperCase()}</div>
            <span>
              {role === "demo" ? "Demo analyst" : role}
              <small>
                {source === "demo" ? "Local session" : "Private session"}
              </small>
            </span>
            <ChevronRight size={15} />
          </button>
        </div>
      </aside>
      <main>
        <header>
          <div className="row">
            <button
              className="icon mobile"
              aria-label="Open menu"
              onClick={() => setNav(true)}
            >
              <Menu />
            </button>
            <button
              className="icon collapse"
              aria-label="Toggle sidebar"
              onClick={() => setCompact(!compact)}
            >
              {compact ? <PanelLeftOpen /> : <PanelLeftClose />}
            </button>
            <span className="divider" />
            <span className="crumb">Workspace</span>
            <ChevronRight className="crumb" size={15} />
            <b>{page}</b>
          </div>
          <div className="row">
            <button className="search" onClick={() => openModal("search")}>
              <Search size={16} />
              <span>Search</span>
              <kbd>Ctrl K</kbd>
            </button>
            <button
              className="icon"
              aria-label="Switch theme"
              onClick={() => setDark(!dark)}
            >
              {dark ? <Sun /> : <Moon />}
            </button>
            <button className="mode" onClick={() => openModal("workspace")}>
              <i
                className={
                  source === "demo" ||
                  !connected ||
                  problem ||
                  (health && hasLoss(health))
                    ? "amber"
                    : "green"
                }
              />
              {source === "demo"
                ? "Demo mode"
                : problem
                  ? "Disconnected"
                  : source === "replay"
                    ? "Replay"
                    : signal}
            </button>
          </div>
        </header>
        <div className="content">
          <div className="titlebar">
            <div>
              <h1>{page === "Overview" ? "Network overview" : page}</h1>
              <div className="subtitle">
                {source === "demo"
                  ? "Sample data · No devices are being monitored"
                  : source === "replay"
                    ? "Offline replay · Times follow the recording"
                    : problem
                      ? "Offline · Last retrieved snapshot"
                      : health && !connected
                        ? signal + " · Showing retained observations"
                        : stale
                          ? health
                            ? "Collector running · No recent flow"
                            : "No recent traffic · Coverage unknown"
                          : "Last flow " + ago(anchor, data.last!)}
                {page === "Overview" && "  ·  " + date(anchor)}
              </div>
            </div>
            <div className="tools">
              {["Overview", "Traffic", "Devices", "Network map"].includes(
                page,
              ) ||
              (source === "live" && page === "Model lab")
                ? timeWindow
                : null}
              {page === "Overview" && source !== "replay" && !mask && (
                <button className="btn" onClick={() => go("Review desk")}>
                  <Inbox />
                  Review groups
                </button>
              )}
              {page === "Overview" && (
                <button
                  className="btn primary"
                  onClick={() => openModal("export")}
                >
                  <Download /> Export
                </button>
              )}
            </div>
          </div>
          {problem && (
            <div className="warning">
              <TriangleAlert />
              {problem} · Showing saved snapshot{" "}
              <button onClick={() => refresh()}>Retry</button>
            </div>
          )}
          {health &&
            !problem &&
            (!connected || hasLoss(health) || health.diagnostic_error) && (
              <div className="warning">
                <Radio />
                {health.stale
                  ? "Collector heartbeat missing. Check the sensor terminal."
                  : health.phase === "stopped"
                    ? "Collection stopped. Previous incidents remain open for review."
                    : health.phase === "failed"
                      ? "Collector failed. Check the terminal before restarting."
                      : health.phase === "draining"
                        ? "Finishing queued observations."
                        : ""}
                {hasLoss(health) &&
                  " Coverage may be incomplete. Review skipped frames, queue drops and delivery in Overview."}
                {health.diagnostic_error &&
                  " Diagnostic file write failed. Check disk space."}
              </div>
            )}
          {stale && health?.phase === "running" && !health.stale && (
            <div role="status" className="warning">
              <Radio />
              Sensor heartbeat received. No recent flows in the last two
              minutes. If traffic is expected, check the selected adapter and
              collector counters.
            </div>
          )}
          {source === "live" && stale && !health && (
            <div className="warning">
              <Radio />
              No flow received in two minutes. Check the sensor before assessing
              risk.
              <button onClick={() => openModal("help")}>Setup guide</button>
            </div>
          )}
          {data.disk?.low && (
            <div className="warning" role="alert">
              <TriangleAlert />
              Low disk space · {data.disk.free_mib} MiB free. Pause capture
              before the disk fills. Verify a backup before pruning old records.
            </div>
          )}
          {source === "live" && data.shadow_health?.waiting && (
            <div className="warning" role="alert">
              <TriangleAlert />
              Shadow AI unavailable. Rules continue.{" "}
              {data.shadow_health.failures} scoring errors ·{" "}
              {data.shadow_health.skipped} skipped since server start. The next
              eligible flow after a 60-second pause retries scoring.
            </div>
          )}
          {page === "Review desk" &&
            (source === "replay" ? (
              <section className="panel pad">
                Switch to Live sensor for retained traffic or Demo for an
                example.
              </section>
            ) : mask ? (
              <section className="panel pad">
                Private connection groups are hidden in presentation mode.
              </section>
            ) : (
              <ReviewDesk
                key={source + role}
                demo={source === "demo"}
                token={key}
                open={openReview}
                revision={revision}
              />
            ))}
          {page !== "Review desk" &&
            currentPolicy &&
            (earlierEvents > 0 ||
              earlierCases > 0 ||
              data.series?.some(([, current, n]) => !current && n > 0) ||
              showEarlier) && (
              <div className="policyHistory">
                <span>
                  {showEarlier
                    ? "Including earlier policy"
                    : "Earlier policy hidden"}{" "}
                  · {earlierEvents} sampled flows · {earlierCases} listed
                  incidents
                </span>
                <button
                  className="link"
                  onClick={() => setShowEarlier(!showEarlier)}
                >
                  {showEarlier ? "Current policy only" : "Show earlier records"}
                </button>
              </div>
            )}
          {source === "live" && page === "Overview" && (
            <Coverage
              events={events}
              hosts={hosts}
              ip={ip}
              mask={mask}
              health={health}
              offline={!!problem}
              online={connected && !problem}
              hasModel={!!data.model}
              onDevices={() => go("Devices")}
              onApps={() => go("Traffic")}
              onModel={() => go("Model lab")}
              onHelp={() => openModal("coverage")}
            />
          )}
          {source === "live" && page === "Overview" && data.rhythms && (
            <button className="panel patternLink" onClick={() => go("Traffic")}>
              <Radio size={18} />
              <span>
                <b>Connection patterns · {data.rhythms.count}</b>
                <small>
                  {data.rhythms.periodic} regular exchanges ·{" "}
                  {data.rhythms.count - data.rhythms.periodic} repeated failures
                  · Last 30 min · Review only
                </small>
              </span>
              <ChevronRight size={18} />
            </button>
          )}
          {source !== "demo" && data.server_version !== "0.11.0" && (
            <div className="warning">
              This dashboard and its server are different versions. Check the
              installation before reviewing responses.
            </div>
          )}
          {page !== "Review desk" && data.total > 1000 && (
            <div className="warning">
              Cards, tables, app filters and topology use the latest 1,000 of{" "}
              {data.total.toLocaleString()} hourly observations.{" "}
              {data.series
                ? "The unfiltered activity chart includes the full selected period."
                : "Chart limited to this sample."}
            </div>
          )}
          {page === "Overview" && (
            <>
              <div className="metrics">
                {metrics.map(({ name, value, Icon, color, f, target }) => (
                  <button
                    key={name}
                    className="panel metric"
                    onClick={() =>
                      go(target, name === "Flagged flows" ? "flagged" : "")
                    }
                  >
                    <div className="metricLabel">
                      <Icon color={color} size={18} />
                      {name}
                    </div>
                    <div className="metricValue">
                      <strong>{value}</strong>
                      <Spark values={buckets.map(f)} color={color} />
                    </div>
                  </button>
                ))}
              </div>
              {source === "live" && (
                <p className="metricHint">
                  {outsideSample > 0 && (
                    <>
                      <b>
                        {outsideSample} open{" "}
                        {outsideSample === 1
                          ? "incident has"
                          : "incidents have"}{" "}
                        no events in this sample.
                      </b>{" "}
                      The incident list includes earlier activity.{" "}
                    </>
                  )}
                  IP endpoints include both sides of each flow. Bytes count
                  transport payload.{" "}
                  {events.length > 0 &&
                    !events.some((r) => r.alert) &&
                    "No flows in this sample triggered a rule. Unseen activity is still possible."}
                </p>
              )}
              <div className="charts">
                <Traffic
                  series={data.series}
                  currentOnly={currentOnly}
                  events={events}
                  anchor={anchor}
                  minutes={minutes}
                />
                <Donut
                  items={active}
                  pick={(l) => {
                    go("Incidents");
                    setLevel(l);
                    setStatus("Active");
                  }}
                />
              </div>
              <section className="panel">
                <div className="panelhead">
                  <h2>Priority incidents</h2>
                  <button className="link" onClick={() => go("Incidents")}>
                    View all <ArrowRight size={15} />
                  </button>
                </div>
                {caseTable(
                  [...active].sort((a, b) => b.risk - a.risk).slice(0, 5),
                )}
              </section>
            </>
          )}
          {page === "Incidents" && (
            <section className="panel">
              <div className="panelhead">
                {find}
                <div className="tools">
                  <select
                    aria-label="Severity"
                    className="btn"
                    value={level}
                    onChange={(e) => setLevel(e.target.value)}
                  >
                    {["All", ...levels].map((s) => (
                      <option value={s} key={s}>
                        {s === "All" ? "All severities" : s}
                      </option>
                    ))}
                  </select>
                  <select
                    aria-label="Status"
                    className="btn"
                    value={status}
                    onChange={(e) => setStatus(e.target.value)}
                  >
                    {["All", "Active", "Open", "Investigating", "Resolved"].map(
                      (s) => (
                        <option value={s} key={s}>
                          {s === "All" ? "All states" : s}
                        </option>
                      ),
                    )}
                  </select>
                </div>
              </div>
              {caseTable(
                incidents.filter(
                  (c) =>
                    match(c) &&
                    (level === "All" || level === severity(c.risk)) &&
                    (status === "All" ||
                      status === c.state ||
                      (status === "Active" && c.state !== "Resolved")),
                ),
              )}
              <p className="pad small">
                Latest 200 incidents across all dates, active first. Severity
                reflects peak risk.
              </p>
            </section>
          )}
          {page === "Traffic" && (
            <>
              {source === "live" && (
                <Apps
                  events={events}
                  mask={mask}
                  selected={chosenApp}
                  choose={(a) => {
                    setChosenApp(a);
                    setMax(40);
                  }}
                />
              )}
              {source === "live" && data.rhythms && (
                <PatternReview patterns={data.rhythms} mask={mask} ip={ip} />
              )}
              <Traffic
                series={chosenApp ? undefined : data.series}
                currentOnly={currentOnly}
                events={appEvents}
                anchor={anchor}
                minutes={minutes}
              />
              <section className="panel">
                <div className="panelhead">
                  {find}
                  {source === "live" &&
                    (filter === "periodic" ||
                      appEvents.some((e) => e.signals?.periodic)) && (
                      <button
                        className="btn"
                        onClick={() =>
                          setFilter(filter === "periodic" ? "" : "periodic")
                        }
                      >
                        {filter === "periodic"
                          ? "Clear periodic filter"
                          : "Periodic only"}
                      </button>
                    )}
                  <button
                    className="btn"
                    onClick={() =>
                      setFilter(filter === "flagged" ? "" : "flagged")
                    }
                  >
                    {filter === "flagged" ? "All flows" : "Flagged only"}
                  </button>
                </div>
                {eventTable(
                  appEvents.filter((e) =>
                    search(
                      [
                        ip(e.src),
                        ip(e.dst),
                        e.title,
                        endpointName(e.src),
                        endpointName(e.dst),
                        localApp(e),
                        e.proto,
                        e.port,
                        e.alert ? "flagged" : "",
                        e.capture_state,
                        e.signals?.periodic ? "periodic" : "",
                      ].join(" "),
                    ),
                  ),
                )}
              </section>
            </>
          )}
          {page === "Devices" && source === "live" && (
            <Directory
              hosts={hosts}
              sensor={sensor}
              ip={ip}
              filter={filter}
              find={find}
              anchor={anchor}
              mask={mask}
              labels={labels}
              update={setLabels}
              focus={(address) => {
                go("Network map");
                setPeer(address);
              }}
            />
          )}
          {page === "Devices" && source !== "live" && (
            <section className="panel">
              <div className="panelhead">
                {find}
                <span className="small">
                  Observed IP addresses, including external peers; not a
                  connected-device list
                </span>
              </div>
              <div className="scroll">
                <table>
                  <thead>
                    <tr>
                      <th>Address</th>
                      <th>Address scope</th>
                      <th>Flows</th>
                      <th>Volume</th>
                      <th>Peak source risk</th>
                      <th>Last seen</th>
                      <th />
                    </tr>
                  </thead>
                  <tbody>
                    {hosts
                      .filter((h) => search(ip(h.addr)))
                      .map((h) => (
                        <tr
                          key={h.addr}
                          onClick={() => {
                            go("Network map");
                            setPeer(h.addr);
                          }}
                        >
                          <td>
                            <button className="case mono">{ip(h.addr)}</button>
                          </td>
                          <td>
                            {localRange(h.addr)
                              ? "Private / local range"
                              : "Other / external range"}
                          </td>
                          <td>{h.rows.length}</td>
                          <td>{bytes(h.volume)}</td>
                          <td>
                            {h.rows.some((e) => e.src === h.addr)
                              ? h.risk + " / 100"
                              : "Destination only"}
                          </td>
                          <td>{ago(anchor, h.rows[0].ts)}</td>
                          <td>
                            <ArrowUpRight size={16} />
                          </td>
                        </tr>
                      ))}
                  </tbody>
                </table>
              </div>
              {!hosts.some((h) => search(ip(h.addr))) && (
                <Empty>No matching endpoints</Empty>
              )}
            </section>
          )}
          {page === "Network map" &&
            (focus ? (
              <>
                <section className="panel">
                  <div className="panelhead">
                    <h2>Connections</h2>
                    <select
                      aria-label="Focus endpoint"
                      className="btn"
                      value={focus.addr}
                      onChange={(e) => setPeer(e.target.value)}
                    >
                      {hosts.map((h) => (
                        <option key={h.addr} value={h.addr}>
                          {ip(h.addr)} {endpointName(h.addr)}
                        </option>
                      ))}
                    </select>
                  </div>
                  <div className="map">
                    <svg viewBox="0 0 800 420">
                      {peers.map((p, i) => {
                        const t = (i * 2 * Math.PI) / peers.length;
                        return (
                          <line
                            key={p}
                            x1="400"
                            y1="210"
                            x2={400 + 288 * Math.cos(t)}
                            y2={210 + 155 * Math.sin(t)}
                            stroke={
                              focus.rows.some(
                                (e) => e.alert && (e.src === p || e.dst === p),
                              )
                                ? "#ed8854"
                                : "#93b6bf"
                            }
                            strokeWidth="1.6"
                          />
                        );
                      })}
                    </svg>
                    <div className="node central">
                      <Monitor size={19} />
                      {focus.addr === sensor?.address
                        ? "Sensor PC"
                        : ip(focus.addr)}
                    </div>
                    {peers.map((p, i) => {
                      const t = (i * 2 * Math.PI) / peers.length;
                      return (
                        <button
                          className="node"
                          key={p}
                          onClick={() => setPeer(p)}
                          style={{
                            left: 50 + 36 * Math.cos(t) + "%",
                            top: 50 + 36.905 * Math.sin(t) + "%",
                          }}
                        >
                          <Server size={14} />
                          {p === sensor?.address
                            ? "Sensor PC"
                            : p === sensor?.gateway
                              ? "Gateway"
                              : ip(p)}
                        </button>
                      );
                    })}
                  </div>
                  <p className="pad small">
                    Up to 12 recent peers · Orange connections include flagged
                    flows. Select a peer to inspect it.
                  </p>
                </section>
                <section className="panel">
                  <div className="panelhead">
                    <h2>Related flows</h2>
                  </div>
                  {eventTable(focus.rows)}
                </section>
              </>
            ) : (
              <section className="panel">
                <Empty>No observed connections</Empty>
              </section>
            ))}
          {page === "Response" && (
            <>
              <div className="warning">
                <Shield />
                Simulation only. Review and withdraw quarantine plans here.
                Device traffic is unaffected.
              </div>
              <section className="panel">
                <div className="panelhead">
                  <h2>Quarantine plans</h2>
                  <button className="link" onClick={() => go("Incidents")}>
                    Review incidents <ArrowRight size={16} />
                  </button>
                </div>
                {incidents.some((c) => c.plan !== "None") ? (
                  incidents
                    .filter((c) => c.plan !== "None")
                    .map((c) => (
                      <button
                        className="item"
                        key={c.id}
                        onClick={() => detail(c)}
                      >
                        {caseId(c.id)} · {c.title}
                        <Badge value={c.plan} />
                      </button>
                    ))
                ) : (
                  <Empty>
                    Choose an incident to propose a quarantine simulation.
                  </Empty>
                )}
              </section>
            </>
          )}
          {page === "Audit log" && (
            <section className="panel">
              <div className="panelhead">
                <h2>Recent actions</h2>
                {find}
              </div>
              {logs(
                data.history.filter((h) =>
                  search(
                    [
                      h.case_id ? caseId(h.case_id) : "Live flow",
                      h.action,
                      h.actor,
                      mask ? "" : h.note,
                    ].join(" "),
                  ),
                ),
              )}
            </section>
          )}
          {page === "Model lab" && (
            <>
              <Experiments
                key={source + role + String(mask)}
                canRun={
                  source === "live" &&
                  (role === "admin" || role === "analyst") &&
                  !mask
                }
                count={health?.diagnostics || 0}
                evaluate={() => api("lab07/compare", key, {})}
              />
              {source !== "demo" && (
                <details className="panel pad">
                  <summary
                    style={{ cursor: "pointer", color: "var(--accent)" }}
                  >
                    Previous experiments · v0.6
                  </summary>
                  <ResearchComparison />
                </details>
              )}
              {source === "live" && data.validation && (
                <ValidationLab
                  events={events}
                  stats={data.validation}
                  patterns={data.rhythms}
                  health={health}
                  open={openReview}
                  ip={ip}
                  mask={mask}
                  minutes={minutes}
                />
              )}
              <section className="panel pad">
                <h2>
                  {source === "demo"
                    ? "Demo fixtures"
                    : data.model
                      ? "Active model · " + data.model.id
                      : "Rules and behaviour only"}
                </h2>
                <p>
                  {source === "demo"
                    ? "This workspace uses illustrative events. Connect to your local service to inspect training runs."
                    : source === "live"
                      ? data.model
                        ? "Live AI scores are diagnostic only. The CIC results below measure offline dataset performance."
                        : "An active model is required for live AI comparison. Rule-based monitoring is available."
                      : "CIC feature replay supports XGBoost, Mondrian prediction sets and the OOD gate. Packet captures use the conservative evidence policy with shadow scoring; Zeek records use rules and behaviour only."}
                </p>
                {source !== "live" && (
                  <p>
                    Run a local smoke test with{" "}
                    <code>python train.py --synthetic --autoencoder</code>.
                    Synthetic candidates cannot be activated.
                  </p>
                )}
              </section>
              {source !== "demo" && (
                <section className="panel pad">
                  <h2>Input drift · Flow size</h2>
                  {data.shift ? (
                    <>
                      <p>
                        {data.shift.review
                          ? "Review this shift"
                          : "Below review threshold"}{" "}
                        · Population stability index {data.shift.psi.toFixed(3)}{" "}
                        · {data.shift.collector}
                      </p>
                      <p>
                        Compares the latest {data.shift.size} flows with the
                        preceding {data.shift.size} for the same collector and
                        model. A score of 0.25 triggers review. A change in
                        traffic mix alone cannot establish model failure.
                      </p>
                    </>
                  ) : (
                    <p>
                      Waiting for 400 observations from a single collector and
                      model in the hourly sample.
                    </p>
                  )}
                </section>
              )}
              {data.reports.map((r) => (
                <section className="panel pad" key={r.id}>
                  <h2>
                    {r.source} · {date(Date.parse(r.created) / 1000)}
                  </h2>
                  <p>
                    {r.test_rows} known test rows · {r.unseen_rows} held-out
                    rows
                  </p>
                  {Object.entries({
                    "Known accuracy": r.accuracy,
                    "Macro F1": r.macro_f1,
                    "Unknown recall": r.unknown_recall,
                    "False unknown rate": r.false_unknown,
                    ...(r.autoencoder
                      ? {
                          "Experimental autoencoder · unseen flagged":
                            r.autoencoder.unseen_flag_rate,
                          "Experimental autoencoder · benign flagged":
                            r.autoencoder.benign_flag_rate,
                        }
                      : {}),
                  }).map(([l, v]) => (
                    <div className="pair" key={l}>
                      {l}
                      <b>{(100 * v).toFixed(2)}%</b>
                    </div>
                  ))}
                  {r.overlap && (
                    <p>
                      {r.overlap.matched_rows.toLocaleString()} test rows
                      matched training or calibration features.{" "}
                      {r.overlap.accuracy_without_matches !== null && (
                        <>
                          Accuracy on the remaining{" "}
                          {r.overlap.remaining_rows.toLocaleString()} rows was{" "}
                          {(r.overlap.accuracy_without_matches * 100).toFixed(
                            2,
                          )}
                          %.
                        </>
                      )}
                    </p>
                  )}
                  {!!r.families?.length && (
                    <details style={{ marginBlock: 16 }}>
                      <summary style={{ cursor: "pointer" }}>
                        Unknown flags by held-out family
                      </summary>
                      <p>
                        Counts include both unknown attacks and uncertain flows.
                        Review small samples cautiously.
                      </p>
                      {r.families.map((f) => (
                        <div className="pair" key={f.name}>
                          {f.name}
                          <b>
                            {f.flagged.toLocaleString()} /{" "}
                            {f.rows.toLocaleString()} ·{" "}
                            {((100 * f.flagged) / f.rows).toFixed(2)}%
                          </b>
                        </div>
                      ))}
                    </details>
                  )}
                  <small>Candidate {r.id}</small>
                </section>
              ))}
            </>
          )}
          {page === "Settings" && (
            <section className="panel pad">
              <h2>Workspace settings</h2>
              <div className="pair">
                Console version<b>0.11.0 · Local pilot</b>
              </div>
              {source !== "demo" && (
                <div className="pair">
                  Local storage
                  <b>
                    {data.disk
                      ? data.disk.free_mib.toLocaleString() +
                        " MiB free" +
                        (data.disk.database_bytes === null
                          ? ""
                          : " · SQLite and WAL " +
                            bytes(data.disk.database_bytes))
                      : "Unavailable"}
                  </b>
                </div>
              )}
              {source === "live" && data.shadow_health && (
                <div className="pair">
                  Shadow AI since server start
                  <b>
                    {!data.shadow_health.enabled
                      ? "Rules only"
                      : data.shadow_health.waiting
                        ? "Retry pending"
                        : "Loaded"}{" "}
                    · {data.shadow_health.failures} errors ·{" "}
                    {data.shadow_health.skipped} skipped
                  </b>
                </div>
              )}
              <div className="pair">
                Dark appearance
                <button className="btn" onClick={() => setDark(!dark)}>
                  {dark ? "On" : "Off"}
                </button>
              </div>
              <div className="pair">
                Presentation mode · hide addresses, labels, apps and notes
                <button
                  className="btn"
                  onClick={() => {
                    setFilter("");
                    setChosenApp("");
                    setMask(!mask);
                  }}
                >
                  {mask ? <EyeOff /> : <Eye />}
                  {mask ? "On" : "Off"}
                </button>
              </div>
              <div className="pair">
                Local watchlist entries<b>{data.watch}</b>
              </div>
              <div className="pair">
                Workspace
                <button className="btn" onClick={() => openModal("workspace")}>
                  {sources[source]}
                </button>
              </div>
              {source === "demo" ? (
                <button
                  className="btn"
                  onClick={() => refresh("demo", "", true)}
                >
                  <RefreshCw />
                  Reset sample data
                </button>
              ) : (
                <button
                  className="btn"
                  onClick={() => refresh("demo", "", true)}
                >
                  <LogOut />
                  Disconnect
                </button>
              )}
            </section>
          )}
        </div>
      </main>
      {modal === "workspace" && (
        <Drawer title="Choose workspace" close={close}>
          <button
            className="item"
            onClick={() => {
              if (source === "demo") close();
              else refresh("demo", "", true);
            }}
          >
            <Layers />
            Demo · Sample data{source === "demo" ? <Check /> : <ChevronRight />}
          </button>
          <p>
            Changes to the sample workspace last for this session. No network
            access is needed.
          </p>
          {staticDemo ? (
            <p>
              This is the standalone demo. Start the local application to
              connect to a sensor.
            </p>
          ) : (
            <>
              <h3>Private workspace</h3>
              <p>
                Use a viewer, analyst or admin key from{" "}
                <code>data/access.json</code> on your server. Keys stay in
                memory until you disconnect or reload.
              </p>
              <input
                aria-label="Access key"
                type="password"
                autoComplete="off"
                placeholder={
                  key ? "Use current key or enter another" : "Paste access key"
                }
                value={auth}
                onChange={(e) => setAuth(e.target.value)}
              />
              <div className="tools">
                <button
                  disabled={!auth && !key}
                  className="btn primary"
                  onClick={() => refresh("live", auth || key, true)}
                >
                  <Radio /> Live sensor
                </button>
                <button
                  disabled={!auth && !key}
                  className="btn"
                  onClick={() => refresh("replay", auth || key, true)}
                >
                  <History />
                  Replay
                </button>
              </div>
              {source !== "demo" && (
                <button
                  className="btn"
                  onClick={() => refresh("demo", "", true)}
                >
                  <LogOut />
                  Disconnect
                </button>
              )}
            </>
          )}
          {drawerErr && <p role="alert">{drawerErr}</p>}
          <button className="link" onClick={() => openModal("help")}>
            Setup instructions <ArrowRight size={16} />
          </button>
        </Drawer>
      )}
      {modal === "coverage" && (
        <Drawer title="What’s monitored?" close={close}>
          <h3>Your sensor</h3>
          <p>
            The collector reads IPv4 TCP and UDP packets visible on the selected
            network adapter. Other Wi-Fi devices need their own sensor or
            authorized gateway visibility. The number of addresses includes
            Internet services.
          </p>
          <h3>Live alerts</h3>
          <p>
            Botnet-X checks for patterns of unsuccessful TCP attempts, unusually
            high SYN activity and destinations on your local watchlist. It can
            miss other threats. A quiet dashboard cannot certify a device is
            safe.
          </p>
          <h3>Application names</h3>
          <p>
            On Windows, start the collector with <code>--apps</code> to match
            TCP sockets to executable names. Matching is approximate and can
            miss short connections. Names are stored with local observations and
            included in raw exports.
          </p>
          <h3>Protection limits</h3>
          <p>
            AI scores stay in Model lab for review. Quarantine is a simulation.
            Botnet-X does not change firewall rules or remove malware.
          </p>
          <button className="btn primary" onClick={() => go("Devices")}>
            See observed addresses <ArrowRight />
          </button>
        </Drawer>
      )}
      {modal === "help" && (
        <Drawer title="Getting started" close={close}>
          <h3>Explore a sample incident</h3>
          <p>
            Open a row in Priority incidents. Review the evidence, add a note
            and mark it Investigating. A proposed quarantine only simulates an
            approval process.
          </p>
          <h3>Review recorded traffic</h3>
          <p>
            In your local installation, start the server and import an
            authorized Ethernet capture.
          </p>
          <code className="block">python capture.py --pcap sample.pcap</code>
          <p>
            Use the workspace picker and connect to Replay with your local key.
            The chart ends at the last recorded flow.
          </p>
          <h3>Monitor this Windows computer</h3>
          <p>
            After installation, close the old collector and server. Open
            <code> monitor.cmd</code> once and choose an adapter you have
            permission to monitor. App matching and private diagnostics are
            optional. Keep both windows open.
          </p>
          <p>
            In Live sensor, expand Collector health on Overview to check for
            drops and see the diagnostic filename. Double-click diagnostics.cmd
            to generate an aggregate comparison while capture runs. Pressing
            Ctrl+C in the collector stops monitoring. Wait for delivery to
            finish before closing the server.
          </p>
          <h3>Manual capture on an authorized interface</h3>
          <p>
            Use a separate terminal with capture permissions and replace the
            interface name.
          </p>
          <code className="block">python capture.py --iface eth0</code>
          <p>
            Connect to Live sensor. If no recent flow has arrived, coverage is
            unknown. Live packet evidence drives findings. The CIC model, when
            activated, provides shadow diagnostics until validated for capture.
          </p>
          <a
            href="https://github.com/rahul-kumar-362/Botnet-X"
            target="_blank"
            rel="noreferrer"
            className="link"
          >
            Installation guide <ArrowUpRight size={16} />
          </a>
        </Drawer>
      )}
      {modal === "search" && (
        <Drawer title="Search workspace" close={close}>
          <input
            placeholder="Incident, device or page…"
            aria-label="Search workspace"
            autoFocus
            value={query}
            onChange={(e) => setQuery(e.target.value)}
          />
          {pages
            .filter((p) => search(p, query))
            .map((p) => (
              <button className="item" key={p} onClick={() => go(p)}>
                {p}
                <ChevronRight />
              </button>
            ))}
          {incidents
            .filter((c) => match(c, query))
            .slice(0, 10)
            .map((c) => (
              <button className="item" key={c.id} onClick={() => detail(c)}>
                {caseId(c.id)} · {c.title}
                <ChevronRight />
              </button>
            ))}
          {hosts
            .filter((h) =>
              search(ip(h.addr) + " " + endpointName(h.addr), query),
            )
            .slice(0, 10)
            .map((h) => (
              <button
                className="item"
                key={h.addr}
                onClick={() => {
                  go("Network map");
                  setPeer(h.addr);
                }}
              >
                {ip(h.addr)} {endpointName(h.addr)}
                <Monitor />
              </button>
            ))}
          {!pages.some((p) => search(p, query)) &&
            !incidents.some((c) => match(c, query)) &&
            !hosts.some((h) =>
              search(ip(h.addr) + " " + endpointName(h.addr), query),
            ) && <Empty>No matches</Empty>}
        </Drawer>
      )}
      {modal === "export" && (
        <Drawer title="Export overview" close={close}>
          <h3>{sources[source]}</h3>
          <p>
            The printable overview includes priority incidents and the selected
            traffic window. Choose Save as PDF in the print dialog.
          </p>
          <button
            className="btn primary"
            onClick={() => {
              close();
              setTimeout(() => window.print(), 150);
            }}
          >
            <FileText />
            Print or save PDF
          </button>
          <h3>Investigation data</h3>
          <p>
            The JSON export contains {events.length} flow observations,{" "}
            {incidents.length} incidents across all dates and recent audit
            entries. It includes private addresses, app names, reviews and
            notes.
          </p>
          <button
            className="btn"
            disabled={mask}
            onClick={() => {
              save("botnet-x-" + source, {
                ...data,
                events,
                incidents,
                minutes,
                currentOnly,
              });
              close();
              toast("Export prepared");
            }}
          >
            <Download />
            Download JSON
          </button>
          {mask && <p>Disable presentation mode to export raw data.</p>}
        </Drawer>
      )}
      {modal === "flow" && flow && (
        <Drawer title="Flow details" close={close}>
          {evidence(flow)}
        </Drawer>
      )}
      {modal === "detail" && selected && current && (
        <Drawer
          title={caseId(selected.id) + " · " + sources[source]}
          close={close}
        >
          <div className="row">
            <Badge value={severity(selected.risk)} />
            <Badge value={selected.state} />
            <span className="small">Peak risk {selected.risk}/100</span>
          </div>
          <h2 className="incidentTitle">{selected.title}</h2>
          {evidence(current)}
          <h3>Recommended next step</h3>
          <p>{playbook(selected.title)}</p>
          {data.ollama && !mask && (
            <>
              <button
                disabled={pending}
                className="btn"
                onClick={async () => {
                  setPending(true);
                  const activeView = interaction.current;
                  try {
                    const response = (
                      await api<{ summary: string }>(
                        "incidents/" + selected.id + "/summary",
                        key,
                      )
                    ).summary;
                    if (activeView === interaction.current)
                      setSummary(response);
                  } catch (e) {
                    if (activeView === interaction.current)
                      setDrawerErr(err(e));
                  } finally {
                    setPending(false);
                  }
                }}
              >
                Summarize with local AI
              </button>
              {summary && (
                <p>
                  AI draft · Verify against evidence
                  <br />
                  {summary}
                </p>
              )}
            </>
          )}
          <div className="rule" />
          <h3>Review incident</h3>
          {role === "viewer" ? (
            <p>Read-only access</p>
          ) : (
            <>
              <div className="tools">
                {["Open", "Investigating", "Resolved"]
                  .filter((s) => s !== selected.state)
                  .map((a) => (
                    <button
                      className={
                        "btn " + (a === "Investigating" ? "primary" : "")
                      }
                      key={a}
                      disabled={
                        pending ||
                        (a === "Resolved" && selected.plan !== "None")
                      }
                      onClick={() => change(a)}
                    >
                      {a === "Open"
                        ? "Reopen"
                        : a === "Resolved"
                          ? "Resolve"
                          : "Investigate"}
                    </button>
                  ))}
              </div>
              {!mask && (
                <>
                  <textarea
                    value={note}
                    onChange={(e) => setNote(e.target.value)}
                    maxLength={500}
                    placeholder="Add an investigation note…"
                    aria-label="Note"
                  />
                  <button
                    className="btn"
                    disabled={pending || !note.trim()}
                    onClick={() => change("Note")}
                  >
                    Save note
                  </button>
                </>
              )}
              {selected.state !== "Resolved" && (
                <>
                  <h3>Quarantine simulation · {selected.plan}</h3>
                  <p>
                    No traffic is blocked. Withdraw any plan before resolving.
                  </p>
                  {source === "live" && (
                    <div className="bxExplain">
                      <strong>Impact preview · 15 minutes</strong>
                      {!preview ? (
                        <p>Checking the latest incident evidence…</p>
                      ) : preview.version !== selected.version ? (
                        <p>
                          The incident changed. Close and reopen it to refresh.
                        </p>
                      ) : preview.reason ? (
                        <p>{preview.reason}</p>
                      ) : (
                        preview.scope && (
                          <>
                            <p>
                              Sensor {ip(preview.scope.src)} →{" "}
                              {ip(preview.scope.dst)} · TCP {preview.scope.port}
                              . This scope uses the latest event when proposed,
                              even if an older event is selected.
                            </p>
                            <p>
                              <b>
                                {preview.matching} of {preview.scanned} sampled
                                flows
                              </b>{" "}
                              {preview.matching === 1 ? "matches" : "match"}{" "}
                              this scope, including {preview.unflagged}{" "}
                              unflagged. {bytes(preview.bytes)} · {preview.apps}{" "}
                              matched {preview.apps === 1 ? "app" : "apps"} ·{" "}
                              {preview.unknown}{" "}
                              {preview.unknown === 1 ? "flow" : "flows"} without
                              an app match.
                            </p>
                            <p>
                              Up to 1,000 recent live flows in the last hour.
                              This estimate includes other apps using the same
                              service.
                            </p>
                            {preview.expires && (
                              <p>
                                Expires at {date(preview.expires)}. Approval
                                starts a fresh 15-minute window.
                              </p>
                            )}
                            {preview.changed && (
                              <p role="alert">
                                Latest destination or eligibility changed. The
                                saved scope stays fixed. Withdraw before
                                proposing again.
                              </p>
                            )}
                            {mask && (
                              <p>
                                Leave presentation mode to verify addresses
                                before proposing or approving.
                              </p>
                            )}
                          </>
                        )
                      )}
                    </div>
                  )}
                  <div className="tools">
                    {selected.plan === "None" ? (
                      <button
                        className="btn"
                        disabled={pending || !previewReady}
                        onClick={() => change("Propose")}
                      >
                        Propose quarantine
                      </button>
                    ) : (
                      <>
                        {selected.plan === "Pending" && role !== "analyst" && (
                          <button
                            className="btn"
                            disabled={pending || !previewReady}
                            onClick={() => change("Approve")}
                          >
                            Approve simulation
                          </button>
                        )}
                        <button
                          className="btn"
                          disabled={pending}
                          onClick={() => change("Withdraw")}
                        >
                          Withdraw
                        </button>
                      </>
                    )}
                  </div>
                </>
              )}
            </>
          )}
          {drawerErr && (
            <p role="alert">
              {drawerErr}{" "}
              <button
                className="link"
                onClick={() => {
                  close();
                  refresh();
                }}
              >
                Close and refresh
              </button>
            </p>
          )}
          <h3>Review history</h3>
          {logs(timeline.history)}
          <h3>Evidence timeline · {selected.count} events</h3>
          <p>
            Latest 50 retained observations, newest first. Select one to inspect
            its evidence.
          </p>
          {timeline.events.map((e, i) => (
            <button
              className="item"
              key={i}
              onClick={() => {
                setFlow(e);
                document.querySelector("dialog")?.scrollTo(0, 0);
              }}
            >
              {date(e.ts)} · {ip(e.dst)} · {e.port}
              <ChevronRight size={15} />
            </button>
          ))}
        </Drawer>
      )}
      {notice && (
        <div className="toast" role="status">
          {notice}
        </div>
      )}
    </div>
  );
}
createRoot(document.getElementById("root")!).render(<App />);

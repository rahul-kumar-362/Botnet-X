export type Source = "demo" | "live" | "replay";
export type Sensor = {
  address: string;
  gateway?: string;
  platform: string;
  app?: string;
  lookup:
    | "matched"
    | "unmatched"
    | "off"
    | "other"
    | "unsupported"
    | "restricted"
    | "unavailable"
    | "datagram";
};
export type Review = {
  label: "clear" | "expected" | "threat";
  version: number;
  actor: string;
  ts: number;
};
export type Comparison = { total: number; alerts: number; suggested: number };
export type Validation = {
  model: string;
  policy: string;
  expected: Comparison;
  threat: Comparison;
};
export type CollectorHealth = {
  phase: "running" | "stopped" | "draining" | "failed";
  seconds: number;
  age: number;
  stale: boolean;
  packets: number;
  packet_queue: number;
  packet_peak: number;
  packet_drops: number;
  flow_queue: number;
  flow_peak: number;
  flow_drops: number;
  delivered: number;
  unconfirmed: number;
  fragments?: number;
  incomplete_frames?: number;
  ipv6_seen?: number;
  early_flushes: number;
  max_lag_ms: number;
  diagnostics: number | null;
  diagnostic_error: boolean;
  diagnostic_file?: string | null;
};
type Pattern = {
  src: string;
  dst: string;
  port: number;
  app: string | null;
  samples: number;
  first: number;
  last: number;
  span: number;
} & (
  | {
      kind: "periodic";
      interval: number;
      regular: number;
      double_gaps?: number;
      spaced?: boolean;
      similar: number;
      typical_bytes: number;
      gaps: number[];
    }
  | {
      kind: "retry";
      unanswered: number;
      bursts: number;
      later_reply: boolean;
      reply_at?: number;
      data_at?: number;
      regular_bursts?: boolean;
      burst_interval?: number;
    }
);
export type Rhythms = {
  later_data?: number;
  regular_retries?: number;
  spaced?: number;
  eligible: number;
  failed: number;
  evictions: number;
  gap: boolean;
  count: number;
  periodic: number;
  rows: Pattern[];
};
export type EventRow = {
  reviewable?: boolean;
  forward_packets?: number;
  reverse_packets?: number;
  duration_s?: number;
  shadow_error?: boolean;
  spread_assessment?: "benign" | "class" | "unfamiliar" | "ambiguous";
  first_packet_assessment?: "benign" | "class" | "unfamiliar" | "ambiguous";
  flag_input_changed?: boolean;
  capture_gap?: boolean;
  signals?: { periodic?: { samples: number; interval: number } };
  uid?: string;
  identity?: Sensor;
  assessment?: "benign" | "class" | "unfamiliar" | "ambiguous";
  review?: Review;
  prediction_set?: string[];
  outside_reference?: boolean;
  ts: number;
  src: string;
  dst: string;
  proto: string;
  port: number;
  bytes: number;
  alert: boolean;
  risk: number;
  title: string;
  evidence: string[];
  collector: string;
  case_id?: number;
  shap?: [string, number][];
  p?: number;
  confidence?: number;
  top_class?: string;
  recommendation?: string;
  model?: string;
  policy?: string;
  capture_state?: string;
  model_mode?: "shadow" | "rules";
  shadow_status?: string;
  context?: string[];
};
export type Incident = {
  id: number;
  ts: number;
  first: number;
  src: string;
  title: string;
  risk: number;
  count: number;
  state: string;
  plan: string;
  version: number;
  latest: EventRow;
};
export type Log = {
  ts: number;
  case_id: number | null;
  actor: string;
  action: string;
  note: string;
};
export type Report = {
  id: string;
  source: string;
  accuracy: number;
  macro_f1: number;
  overlap?: {
    matched_rows: number;
    remaining_rows: number;
    accuracy_without_matches: number | null;
  };
  families?: { name: string; rows: number; flagged: number }[];
  false_unknown: number;
  unknown_recall: number;
  created: string;
  test_rows: number;
  unseen_rows: number;
  autoencoder?: { unseen_flag_rate: number; benign_flag_rate: number };
};
export type HourBin = [number, number, number, number, number, number];
export type Snapshot = {
  series?: HourBin[];
  server_version?: string;
  disk?: {
    free_mib: number;
    database_bytes: number | null;
    low: boolean;
  } | null;
  shadow_health?: {
    enabled: boolean;
    failures: number;
    skipped: number;
    waiting: boolean;
  } | null;
  rhythms?: Rhythms | null;
  collector?: CollectorHealth | null;
  source: Source;
  anchor: number;
  last: number | null;
  total: number;
  events: EventRow[];
  incidents: Incident[];
  history: Log[];
  role: string;
  reports: Report[];
  model: Report | null;
  capture_policy?: string | null;
  validation?: Validation | null;
  shift?: {
    psi: number;
    review: boolean;
    collector: string;
    size: number;
  } | null;
  watch: number;
  ollama: boolean;
};
export type Timeline = {
  events: EventRow[];
  history: Log[];
  preview?: {
    version: number;
    reason?: string;
    scope?: { src: string; dst: string; port: number };
    changed?: boolean;
    scanned: number;
    matching: number;
    unflagged: number;
    apps: number;
    unknown: number;
    bytes: number;
    expires?: number | null;
  };
};
export const severity = (n: number) =>
  n >= 90 ? "Critical" : n >= 70 ? "High" : n >= 40 ? "Medium" : "Low";
export const levels = ["Critical", "High", "Medium", "Low"];
export const colors = ["#ea5265", "#f38b46", "#eab743", "#5c8eed"];
export const clock = (t: number) =>
  new Date(t * 1000).toLocaleTimeString("en-GB", {
    hour: "2-digit",
    minute: "2-digit",
  });
export const date = (t: number) =>
  new Date(t * 1000).toLocaleString("en-GB", {
    dateStyle: "medium",
    timeStyle: "medium",
  });
export const bytes = (v: number) =>
  v < 1000
    ? v + " B"
    : v < 1000000
      ? (v / 1000).toFixed(1) + " KB"
      : v < 1e9
        ? (v / 1e6).toFixed(1) + " MB"
        : (v / 1e9).toFixed(2) + " GB";
export const ago = (a: number, t: number) => {
  const n = Math.max(0, Math.round(a - t));
  return n < 60
    ? n + "s ago"
    : n < 3600
      ? Math.floor(n / 60) + "m ago"
      : n < 86400
        ? Math.floor(n / 3600) + "h ago"
        : Math.floor(n / 86400) + "d ago";
};
export const caseId = (id: number) => "BX-" + String(id).padStart(4, "0");
export const localRange = (address: string) => {
  const a = address.toLowerCase();
  if (a.includes(":")) {
    return a === "::1" || /^(fc|fd|fe[89ab])/.test(a);
  }
  const [x, y] = a.split(".").map(Number);
  return (
    x === 10 ||
    x === 127 ||
    (x === 192 && y === 168) ||
    (x === 172 && y >= 16 && y <= 31) ||
    (x === 169 && y === 254)
  );
};
export const shadowLabel = (status?: string) =>
  status?.startsWith("unknown")
    ? "Outside / uncertain reference"
    : status === "ambiguous"
      ? "Ambiguous reference"
      : "Within reference";
export const playbook = (title: string) =>
  /periodic|bot|beacon/i.test(title)
    ? "Check whether the device runs a scheduled service. Compare its destination with approved software and review other hosts contacting the same peer."
    : /outbound|transfer/i.test(title)
      ? "Confirm the transfer with the device owner and compare the destination with approved backups."
      : /fan-out/i.test(title)
        ? "Check which application made the attempts. Compare replies and resets on the same port, and look for collection gaps or connectivity problems before escalating."
        : /port/i.test(title)
          ? "Check the asset inventory for an approved discovery job. Review the destination ports and expected service activity."
          : "Verify the source device and destination with the owner. Compare recent flows with expected activity before requesting containment.";
const scenarios: [string, number, string, number, string][] = [
  [
    "Periodic connections",
    94,
    "10.0.0.14",
    443,
    "Repeated connections to one peer at regular intervals. This can also be scheduled software.",
  ],
  [
    "Unusual outbound transfer",
    82,
    "10.0.0.21",
    443,
    "Outbound data was more than eight times the response volume.",
  ],
  [
    "Port sweep",
    76,
    "10.0.0.18",
    8080,
    "Twelve distinct endpoints were contacted in 90 seconds.",
  ],
  [
    "Prolonged web connection",
    58,
    "10.0.0.32",
    80,
    "The session stayed open for more than 15 seconds with few replies.",
  ],
  [
    "Host fan-out",
    52,
    "10.0.0.25",
    53,
    "One device contacted ten destinations in 90 seconds.",
  ],
  [
    "Unrecognized pattern",
    38,
    "10.0.0.11",
    443,
    "The example sits outside the usual flow distribution.",
  ],
  [
    "Periodic connections",
    71,
    "10.0.0.17",
    443,
    "The same peer was contacted periodically. Check scheduled tasks.",
  ],
  [
    "Outbound volume spike",
    61,
    "10.0.0.30",
    443,
    "Outbound traffic rose sharply across several flows.",
  ],
  [
    "Host fan-out",
    43,
    "10.0.0.16",
    53,
    "A group of short connections reached multiple destinations.",
  ],
  [
    "Unrecognized pattern",
    35,
    "10.0.0.23",
    80,
    "The example needs analyst review.",
  ],
];
export function demo(): Snapshot {
  const anchor = Math.floor(Date.now() / 1000),
    events: EventRow[] = [],
    incidents: Incident[] = [];
  let seed = 771;
  const rand = () => (seed = (seed * 16807) % 2147483647) / 2147483647;
  for (let i = 0; i < 60; i++) {
    const n = Math.round(
      6 +
        3 * Math.sin(i * 0.45) +
        rand() * 7 +
        13 * Math.exp(-((i - 36) ** 2) / 13) +
        8 * Math.exp(-((i - 14) ** 2) / 9),
    );
    for (let j = 0; j < n; j++) {
      const port = [443, 443, 443, 80, 53, 22][Math.floor(rand() * 6)];
      events.push({
        ts: anchor - (60 - i) * 60 + rand() * 59,
        src: "10.0.0." + (10 + Math.floor(rand() * 24)),
        dst: [
          "192.0.2.9",
          "192.0.2.24",
          "198.51.100.4",
          "10.0.0.2",
          "10.0.0.5",
        ][Math.floor(rand() * 5)],
        proto: port === 53 ? "UDP" : "TCP",
        port,
        bytes: Math.round(1600 + rand() * 136000),
        risk: 0,
        title: "Observed flow",
        evidence: [],
        collector: "fixture",
        alert: false,
      });
    }
  }
  scenarios.forEach(([title, risk, src, port, reason], i) => {
    const ts =
        anchor - [72, 264, 435, 710, 864, 1012, 1312, 1682, 2364, 3072][i],
      count = [12, 4, 14, 6, 10, 2, 7, 3, 11, 1][i],
      id = 1048 - i;
    const latest = {
      ts,
      src,
      dst: i === 6 ? "203.0.113.8" : "203.0.113." + (8 + i),
      proto: port === 53 ? "UDP" : "TCP",
      port,
      bytes: i === 1 ? 780000 : 3100,
      risk,
      title,
      evidence: [reason],
      collector: "fixture",
      alert: true,
      case_id: id,
    };
    for (let j = 0; j < count; j++)
      events.push({
        ...latest,
        ts: ts - 7 * j,
        port: i === 2 ? port + j : port,
        dst: i === 4 || i === 8 ? "192.0.2." + (50 + j) : latest.dst,
      });
    incidents.push({
      id,
      ts,
      first: ts - 7 * (count - 1),
      src,
      title,
      risk,
      count,
      state: i > 7 ? "Resolved" : i === 1 || i === 4 ? "Investigating" : "Open",
      plan: "None",
      version: 1,
      latest,
    });
  });
  events.sort((a, b) => b.ts - a.ts);
  return {
    source: "demo",
    events,
    incidents,
    history: [],
    anchor,
    last: events[0].ts,
    total: events.length,
    role: "demo",
    reports: [],
    model: null,
    watch: 0,
    ollama: false,
  };
}
export async function api<T>(
  path: string,
  key: string,
  body?: object,
): Promise<T> {
  const r = await fetch("/api/" + path, {
    headers: {
      Authorization: "Bearer " + key,
      ...(body ? { "Content-Type": "application/json" } : {}),
    },
    method: body ? "POST" : "GET",
    body: body ? JSON.stringify(body) : undefined,
    signal: AbortSignal.timeout(
      path.endsWith("summary") || path === "lab07/compare"
        ? 50000
        : path === "desk"
          ? 25000
          : 10000,
    ),
  });
  if (!r.ok)
    throw new Error(
      (await r.json().catch(() => null))?.detail ||
        "Service unavailable. Check the local server.",
    );
  return r.json();
}
export function save(name: string, rows: unknown) {
  const url = URL.createObjectURL(
    new Blob([JSON.stringify(rows, null, 2)], { type: "application/json" }),
  );
  const a = document.createElement("a");
  a.href = url;
  a.download = name + ".json";
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

import { ProtocolStudy } from "./protocol";
import { useRef, useState } from "react";
import { FlaskConical, Upload, Download, Play } from "lucide-react";
import { save } from "./data";
import { release } from "./release07";
import "./lab07.css";
import { Transfer } from "./transfer";

const names = {
  real_only: "Real only",
  augmented: "With synthetic data",
  guard: "With review guard",
};
const states: Record<string, string> = {
  responded: "TCP reply",
  unanswered: "No reply seen",
  refused: "Refused or reset",
  partial: "Partial TCP",
  datagram: "UDP",
};
const keys = ["real_only", "augmented", "guard"] as const;
const tabs = [
  "Benchmark",
  "Unseen families",
  "Stress test",
  "My sample",
  "Data coverage",
  "Cross-dataset",
  "Protocol study",
];
type Mode = (typeof keys)[number];
type Count = {
  rows: number;
  class: number;
  unfamiliar: number;
  ambiguous: number;
  benign: number;
};
type Group = {
  known_benign: Count;
  known: Count;
  unseen: Count;
  monday: Count;
};
type Training = {
  format: "bx07-training";
  hardware: { requested: string };
  results: Record<
    "real_only" | "augmented",
    {
      classifier: { macro_f1: number };
      gate: Group & {
        bot: Count & { correct: number; predicted: number };
        unseen_by_family: Record<string, Count>;
      };
    }
  >;
  guard: Group & { families: Record<string, Count> };
  extra_trees: { macro_f1: number };
};
type Sample = {
  format: "bx07-sample" | "bx07-stress";
  model_id: string;
  guarded: number;
  profiles: Record<Mode, { total: Count; by_state: Record<string, Count> }>;
};
type Totals = { tp: number; tn: number; fp: number; fn: number };
type Reference = {
  per_observation: Totals;
  distinct_unambiguous_inputs: Totals;
};
const included = release as {
  training: Training;
  stress: Sample;
  coverage: {
    source: number;
    unique: number;
    conflicts: number;
    duplicates: number;
    classes: Record<string, number[]>;
    transfer: Record<string, Reference>;
  };
};
const fmt = (n: number) => n.toLocaleString("en-US");
const pct = (n: number, d = 1) => (d ? ((n * 100) / d).toFixed(2) + "%" : "—");
const fraction = (n: number, d: number) => fmt(n) + " / " + fmt(d);
const rowCount = (v: number) =>
  Number.isSafeInteger(v) && v >= 0 && v <= 10000000;
const fields = ["rows", "class", "unfamiliar", "ambiguous", "benign"] as const;
function valid(c: Count) {
  return (
    !!c &&
    fields.every((k) => rowCount(c[k])) &&
    c.class + c.unfamiliar + c.ambiguous + c.benign === c.rows
  );
}
const rate = (n: number) => Number.isFinite(n) && n >= 0 && n <= 1;
function read07(input: unknown): Training | Sample {
  const t = input as Training;
  if (t?.format === "bx07-training") {
    const labels = Object.keys(included.training.guard.families);
    if (
      !rate(t.extra_trees.macro_f1) ||
      !["cpu", "t4", "cuda"].includes(t.hardware.requested)
    )
      throw Error();
    for (const key of keys) {
      const g = key === "guard" ? t.guard : t.results[key].gate;
      const fam =
        key === "guard"
          ? t.guard.families
          : t.results[key].gate.unseen_by_family;
      if (
        ![g.known, g.known_benign, g.unseen, g.monday].every(valid) ||
        g.known.rows !== 135000 ||
        g.monday.rows !== 100000 ||
        g.unseen.rows !== 30000 ||
        g.known_benign.rows !== included.training.guard.known_benign.rows
      )
        throw Error();
      if (
        Object.keys(fam).length !== labels.length ||
        !labels.every(
          (k) =>
            valid(fam[k]) &&
            fam[k].rows === included.training.guard.families[k].rows,
        ) ||
        !fields.every(
          (f) => labels.reduce((n, k) => n + fam[k][f], 0) === g.unseen[f],
        )
      )
        throw Error();
      if (key !== "guard") {
        const m = t.results[key],
          b = m.gate.bot;
        if (
          !rate(m.classifier.macro_f1) ||
          !valid(b) ||
          b.rows !== included.training.results[key].gate.bot.rows ||
          !rowCount(b.correct) ||
          !rowCount(b.predicted) ||
          b.correct > b.class ||
          b.correct > b.predicted ||
          b.predicted > g.known.rows
        )
          throw Error();
      }
    }
    return t;
  }
  const s = input as Sample;
  if (
    s?.format !== "bx07-sample" ||
    typeof s.model_id !== "string" ||
    !/^[0-9a-f]{16}$/.test(s.model_id) ||
    !rowCount(s.guarded)
  )
    throw Error();
  const base = s.profiles.real_only;
  for (const k of keys) {
    const p = s.profiles[k];
    const records = Object.entries(p.by_state);
    if (
      !valid(p.total) ||
      !p.total.rows ||
      p.total.rows > 2000 ||
      !records.length ||
      records.length !== Object.keys(base.by_state).length ||
      !records.every(
        ([state, c]) =>
          Object.hasOwn(states, state) &&
          valid(c) &&
          c.rows > 0 &&
          c.rows === base.by_state[state].rows,
      ) ||
      !fields.every(
        (f) => records.reduce((v, [, c]) => v + c[f], 0) === p.total[f],
      )
    )
      throw Error();
  }
  if (s.guarded !== base.total.benign - s.profiles.guard.total.benign)
    throw Error();
  for (const [name, c] of Object.entries(s.profiles.guard.by_state)) {
    const raw = base.by_state[name];
    if (
      raw.class !== c.class ||
      raw.ambiguous !== c.ambiguous ||
      c.benign > raw.benign ||
      raw.benign - c.benign !== c.unfamiliar - raw.unfamiliar
    )
      throw Error();
  }
  // Rebuild the allowlist to keep unrecognised metadata out of exported counts.
  const clean = (c: Count) =>
    Object.fromEntries(fields.map((k) => [k, c[k]])) as Count;
  return {
    format: s.format,
    model_id: s.model_id,
    guarded: s.guarded,
    profiles: Object.fromEntries(
      keys.map((k) => {
        const g = s.profiles[k];
        return [
          k,
          {
            total: clean(g.total),
            by_state: Object.fromEntries(
              Object.entries(g.by_state).map(([state, c]) => [state, clean(c)]),
            ),
          },
        ];
      }),
    ) as Sample["profiles"],
  };
}
function Metrics({ items }: { items: string[][] }) {
  return (
    <div className="met7">
      {items.map(([k, n, desc]) => (
        <div key={k}>
          <span>{k}</span>
          <b>{n}</b>
          <small>{desc}</small>
        </div>
      ))}
    </div>
  );
}
function Benchmark({ t }: { t: Training }) {
  return (
    <>
      <Metrics
        items={[
          ["Real observations", "1,000,000", "600,000 used for fitting"],
          ["Synthetic variants", "300,000", "Training partition only"],
          ["Stress scenarios", "100,000", "Five observation states"],
        ]}
      />
      <div className="grid7">
        <table>
          <thead>
            <tr>
              <th>Experiment</th>
              <th>Macro F1</th>
              <th>Bot recall</th>
              <th>Bot precision</th>
              <th>Benign sent to review</th>
              <th>Unseen called benign</th>
            </tr>
          </thead>
          <tbody>
            {keys.map((k) => {
              const m = k === "guard" ? null : t.results[k],
                g = m ? m.gate : t.guard,
                b = m?.gate.bot;
              return (
                <tr key={k}>
                  <th>{names[k]}</th>
                  {m && b ? (
                    <>
                      <td>{pct(m.classifier.macro_f1)}</td>
                      <td>
                        {fraction(b.correct, b.rows)} · {pct(b.correct, b.rows)}
                      </td>
                      <td>{pct(b.correct, b.predicted)}</td>
                    </>
                  ) : (
                    <td colSpan={3}>Keeps attack predictions from Real only</td>
                  )}
                  <td>
                    {pct(
                      g.known_benign.rows - g.known_benign.benign,
                      g.known_benign.rows,
                    )}
                  </td>
                  <td>{pct(g.unseen.benign, g.unseen.rows)}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
      <p>
        Macro F1 measures raw predictions on 135,000 known test rows. Extra
        Trees scored {pct(t.extra_trees.macro_f1)} on the same rows. Bot results
        include uncertainty checks. Known classes share capture days with
        training.
      </p>
      <div className="note7">
        <strong>What the guard changes</strong>
        <p>
          It withholds a benign prediction when TCP evidence is incomplete, the
          two models disagree on benign, or Extra Trees gives weak support. On
          the separate Monday sample it sent{" "}
          {fmt(t.guard.monday.rows - t.guard.monday.benign)} of 100,000 benign
          flows for review. It never creates an incident.
        </p>
      </div>
    </>
  );
}
function Families({ t }: { t: Training }) {
  const fam = t.guard.families,
    sorted = Object.keys(fam).sort(
      (a, b) => fam[b].benign / fam[b].rows - fam[a].benign / fam[a].rows,
    );
  return (
    <>
      <h3>Attacks called benign</h3>
      <p>
        These families were withheld from training and calibration. Lower is
        better. An unfamiliar result leaves the decision open.
      </p>
      <div className="grid7">
        <table>
          <thead>
            <tr>
              <th>Family</th>
              <th>Rows</th>
              <th>Real only</th>
              <th>With synthetic data</th>
              <th>Guarded misses</th>
              <th>Guarded miss rate</th>
            </tr>
          </thead>
          <tbody>
            {sorted.map((k) => {
              const c = fam[k];
              return (
                <tr key={k}>
                  <th>{k}</th>
                  <td>{fmt(c.rows)}</td>
                  <td>
                    {fmt(t.results.real_only.gate.unseen_by_family[k].benign)}
                  </td>
                  <td>
                    {fmt(t.results.augmented.gate.unseen_by_family[k].benign)}
                  </td>
                  <td>{fmt(c.benign)}</td>
                  <td>
                    <span className="meter7">
                      <i style={{ width: pct(c.benign, c.rows) }} />
                    </span>
                    {pct(c.benign, c.rows)}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
      <p>
        Across all 30,000 held-out rows the guard left{" "}
        {fmt(t.guard.unseen.unfamiliar)} unfamiliar and assigned{" "}
        {fmt(t.guard.unseen.class)} to a known attack class. An attack class can
        still be the wrong family.
      </p>
    </>
  );
}
function remainder(g: Sample["profiles"][Mode]) {
  const rows = g.total.rows - (g.by_state.unanswered?.rows || 0);
  const unfamiliar =
    g.total.unfamiliar - (g.by_state.unanswered?.unfamiliar || 0);
  return fraction(unfamiliar, rows) + " · " + pct(unfamiliar, rows);
}
function Workload({ s, mode }: { s: Sample; mode: Mode }) {
  const g = s.profiles[mode];
  const ordered = Object.entries(g.by_state).sort(
    ([, a], [, b]) => b.unfamiliar - a.unfamiliar,
  );
  return (
    <div className="note7 load9">
      <strong>Which flows were unfamiliar?</strong>
      <p>
        Share of unfamiliar results by connection state. Each bar uses the same
        total of {fmt(g.total.unfamiliar)} unfamiliar observations.
      </p>
      {ordered.map(([name, c]) => (
        <div className="loadRow9" key={name}>
          <span>{states[name]}</span>
          <div>
            <i style={{ width: pct(c.unfamiliar, g.total.unfamiliar || 1) }} />
          </div>
          <b>
            {fmt(c.unfamiliar)} · {pct(c.unfamiliar, g.total.unfamiliar)}
          </b>
        </div>
      ))}
      <p>
        Excluding unanswered TCP for comparison, the unfamiliar share is{" "}
        <b>{remainder(g)}</b>. Every flow stays in the original totals.
      </p>
      {mode === "guard" && s.guarded > 0 && (
        <p>
          The guard withheld {fmt(s.guarded)} benign predictions.{" "}
          {ordered
            .map(
              ([name, c]) =>
                [
                  states[name],
                  s.profiles.real_only.by_state[name].benign - c.benign,
                ] as const,
            )
            .filter(([, n]) => n > 0)
            .map(([label, n]) => label + " " + fmt(n))
            .join(" · ")}
        </p>
      )}
    </div>
  );
}
function CompareSessions({ s, mode }: { s: Sample; mode: Mode }) {
  const [ref, set] = useState<Sample>(),
    [error, fail] = useState("");
  async function load(f?: File) {
    if (!f) return;
    fail("");
    set(undefined);
    try {
      if (f.size > 500000) throw Error();
      const d = read07(JSON.parse(await f.text()));
      if (d.format !== "bx07-sample" || d.model_id !== s.model_id)
        throw Error();
      set(d);
    } catch {
      fail("Choose a saved sample from the same model report.");
    }
  }
  const a = s.profiles[mode],
    b = ref?.profiles[mode];
  const present = Object.keys(states).filter(
    (k) => a.by_state[k] || b?.by_state[k],
  );
  const shared = present.filter((k) => a.by_state[k] && b?.by_state[k]);
  const denom = shared.reduce((n, k) => n + a.by_state[k].rows, 0);
  const rate = (c?: Count) => (c && c.rows ? c.unfamiliar / c.rows : 0);
  const adjusted =
    b && denom
      ? shared.reduce(
          (v, k) =>
            v +
            (rate(a.by_state[k]) - rate(b.by_state[k])) * a.by_state[k].rows,
          0,
        ) / denom
      : null;
  return (
    <div className="note7">
      <div className="head7">
        <strong>Compare another session</strong>
        <label className="btn" style={{ cursor: "pointer" }}>
          Choose reference JSON
          <input
            type="file"
            aria-label="Reference counts"
            accept=".json"
            hidden
            onChange={(e) => {
              void load(e.target.files?.[0]);
              e.target.value = "";
            }}
          />
        </label>
      </div>
      {error && <p role="alert">{error}</p>}
      {b ? (
        <>
          <p>
            {names[mode]} · Reference {fmt(b.total.rows)} rows · Selected{" "}
            {fmt(a.total.rows)} rows. Figures show the share marked unfamiliar.
          </p>
          <div className="grid7">
            <table>
              <thead>
                <tr>
                  <th>State</th>
                  <th>Reference</th>
                  <th>Selected</th>
                  <th>Change in points</th>
                </tr>
              </thead>
              <tbody>
                {["all", ...present].map((k) => {
                  const l = k === "all" ? b.total : b.by_state[k],
                    r = k === "all" ? a.total : a.by_state[k];
                  return (
                    <tr key={k}>
                      <th>{states[k] || "Overall"}</th>
                      <td>{l ? pct(l.unfamiliar, l.rows) : "—"}</td>
                      <td>{r ? pct(r.unfamiliar, r.rows) : "—"}</td>
                      <td>
                        {l && r ? ((rate(r) - rate(l)) * 100).toFixed(2) : "—"}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
          <p>
            {adjusted === null
              ? "No shared states."
              : "Change at the selected traffic mix: " +
                (adjusted * 100).toFixed(2) +
                " percentage points. Weighted by " +
                fmt(denom) +
                " selected rows in shared states."}{" "}
            Different sessions may overlap. No verified outcome labels.
          </p>
          <p>
            Unfamiliar outside unanswered TCP · Reference {remainder(b)} ·
            Selected {remainder(a)}
          </p>
          <button className="link" onClick={() => set(undefined)}>
            Remove reference
          </button>
        </>
      ) : (
        <p>
          Use saved comparison counts from another session. Files stay in this
          browser.
        </p>
      )}
    </div>
  );
}
function Profiles({ s }: { s: Sample }) {
  const [mode, set] = useState<Mode>("guard"),
    group = s.profiles[mode];
  return (
    <>
      <Metrics
        items={[
          ["Observations", fmt(group.total.rows), "Same rows for each model"],
          [
            "Unfamiliar",
            pct(group.total.unfamiliar, group.total.rows),
            fmt(group.total.unfamiliar) + " left for review",
          ],
          [
            "Benign labels withheld",
            fmt(s.guarded),
            "Guard compared with Real only",
          ],
        ]}
      />
      <div className="switch7">
        {keys.map((k) => (
          <button key={k} aria-pressed={mode === k} onClick={() => set(k)}>
            {names[k]}
          </button>
        ))}
      </div>
      <div className="grid7">
        <table>
          <thead>
            <tr>
              <th>Observation</th>
              <th>Rows</th>
              <th>Benign</th>
              <th>Unfamiliar</th>
              <th>Attack class</th>
              <th>Ambiguous</th>
            </tr>
          </thead>
          <tbody>
            {Object.entries({ all: group.total, ...group.by_state }).map(
              ([k, c]) => (
                <tr key={k}>
                  <th>{states[k] ?? "All observations"}</th>
                  <td>{fmt(c.rows)}</td>
                  <td>{fmt(c.benign)}</td>
                  <td>{fmt(c.unfamiliar)}</td>
                  <td>{fmt(c.class)}</td>
                  <td>{fmt(c.ambiguous)}</td>
                </tr>
              ),
            )}
          </tbody>
        </table>
      </div>
      <p>
        Model report {s.model_id} · These observations have no verified labels.
        Counts describe behaviour only. A missing reply cannot establish safety.
      </p>
      {s.format === "bx07-sample" && (
        <>
          <Workload s={s} mode={mode} />
          <CompareSessions s={s} mode={mode} />
        </>
      )}
    </>
  );
}
function Coverage() {
  const c = included.coverage;
  return (
    <>
      <Metrics
        items={[
          ["Source rows", fmt(c.source), "Five revised CIC-IDS-2017 files"],
          [
            "Conflicting rows removed",
            fmt(c.conflicts),
            fmt(c.duplicates) + " duplicates removed",
          ],
          ["Unique inputs", fmt(c.unique), "Before sampling one million"],
        ]}
      />
      <div className="grid7">
        <table>
          <thead>
            <tr>
              <th>Source class</th>
              <th>Real fit</th>
              <th>Synthetic fit</th>
              <th>Calibration</th>
              <th>Known test</th>
            </tr>
          </thead>
          <tbody>
            {Object.entries(c.classes).map(([label, row]) => (
              <tr key={label}>
                <th>{label}</th>
                {row.map((n, j) => (
                  <td key={j}>{fmt(n)}</td>
                ))}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <p>
        Synthetic rows rescale timing from individual training examples and
        inherit their labels. We reserved 100,000 benign Monday rows and 30,000
        held-out attacks separately.
      </p>
      <h3>External portability check</h3>
      <p>
        A separate four-field model uses protocol, destination port, duration
        and packet count. Results below apply only to that model and the sampled
        sources.
      </p>
      <div className="grid7">
        <table>
          <thead>
            <tr>
              <th>External sample</th>
              <th>Positives identified</th>
              <th>False positives</th>
              <th>Distinct positives identified</th>
            </tr>
          </thead>
          <tbody>
            {Object.entries(c.transfer).map(([label, a]) => {
              const r = a.per_observation,
                d = a.distinct_unambiguous_inputs;
              return (
                <tr key={label}>
                  <th>{label}</th>
                  <td>{fraction(r.tp, r.tp + r.fn)}</td>
                  <td>{fraction(r.fp, r.fp + r.tn)}</td>
                  <td>{fraction(d.tp, d.tp + d.fn)}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
      <p>
        Distinct inputs exclude conflicting labels and repeats. Source notes and
        limitations are in docs/v07.md.
      </p>
    </>
  );
}

export function Experiments({
  canRun,
  count,
  evaluate,
}: {
  canRun: boolean;
  count: number;
  evaluate: () => Promise<unknown>;
}) {
  const [tab, setTab] = useState(0),
    [t, setT] = useState<Training>(included.training),
    [s, setS] = useState<Sample>(),
    [own, setOwn] = useState(false),
    [version, advance] = useState(0),
    [busy, setBusy] = useState(false),
    [error, setError] = useState("");
  const file = useRef<HTMLInputElement>(null);
  async function load(f?: File) {
    if (!f || busy) return;
    setBusy(true);
    setError("");
    try {
      if (f.size > 500000) throw Error();
      const doc = read07(JSON.parse(await f.text()));
      if (doc.format === "bx07-training") {
        setT(doc);
        setTab(0);
        setS(undefined);
      } else {
        advance((n) => n + 1);
        setS(doc);
        setTab(3);
      }
      setOwn(false);
    } catch {
      setError(
        "Choose a v0.7 training report or sample comparison JSON. An incompatible or incomplete file cannot be displayed.",
      );
    } finally {
      setBusy(false);
      if (file.current) file.current.value = "";
    }
  }
  async function run() {
    if (!canRun || busy || count !== 2000) return;
    setBusy(true);
    setError("");
    try {
      const doc = read07(await evaluate());
      if (doc.format !== "bx07-sample") throw Error();
      advance((n) => n + 1);
      setS(doc);
      setOwn(true);
      setTab(3);
    } catch {
      setError(
        "Comparison could not finish. Check the local diagnostic and try compare-v07.cmd.",
      );
    } finally {
      setBusy(false);
    }
  }
  const status =
    tab === 6
      ? "v0.9 protocol study · CPU"
      : tab === 5
        ? "v0.8 transfer study · CPU"
        : tab === 4
          ? "Included dataset"
          : tab === 2
            ? "Included simulation · CPU"
            : tab === 3
              ? s
                ? own
                  ? "Last comparison"
                  : "Imported diagnostic"
                : "Private session"
              : (t === included.training ? "Included run" : "Imported run") +
                " · " +
                t.hardware.requested.toUpperCase();
  return (
    <section className="panel pad x07">
      <div className="head7">
        <div>
          <h2>
            <FlaskConical size={18} />
            Candidate evaluation
          </h2>
          <p>{status} · Offline only · Active model unchanged</p>
        </div>
        <div className="tools7">
          <input
            type="file"
            accept=".json,application/json"
            ref={file}
            hidden
            onChange={(e) => void load(e.target.files?.[0])}
          />
          {(s || t !== included.training) && (
            <button
              disabled={busy}
              className="btn"
              onClick={() => {
                setT(included.training);
                setS(undefined);
                setTab(0);
                setOwn(false);
                setError("");
              }}
            >
              Reset
            </button>
          )}
          <button
            disabled={busy}
            className="btn"
            onClick={() => file.current?.click()}
          >
            <Upload size={16} /> Open v0.7 report
          </button>
        </div>
      </div>
      {error && (
        <div className="note7" role="alert">
          {error}
        </div>
      )}
      <div className="tabs7">
        {tabs.map((label, i) => (
          <button
            key={label}
            aria-pressed={i === tab}
            onClick={() => {
              setTab(i);
              setError("");
            }}
          >
            {label}
          </button>
        ))}
      </div>
      {tab === 0 && <Benchmark t={t} />}
      {tab === 1 && <Families t={t} />}
      {tab === 2 && (
        <>
          <h3>Simulated connection states</h3>
          <p>
            These distinct cases test the included models. None share a
            projected input with the real or synthetic training rows. The
            templates carry no attack labels.
          </p>
          <Profiles s={included.stress} />
        </>
      )}
      {tab === 3 && (
        <>
          <div className="head7">
            <div>
              <h3>
                {canRun
                  ? fmt(count) + " / 2,000 diagnostic rows"
                  : "Compare saved observations"}
              </h3>
              <p>
                {canRun
                  ? "Only totals from the current private sample return to this browser. Keep the collector open."
                  : "Open a v0.7 comparison JSON or connect as a local analyst with diagnostics enabled and presentation mode off."}
              </p>
            </div>
            <div className="tools7">
              {canRun && (
                <button
                  className="btn primary"
                  disabled={busy || count !== 2000}
                  onClick={() => void run()}
                >
                  <Play size={15} />
                  {busy ? "Comparing…" : "Compare this session"}
                </button>
              )}
              {s && own && (
                <button
                  className="btn"
                  onClick={() => save("v07-comparison", s)}
                >
                  <Download size={15} />
                  Save counts
                </button>
              )}
            </div>
          </div>
          {s ? (
            <Profiles key={version} s={s} />
          ) : (
            <div className="note7">
              For an earlier saved session run compare-v07.cmd and select the
              filename shown under Collector health. Open the resulting
              comparison JSON here. Keep raw JSONL files private.
            </div>
          )}
        </>
      )}
      {tab === 4 && <Coverage />}
      {tab === 5 && <Transfer />}
      {tab === 6 && <ProtocolStudy />}
    </section>
  );
}

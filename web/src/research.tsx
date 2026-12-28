import { useRef, useState } from "react";
import { FileUp } from "lucide-react";

const profiles = [
  ["reference34", "Reference · 34"],
  ["shared21", "Shared · 21"],
  ["windows23", "TCP windows · 23"],
] as const;
type Report = {
  heading: string;
  columns: string[];
  rows: string[][];
  note: string;
};

function num(value: unknown) {
  if (typeof value !== "number" || !Number.isFinite(value) || value < 0)
    throw Error();
  return value;
}
function count(n: unknown) {
  const v = num(n);
  if (!Number.isSafeInteger(v)) throw Error();
  return v;
}
function pct(n: number) {
  if (num(n) > 1) throw Error();
  return (100 * n).toFixed(2) + "%";
}
function ratio(n: unknown, d: unknown) {
  const a = count(n),
    b = count(d);
  if (a > b) throw Error();
  return b
    ? a.toLocaleString() + " / " + b.toLocaleString() + " · " + pct(a / b)
    : "—";
}
export function parseResearch(input: string): Report {
  const r = JSON.parse(input);
  if (r.format === "bx06-comparison") {
    const n = count(r.profiles.reference34.total.rows);
    if (!n) throw Error();
    return {
      heading:
        r.input === "PCAP prefix" ? "PCAP sample" : "Saved diagnostic sample",
      columns: [
        "Features",
        "Unfamiliar",
        "TCP reply · unfamiliar",
        "Partial TCP · unfamiliar",
        "Unanswered · benign prediction",
        "UDP · unfamiliar",
        "Attack class",
      ],
      rows: profiles.map(([key, name]) => {
        const v = r.profiles[key],
          s = v.by_state,
          t = v.total;
        if (
          t.rows !== n ||
          count(t.unfamiliar) +
            count(t.class) +
            count(t.benign) +
            count(t.ambiguous) !==
            n
        )
          throw Error();
        const state = (k: string) =>
          s[k] ? ratio(s[k].unfamiliar, s[k].rows) : "—";
        return [
          name,
          ratio(t.unfamiliar, n),
          state("responded"),
          state("partial"),
          s.unanswered ? ratio(s.unanswered.benign, s.unanswered.rows) : "—",
          state("datagram"),
          ratio(t.class, n),
        ];
      }),
      note: "Each model scored the same observations. A benign prediction on an unanswered connection does not establish safety. These unlabelled counts cannot measure accuracy.",
    };
  }
  if (r.version !== "0.6.0" || r.mode !== "offline only") throw Error();
  const device = r.profiles.reference34.train_device;
  if (typeof device !== "string" || !/^(cpu|cuda(:[0-9]+)?)$/.test(device))
    throw Error();
  return {
    heading: "CIC-IDS-2017 · " + device.toUpperCase(),
    columns: [
      "Features",
      "Macro F1",
      "Bot recall",
      "Bot precision",
      "Monday · attack class",
      "Held-out · unfamiliar",
    ],
    rows: profiles.map(([key, name]) => {
      const v = r.profiles[key],
        g = v.gate;
      if (v.train_device !== device) throw Error();
      return [
        name,
        pct(v.classifier.macro_f1),
        ratio(g.bot.correct, g.bot.rows),
        ratio(g.bot.correct, g.bot.predicted),
        ratio(g.monday.class, g.monday.rows),
        ratio(g.unseen.unfamiliar, g.unseen.rows),
      ];
    }),
    note: "Macro F1 uses classifier predictions. Bot results include abstentions in the recall denominator. Monday is a separate benign day. Known classes share source captures with training.",
  };
}

export function ResearchComparison() {
  const [report, setReport] = useState<Report | null>(null),
    [error, setError] = useState(false);
  const picker = useRef<HTMLInputElement>(null);
  return (
    <section className="panel research">
      <div className="panelhead">
        <h2>Offline model comparison</h2>
        <input
          ref={picker}
          type="file"
          hidden
          accept=".json,application/json"
          onChange={async (e) => {
            const file = e.target.files?.[0];
            e.target.value = "";
            if (!file) return;
            try {
              if (file.size > 256 * 1024) throw Error();
              setReport(parseResearch(await file.text()));
              setError(false);
            } catch {
              setReport(null);
              setError(true);
            }
          }}
        />
        <button className="btn" onClick={() => picker.current?.click()}>
          <FileUp size={16} />
          Open report
        </button>
      </div>
      {error && (
        <p role="alert">
          Choose a v0.6 training or shadow comparison JSON under 256 KiB.
        </p>
      )}
      {report ? (
        <>
          <p>
            <b>{report.heading}</b> · No change to the active model
          </p>
          <div className="scroll">
            <table>
              <thead>
                <tr>
                  {report.columns.map((c) => (
                    <th key={c}>{c}</th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {report.rows.map((row) => (
                  <tr key={row[0]}>
                    {row.map((c, i) => (
                      <td key={i}>{c}</td>
                    ))}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <p>{report.note}</p>
        </>
      ) : (
        !error && (
          <p>
            Open a training report or a JSON from compare-v06.cmd. The file
            stays in this browser.
          </p>
        )
      )}
    </section>
  );
}

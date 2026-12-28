import { useState } from "react";
import { Download } from "lucide-react";
import { study } from "./release08";
import { save } from "./data";

const fmt = (x: number) => x.toLocaleString("en-US");
const ratio = (a: number, b: number) =>
  b
    ? fmt(a) + " / " + fmt(b) + " · " + ((100 * a) / b).toFixed(2) + "%"
    : "No examples";
export function Transfer() {
  const [proto, select] = useState<"All" | "TCP" | "UDP">("All");
  const [distinct, change] = useState(true);
  return (
    <>
      <div className="head7">
        <h3>Transfer to a held-out dataset</h3>
        <button className="btn" onClick={() => save("v08-transfer", study)}>
          <Download size={16} /> Save study
        </button>
      </div>
      <p>
        Each test source was excluded from fitting. Both research models use
        protocol, destination port, duration and packet count. The pooled model
        adds the other two external sources to CIC. All results are offline.
      </p>
      <div className="head7">
        <div className="switch7">
          {(["All", "TCP", "UDP"] as const).map((p) => (
            <button
              key={p}
              aria-pressed={proto === p}
              onClick={() => select(p)}
            >
              {p}
            </button>
          ))}
        </div>
        <div className="switch7">
          <button aria-pressed={distinct} onClick={() => change(true)}>
            Distinct inputs
          </button>
          <button aria-pressed={!distinct} onClick={() => change(false)}>
            All eligible rows
          </button>
        </div>
      </div>
      <div className="grid7">
        <table>
          <thead>
            <tr>
              <th>Test source</th>
              <th>Training</th>
              <th>Positives identified</th>
              <th>False alarms on negatives</th>
            </tr>
          </thead>
          <tbody>
            {Object.entries(study.results).flatMap(([name, r]) =>
              (["single", "pooled"] as const).map((k) => {
                const m = r[k][distinct ? "unique" : "observations"][proto];
                return (
                  <tr key={name + k}>
                    <th>{name}</th>
                    <td>{k === "single" ? "CIC only" : "Pooled"}</td>
                    <td>{ratio(m.detected, m.positive)}</td>
                    <td>{ratio(m.false_alarms, m.negative)}</td>
                  </tr>
                );
              }),
            )}
          </tbody>
        </table>
      </div>
      <div className="note7">
        <strong>Research only · deployment withheld</strong>
        <p>
          Both models missed every positive UDP example in these tests. Adding
          sources increased false alarms on CTU-13 and IoT-23. These
          measurements apply only to the four-field experiments.
        </p>
      </div>
      <details>
        <summary>Sampling and exclusions</summary>
        <p>
          Both arms exclude any test input matching the training pool. Distinct
          inputs also remove conflicting test labels and repeated inputs. Each
          model uses the same 0.50 cutoff. Source labels, durations and capture
          methods vary.
        </p>
        {Object.entries(study.results).map(([name, r]) => (
          <p key={name}>
            {name} · {fmt(r.labelled)} labelled, {fmt(r.excluded)} training
            matches removed, {fmt(r.rows)} eligible, {fmt(r.distinct)} distinct.
          </p>
        ))}
      </details>
    </>
  );
}

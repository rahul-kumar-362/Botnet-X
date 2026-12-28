import { useState } from "react";
import { Download } from "lucide-react";
import { report, direction } from "./release09";
import { save } from "./data";
import { NativeStudy } from "./native11";
const fmt = (v: number) => v.toLocaleString("en-US");
const ratio = (v: number | null, n: number) =>
  v === null
    ? "No model"
    : !n
      ? "No examples"
      : fmt(v) + " / " + fmt(n) + " · " + ((100 * v) / n).toFixed(2) + "%";
export function ProtocolStudy() {
  const [transport, pick] = useState<"TCP" | "UDP">("UDP");
  const [distinct, set] = useState(true);
  const sources = Object.entries(report.results);
  const result = distinct ? "unique" : "observations";
  const rows = sources.map(([k, r]) => ({
    name: k,
    ...r[transport][result],
    fit: r[transport].fit,
  }));
  const sum = (key: "detected" | "positive" | "negative" | "false_alarms") =>
    rows.reduce((n, v) => n + v.protocol[key], 0);
  return (
    <>
      <NativeStudy />
      <div className="head7">
        <h3>Separate TCP and UDP classifiers</h3>
        <button
          className="btn"
          onClick={() => save("v09-protocol-study", report)}
        >
          <Download size={16} /> Save protocol study
        </button>
      </div>
      <p>
        Each row tests a dataset excluded from training and calibration. The
        v0.9 experiment trains a separate model for each transport. It also
        changes the weighting, features and decision threshold.
      </p>
      <div className="head7">
        <div className="switch7">
          {(["TCP", "UDP"] as const).map((p) => (
            <button
              key={p}
              aria-pressed={p === transport}
              onClick={() => pick(p)}
            >
              {p}
            </button>
          ))}
        </div>
        <div className="switch7">
          <button aria-pressed={distinct} onClick={() => set(true)}>
            Distinct inputs
          </button>
          <button aria-pressed={!distinct} onClick={() => set(false)}>
            All eligible rows
          </button>
        </div>
      </div>
      <div className="met7">
        <div>
          <span>Positives found · v0.9</span>
          <strong>
            {fmt(sum("detected"))} / {fmt(sum("positive"))}
          </strong>
          <span>Three held-out sources combined</span>
        </div>
        <div>
          <span>False alarms · v0.9</span>
          <strong>
            {fmt(sum("false_alarms"))} / {fmt(sum("negative"))}
          </strong>
          <span>Among negative examples</span>
        </div>
        <div>
          <span>Live use</span>
          <strong>Withheld</strong>
          <span>Research only</span>
        </div>
      </div>
      <div className="grid7">
        <table>
          <thead>
            <tr>
              <th>Test source</th>
              <th>Experiment</th>
              <th>Positives found</th>
              <th>False alarms</th>
            </tr>
          </thead>
          <tbody>
            {rows.flatMap((r) =>
              (["pooled", "protocol"] as const).map((k) => (
                <tr key={r.name + k}>
                  <th>{r.name}</th>
                  <td>
                    {k === "pooled" ? "v0.8 pooled" : "v0.9 " + transport}
                  </td>
                  <td>{ratio(r[k].detected, r[k].positive)}</td>
                  <td>{ratio(r[k].false_alarms, r[k].negative)}</td>
                </tr>
              )),
            )}
          </tbody>
        </table>
      </div>
      <div className="note7">
        <strong>
          {transport === "UDP"
            ? "Most positive UDP examples were missed"
            : "TCP error rates vary substantially by source"}
        </strong>
        <p>
          These experiments cannot establish accuracy on your network. The
          experiments did not replace the live model or incident rules. Distinct
          inputs remove repeats and conflicting labels within each test source.
        </p>
        <details>
          <summary>Training and calibration</summary>
          <p>
            The score must exceed the largest 99th percentile among negative
            calibration samples from the training sources. That threshold does
            not guarantee a 1% false alarm rate on a different network.
          </p>
          {rows.map((r) => (
            <p key={r.name}>
              <b>Holding out {r.name}</b> · {fmt(r.fit.training)} training rows
              · {fmt(r.fit.positives)} positives · {fmt(r.fit.calibration)}{" "}
              negative calibration rows · threshold {r.fit.cutoff.toFixed(6)}
            </p>
          ))}
        </details>
        {transport === "UDP" && (
          <details>
            <summary>v0.10 UDP direction study · Offline only</summary>
            <p>
              Each model trained on one source and was tested on the other. The
              second model adds packet and byte counts by direction. Different
              filters and sources prevent direct comparison with the earlier
              study.
            </p>
            <button onClick={() => save("udp-direction.json", direction)}>
              Save UDP study
            </button>
            <table>
              <thead>
                <tr>
                  <th>Test source</th>
                  <th>Features</th>
                  <th>Positives identified</th>
                  <th>False alarms</th>
                </tr>
              </thead>
              <tbody>
                {Object.entries(direction.results).flatMap(([name, study]) =>
                  (["baseline", "direction"] as const).map((k) => {
                    const n = study[k][distinct ? "unique" : "eligible"];
                    return (
                      <tr key={name + k}>
                        <td>{name}</td>
                        <td>
                          {k === "baseline" ? "Baseline" : "With direction"}
                        </td>
                        <td>{ratio(n.hits, n.positive)}</td>
                        <td>{ratio(n.false_alarms, n.negative)}</td>
                      </tr>
                    );
                  }),
                )}
              </tbody>
            </table>
            <p>
              Deployment withheld. Directional features produced excessive false
              alarms on IoT-23 and missed most positives on ToN-IoT. This test
              leaves live rules unchanged.
            </p>
          </details>
        )}
      </div>
    </>
  );
}

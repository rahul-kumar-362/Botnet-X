import { useState } from "react";
import { behaviour } from "./release11";
import { save } from "./data";
type Counts = Record<string, number>;
const n = (v: number | undefined) => (v ?? 0).toLocaleString();
const rate = (v: number | undefined, total: number | undefined) =>
  !total
    ? "No eligible examples"
    : n(v) +
      " / " +
      n(total) +
      " · " +
      (((v ?? 0) / total) * 100).toFixed(2) +
      "%";
type Native = { expected: Counts; threat: Counts; unknown: Counts };
function validate(v: unknown): Native {
  if (
    typeof v !== "object" ||
    v === null ||
    !("format" in v) ||
    v.format !== "bx11-native-v1" ||
    !("policy" in v) ||
    v.policy !== "capture-v3" ||
    !("totals" in v)
  )
    throw Error();
  const result = v.totals as Record<string, Counts>;
  for (const k of ["expected", "threat", "unknown"]) {
    const x = result?.[k];
    if (
      !x ||
      typeof x !== "object" ||
      Object.values(x).some((y) => !Number.isSafeInteger(y) || y < 0) ||
      (x.alerts ?? 0) > (x.observations ?? 0) ||
      (x.captures_with_alert ?? 0) > (x.captures ?? 0)
    )
      throw Error();
  }
  return {
    expected: result.expected,
    threat: result.threat,
    unknown: result.unknown,
  };
}
export function NativeStudy() {
  const t: Counts = behaviour.totals;
  const [native, set] = useState<Native>(),
    [err, fail] = useState("");
  async function open(f: File | undefined) {
    if (!f) return;
    set(undefined);
    fail("");
    try {
      if (f.size > 2000000) throw Error();
      set(validate(JSON.parse(await f.text())));
    } catch {
      fail("Choose a valid capture-v3 native validation JSON file.");
    }
  }
  return (
    <section className="panel pad">
      <div className="head7">
        <div>
          <h2>Native detection validation</h2>
          <small>v0.11 · Current capture rules · Offline audit</small>
        </div>
        <button
          className="btn"
          onClick={() => save("v11-behaviour-audit", behaviour)}
        >
          Save audit counts
        </button>
      </div>
      <p>
        The current behavioural rules were exercised against sampled labelled
        IoT-23 connection summaries. TCP flow labels can differ from host
        behaviour. These are offline association counts, not measured Windows
        packet detection accuracy.
      </p>
      <div className="grid7">
        <table>
          <thead>
            <tr>
              <th>Transport</th>
              <th>Positive-labelled rows with finding</th>
              <th>Negative-labelled rows with finding</th>
            </tr>
          </thead>
          <tbody>
            {["TCP", "UDP"].map((p) => (
              <tr key={p}>
                <th>{p}</th>
                <td>{rate(t[p + "_positive_flagged"], t[p + "_positive"])}</td>
                <td>{rate(t[p + "_negative_flagged"], t[p + "_negative"])}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <p>
        {n(t.positive_host_minutes_with_flagged_positive)} of{" "}
        {n(t.positive_host_minutes)} positive host/transport/minute groups
        included a flagged positive row. {n(t.excluded)} source rows were
        ineligible. Spread detection alone does not establish bot infection.
      </p>
      <details>
        <summary>Results by capture sample</summary>
        <div className="grid7">
          <table>
            <thead>
              <tr>
                <th>Sample</th>
                <th>Positive host-minutes with flagged positive row</th>
                <th>TCP negative flags</th>
                <th>UDP negative flags</th>
              </tr>
            </thead>
            <tbody>
              {Object.entries(behaviour.scenarios).map(([name, counts]) => {
                const c: Counts = counts;
                return (
                  <tr key={name}>
                    <td>{name}</td>
                    <td>
                      {rate(
                        c.positive_host_minutes_with_flagged_positive,
                        c.positive_host_minutes,
                      )}
                    </td>
                    <td>{rate(c.TCP_negative_flagged, c.TCP_negative)}</td>
                    <td>{rate(c.UDP_negative_flagged, c.UDP_negative)}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </details>
      <div className="note7">
        <strong>Native packet acceptance test</strong>
        <p>
          Run the local PCAP validation command described in docs/v11.md using
          independently labelled captures. The same decoder, feature extraction
          and current rules run without sending packets or changing the active
          model. Choose its aggregate report below. Raw packet files stay
          private.
        </p>
        <label className="btn">
          Open native counts
          <input
            type="file"
            accept=".json,application/json"
            aria-label="Native validation counts"
            onChange={(e) => void open(e.target.files?.[0])}
          />
        </label>
        {err && <p role="alert">{err}</p>}
        {native && (
          <div className="grid7">
            <table>
              <thead>
                <tr>
                  <th>Operator label</th>
                  <th>Observations flagged</th>
                  <th>Captures with at least one finding</th>
                  <th>Coverage gaps</th>
                </tr>
              </thead>
              <tbody>
                {Object.entries(native).map(([k, c]) => (
                  <tr key={k}>
                    <td>{k}</td>
                    <td>{rate(c.alerts, c.observations)}</td>
                    <td>{rate(c.captures_with_alert, c.captures)}</td>
                    <td>{n(c.gap_observations)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            <p>
              Imported counts use operator-supplied labels. No capture or
              network information was uploaded.
            </p>
          </div>
        )}
      </div>
    </section>
  );
}

import { useState } from "react";
import {
  HourBin,
  clock,
  levels,
  colors,
  severity,
  EventRow,
  Incident,
  bytes,
} from "./data";
export function Spark({ values, color }: { values: number[]; color: string }) {
  const max = Math.max(1, ...values);
  const points = values
    .map((v, i) =>
      [(i * 96) / (values.length - 1), 31 - (v * 27) / max].join(","),
    )
    .join(" ");
  return (
    <svg viewBox="0 0 96 34" aria-hidden="true" className="spark">
      <polygon
        points={"0,34 " + points + " 96,34"}
        fill={color}
        opacity=".09"
      />
      <polyline
        points={points}
        stroke={color}
        strokeWidth="1.8"
        fill="none"
        strokeLinejoin="round"
      />
    </svg>
  );
}
export function Traffic({
  events,
  anchor,
  minutes,
  series,
  currentOnly,
}: {
  series?: HourBin[];
  currentOnly?: boolean;
  events: EventRow[];
  anchor: number;
  minutes: number;
}) {
  const [hover, setHover] = useState<number | null>(null);
  const [volume, setVolume] = useState(false);
  const bins = Array.from({ length: 60 }, () => [0, 0]);
  if (series) {
    for (const [
      index,
      current,
      count,
      bytes,
      flagged,
      flaggedBytes,
    ] of series) {
      if (currentOnly && !current) continue;
      const i = Math.floor(((index - (720 - minutes * 12)) * 5) / minutes);
      if (i < 0 || i >= 60) continue;
      bins[i][0] += volume ? bytes : count;
      bins[i][1] += volume ? flaggedBytes : flagged;
    }
  } else
    events.forEach((e) => {
      const i = Math.min(59, Math.floor(60 - (anchor - e.ts) / minutes));
      if (i >= 0) {
        bins[i][0] += volume ? e.bytes : 1;
        if (e.alert) bins[i][1] += volume ? e.bytes : 1;
      }
    });
  const hasData = series
    ? series.some(
        ([i, c, n]) => i >= 720 - minutes * 12 && (!currentOnly || c) && n > 0,
      )
    : events.length > 0;
  const max = Math.max(4, ...bins.map((e) => e[0])),
    step = volume ? Math.ceil(max / 4000) * 1000 : Math.ceil(max / 4);
  const x = (i: number) => 5 + (i * 590) / 59,
    y = (v: number) => 161 - (v * 144) / (step * 4);
  function curve(k: number) {
    let s = "M5 " + y(bins[0][k]);
    for (let i = 1; i < 60; i++) {
      const mid = x(i) - 5;
      s +=
        " C" +
        mid +
        " " +
        y(bins[i - 1][k]) +
        " " +
        mid +
        " " +
        y(bins[i][k]) +
        " " +
        x(i) +
        " " +
        y(bins[i][k]);
    }
    return s;
  }
  const fmt = (v: number) => (volume ? bytes(v) : v.toLocaleString());
  return (
    <section className="panel chart">
      <div className="panelhead">
        <h2>Traffic activity</h2>
        <div className="switch">
          {["Flows", "Bytes"].map((s, i) => (
            <button
              className={volume === !!i ? "chosen" : ""}
              key={s}
              onClick={() => setVolume(!!i)}
            >
              {s}
            </button>
          ))}
        </div>
      </div>
      <div className="legend">
        <span>
          <i />
          {series
            ? currentOnly
              ? "Recorded · current policy"
              : "All recorded traffic"
            : "Sample traffic"}
        </span>
        <span>
          <i />
          Flagged
        </span>
      </div>
      <div className="plot">
        <div className="axis">
          {[4, 3, 2, 1, 0].map((n) => (
            <span key={n}>{fmt(step * n)}</span>
          ))}
        </div>
        <div
          className="graph"
          onMouseLeave={() => setHover(null)}
          onMouseMove={(e) => {
            const r = e.currentTarget.getBoundingClientRect();
            setHover(
              Math.min(
                59,
                Math.max(0, Math.floor((60 * (e.clientX - r.left)) / r.width)),
              ),
            );
          }}
        >
          <svg
            preserveAspectRatio="none"
            viewBox="0 0 600 175"
            role="img"
            aria-label={"Traffic over " + minutes + " minutes"}
          >
            <defs>
              <linearGradient id="fill" x1="0" y1="0" x2="0" y2="1">
                <stop stopColor="#0ab79e" stopOpacity=".26" />
                <stop offset="1" stopColor="#0ab79e" stopOpacity=".01" />
              </linearGradient>
            </defs>
            {[0, 1, 2, 3, 4].map((n) => (
              <path
                key={n}
                d={"M0 " + y(n * step) + "h600"}
                stroke="var(--line)"
                strokeDasharray="4 4"
              />
            ))}
            {hasData && (
              <>
                <path d={curve(0) + " L595 161H5Z"} fill="url(#fill)" />
                <path
                  d={curve(0)}
                  stroke="#0fb69d"
                  strokeWidth="2.4"
                  vectorEffect="non-scaling-stroke"
                  fill="none"
                />
                <path
                  d={curve(1)}
                  stroke="#f18b50"
                  strokeWidth="1.9"
                  fill="none"
                  vectorEffect="non-scaling-stroke"
                />
              </>
            )}
            {hover !== null && (
              <path
                d={"M" + x(hover) + " 17v144"}
                stroke="var(--sub)"
                strokeDasharray="3 3"
              />
            )}
          </svg>
          {!hasData && (
            <div className="noChart">No observations in this window</div>
          )}
          {hover !== null && hasData && (
            <div
              className="tip"
              style={{ left: Math.min(69, (hover * 100) / 60) + "%" }}
            >
              {clock(anchor - (60 - hover) * minutes)} · {minutes}s<br />
              All {fmt(bins[hover][0])}
              <br />
              Flagged {fmt(bins[hover][1])}
            </div>
          )}
          <div className="ticks">
            {[0, 1, 2, 3, 4, 5].map((n) => (
              <span key={n}>{clock(anchor - (5 - n) * 12 * minutes)}</span>
            ))}
          </div>
        </div>
      </div>
    </section>
  );
}
export function Donut({
  items,
  pick,
}: {
  items: Incident[];
  pick: (level: string) => void;
}) {
  let pos = 0;
  const n = items.length,
    counts = levels.map(
      (l) => items.filter((i) => severity(i.risk) === l).length,
    );
  return (
    <section className="panel">
      <div className="panelhead">
        <h2>Active incidents</h2>
        <span className="small">By severity</span>
      </div>
      <div className="donut">
        <div className="ring">
          <svg viewBox="0 0 120 120">
            <circle
              cx="60"
              cy="60"
              r="48"
              fill="none"
              stroke="var(--muted)"
              strokeWidth="13"
            />
            {counts.map((v, i) => {
              const a = pos,
                w = (v * 100) / (n || 1);
              pos += w;
              return v ? (
                <circle
                  key={i}
                  transform="rotate(-90 60 60)"
                  pathLength={100}
                  cx="60"
                  cy="60"
                  r="48"
                  strokeWidth="13"
                  fill="none"
                  stroke={colors[i]}
                  strokeDasharray={
                    Math.max(0.1, w - (w === 100 ? 0 : 1.2)) + " 100"
                  }
                  strokeDashoffset={-a}
                />
              ) : null;
            })}
          </svg>
          <div>
            <strong>{n}</strong>
            <span>Active</span>
          </div>
        </div>
        <div className="breakdown">
          {levels.map((l, i) => (
            <button key={l} onClick={() => pick(l)}>
              <i style={{ background: colors[i] }} />
              {l}
              <b>{counts[i]}</b>
            </button>
          ))}
        </div>
      </div>
    </section>
  );
}

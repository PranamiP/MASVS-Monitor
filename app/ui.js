// Shared constants and small presentational pieces (safe in server and client components).

import { LEVELS } from "./lib/apps";

// The MASVS groups and controls come from api/_masvs/masvs.json, shared with the Python side.
export { LEVELS, GROUPS } from "./lib/apps";

export const count = (list, s) => list.filter((f) => f.severity === s).length;
export const plural = (n, word, many = word + "s") => `${n} ${n === 1 ? word : many}`;
export const pct = (x) => (x == null ? "–" : Math.round(x * 100) + "%");

const STATUS_LABEL = { pass: "Pass", fail: "Fail", na: "N/A", untested: "Not tested", clear: "Clear" };

// Checklist result: a shape and a word, never colour alone.
export function StatusPill({ status }) {
  return (
    <span className={"status status-" + status}>
      <svg width="10" height="10" viewBox="0 0 12 12" aria-hidden="true">
        {status === "pass" && <path d="M2.2 6.4 4.8 9 9.8 3.4" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" />}
        {status === "fail" && <path d="M3 3l6 6M9 3 3 9" stroke="currentColor" strokeWidth="2" strokeLinecap="round" />}
        {status === "na" && <path d="M2.5 6h7" stroke="currentColor" strokeWidth="2" strokeLinecap="round" />}
        {status === "clear" && <circle cx="6" cy="6" r="4" fill="none" stroke="currentColor" strokeWidth="1.8" />}
        {status === "untested" && <circle cx="6" cy="6" r="4" fill="none" stroke="currentColor" strokeWidth="1.6" strokeDasharray="2 2" />}
      </svg>
      {STATUS_LABEL[status]}
    </span>
  );
}

// Each severity has its own shape as well as its own colour, so identity is never colour alone.
export function SevIcon({ level, size = 12 }) {
  const common = { width: size, height: size, viewBox: "0 0 12 12", "aria-hidden": true, className: "sev-icon sev-" + level };
  if (level === "High") return <svg {...common}><path d="M6 .8 11.4 10.6H.6Z" fill="currentColor" /></svg>;
  if (level === "Medium") return <svg {...common}><path d="M6 .6 11.4 6 6 11.4.6 6Z" fill="currentColor" /></svg>;
  if (level === "Low") return <svg {...common}><circle cx="6" cy="6" r="5" fill="currentColor" /></svg>;
  return <svg {...common}><circle cx="6" cy="6" r="4" fill="none" stroke="currentColor" strokeWidth="2" /></svg>;
}

export function SevBadge({ level }) {
  return <span className={"badge badge-" + level}><SevIcon level={level} size={10} />{level}</span>;
}

// iOS Settings-style icon: a white glyph on a coloured rounded square.
// The colour only decorates; the text label next to it says what it is.
export function Squircle({ tint, size = 26, path, children }) {
  return (
    <span className={"squircle sq-" + tint} style={{ width: size, height: size }} aria-hidden="true">
      <svg width={size * 0.6} height={size * 0.6} viewBox="0 0 24 24">
        {path ? <path d={path} fill="none" stroke="#fff" strokeWidth="2.2" strokeLinecap="round" strokeLinejoin="round" /> : children}
      </svg>
    </span>
  );
}

export const GLYPH = {
  shield: "M12 3 5 5.8v5.4c0 4.4 3 8.2 7 9.6 4-1.4 7-5.2 7-9.6V5.8Z",
  phone: "M8.5 2.8h7a1.8 1.8 0 0 1 1.8 1.8v14.8a1.8 1.8 0 0 1-1.8 1.8h-7a1.8 1.8 0 0 1-1.8-1.8V4.6a1.8 1.8 0 0 1 1.8-1.8ZM11 17.6h2",
  alert: "M12 7.5v6M12 17v.2",
  grid: "M4.5 4.5h6v6h-6ZM13.5 4.5h6v6h-6ZM4.5 13.5h6v6h-6ZM13.5 13.5h6v6h-6Z",
  target: "M12 20.5a8.5 8.5 0 1 0 0-17 8.5 8.5 0 0 0 0 17ZM12 15.5a3.5 3.5 0 1 0 0-7 3.5 3.5 0 0 0 0 7Z",
  check: "M5 12.5 9.5 17 19 7.5",
  list: "M9 6.5h10M9 12h10M9 17.5h10M5 6.5h.01M5 12h.01M5 17.5h.01",
  scale: "M12 4v16M5 20h14M6.5 7.5h11M6.5 7.5 4 13a2.6 2.6 0 0 0 5 0Zm11 0L15 13a2.6 2.6 0 0 0 5 0Z",
};

export function Section({ title, sub, aside, flush, plain, id, children }) {
  return (
    <section className="section" id={id}>
      <div className="section-head">
        <div>
          <h2>{title}</h2>
          {sub && <p>{sub}</p>}
        </div>
        {aside}
      </div>
      {plain ? children : <div className={"card" + (flush ? " card-flush" : "")}>{children}</div>}
    </section>
  );
}

export function Tile({ tint, glyph, label, value, unit, text, icon, children }) {
  return (
    <section className="card tile">
      <div className="card-label"><Squircle tint={tint} path={glyph} /><span>{label}</span></div>
      {text !== undefined
        ? <div className="tile-text">{text}</div>
        : <div className="tile-value">{icon}{value}{unit && <small>{unit}</small>}</div>}
      {children}
    </section>
  );
}

export function Meter({ value, max, label }) {
  return (
    <div className="meter" role="meter" aria-valuemin={0} aria-valuemax={max} aria-valuenow={value} aria-label={label}>
      <span style={{ width: (max ? (value / max) * 100 : 0) + "%" }} />
    </div>
  );
}

export function Notice({ kind, children }) {
  return (
    <div className={"notice" + (kind ? " notice-" + kind : "")} role="status">
      <span className="notice-icon" aria-hidden="true">
        <svg width="14" height="14" viewBox="0 0 24 24">
          {kind === "error"
            ? <path d="M12 6.5v7M12 17.2v.3" stroke="#fff" strokeWidth="2.8" strokeLinecap="round" />
            : <path d="M12 10.5v6.5M12 6.8v.4" stroke="#fff" strokeWidth="2.8" strokeLinecap="round" />}
        </svg>
      </span>
      <p>{children}</p>
    </div>
  );
}

export function SevLegend({ levels = LEVELS, counts }) {
  return (
    <ul className="legend" aria-label="Severity legend">
      {levels.map((s) => (
        <li key={s}><span className={"swatch bg-" + s} />{s}{counts && <b>{counts[s]}</b>}</li>
      ))}
    </ul>
  );
}

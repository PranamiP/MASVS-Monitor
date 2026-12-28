"use client";
import { useState, useTransition } from "react";
import { removeFinding } from "./actions";
import { BY_ID } from "./lib/apps";
import { LEVELS, SevBadge, SevIcon, count, plural } from "./ui";

export default function Findings({ apps, single = false, editable = false }) {
  const [app, setApp] = useState("");
  const [sev, setSev] = useState("");
  const [text, setText] = useState("");

  const q = text.trim().toLowerCase();
  const scoped = apps
    .flatMap((a) => a.findings.map((f) => ({ ...f, appId: a.id, app: a.name })))
    .filter((f) => (!app || f.appId === app) && [f.title, f.control, f.fix, f.app, f.source, f.evidence].join(" ").toLowerCase().includes(q));
  const rows = scoped
    .filter((f) => !sev || f.severity === sev)
    .sort((a, b) => LEVELS.indexOf(a.severity) - LEVELS.indexOf(b.severity) || a.control.localeCompare(b.control));

  return (
    <>
      <div className="toolbar">
        <label className="search">
          <svg width="15" height="15" viewBox="0 0 24 24" aria-hidden="true"><circle cx="10.5" cy="10.5" r="6.5" fill="none" stroke="currentColor" strokeWidth="2.4" /><path d="m20 20-4.6-4.6" stroke="currentColor" strokeWidth="2.4" strokeLinecap="round" /></svg>
          <input type="search" aria-label="Search findings" placeholder="Search" value={text} onChange={(e) => setText(e.target.value)} />
        </label>
        {!single && (
          <select aria-label="App" value={app} onChange={(e) => setApp(e.target.value)}>
            <option value="">All apps</option>
            {apps.map((a) => <option key={a.id} value={a.id}>{a.name}</option>)}
          </select>
        )}
        <div className="seg" role="group" aria-label="Severity">
          <button type="button" aria-pressed={!sev} onClick={() => setSev("")}>All <span>{scoped.length}</span></button>
          {LEVELS.map((s) => (
            <button key={s} type="button" aria-pressed={sev === s} onClick={() => setSev(sev === s ? "" : s)}>
              <SevIcon level={s} size={10} />{s} <span>{count(scoped, s)}</span>
            </button>
          ))}
        </div>
      </div>

      <p className="list-count" aria-live="polite">{plural(rows.length, "finding")}</p>

      <div className="finding-list">
        {rows.map((f) => {
          const control = BY_ID[f.control];
          return (
            <details className="finding" key={`${f.appId}-${f.id}`}>
              <summary>
                <SevBadge level={f.severity} />
                <span className="finding-main">
                  <span className="finding-title">{f.title}</span>
                  <span className="finding-meta">{f.control.replace("MASVS-", "")}{single ? "" : ` · ${f.app}`} · {f.source}</span>
                </span>
                <svg className="chev" width="14" height="14" viewBox="0 0 24 24" aria-hidden="true"><path d="m9 5 7 7-7 7" fill="none" stroke="currentColor" strokeWidth="2.6" strokeLinecap="round" strokeLinejoin="round" /></svg>
              </summary>
              <div className="finding-body">
                <dl>
                  {!single && <div><dt>App</dt><dd><a href={`/apps/${f.appId}`}>{f.app}</a></dd></div>}
                  <div><dt>MASVS control</dt><dd>{f.control}<small>{control?.text}</small></dd></div>
                  <div><dt>Found by</dt><dd>{f.source}{f.origin === "tool" ? " (static analysis)" : " (manual testing)"}</dd></div>
                </dl>
                <div className="finding-detail">
                  {f.evidence && (
                    <div className="evidence">
                      <span className="fix-label evidence-label">Evidence</span>
                      <p>{f.evidence}</p>
                    </div>
                  )}
                  <div className="fix">
                    <span className="fix-label">
                      <svg width="14" height="14" viewBox="0 0 24 24" aria-hidden="true"><path d="M5 12.5 9.5 17 19 7.5" fill="none" stroke="currentColor" strokeWidth="2.6" strokeLinecap="round" strokeLinejoin="round" /></svg>
                      Recommended fix
                    </span>
                    <p>{f.fix || "No fix recorded."}</p>
                  </div>
                  {editable && <RemoveFinding appId={f.appId} id={f.id} title={f.title} />}
                </div>
              </div>
            </details>
          );
        })}
        {!rows.length && (
          <div className="empty">
            <svg width="28" height="28" viewBox="0 0 24 24" aria-hidden="true"><circle cx="10.5" cy="10.5" r="6.5" fill="none" stroke="currentColor" strokeWidth="1.8" /><path d="m20 20-4.6-4.6" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" /></svg>
            <b>{scoped.length || q ? "No results" : "No findings yet"}</b>
            <span>{scoped.length || q ? "No findings match these filters." : "Upload an APK, MobSF, JADX or Apktool results, or add a manual finding."}</span>
          </div>
        )}
      </div>
    </>
  );
}

function RemoveFinding({ appId, id, title }) {
  const [pending, start] = useTransition();
  const [error, setError] = useState(null);
  return (
    <div className="finding-actions">
      <button type="button" className="link-btn danger" disabled={pending} onClick={() => {
        if (!confirm(`Remove “${title}”?`)) return;
        start(async () => { const r = await removeFinding(appId, id); if (r?.error) setError(r.error); });
      }}>{pending ? "Removing…" : "Remove finding"}</button>
      {error && <small className="inline-error" role="alert">{error}</small>}
    </div>
  );
}

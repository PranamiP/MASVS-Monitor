"use client";
import { useActionState, useRef, useState } from "react";
import { useRouter } from "next/navigation";
import { addApp, saveAssessment } from "../actions";
import { CATEGORIES } from "../lib/apps";
import { assessParts, collect, postAssess } from "./collect";

export function Status({ state }) {
  if (!state) return null;
  const kind = state.error ? "error" : state.busy ? "busy" : "ok";
  return (
    <p className={"form-status form-status-" + kind} role="status" aria-live="polite">
      {kind === "busy" && <span className="spinner" aria-hidden="true" />}
      <span>{state.error || state.busy || state.message}</span>
      {state.href && <a href={state.href}>Open the app</a>}
    </p>
  );
}

export function AddAppForm() {
  const [state, action, pending] = useActionState(addApp, null);
  return (
    <form action={action} className="form-fields">
      <label className="field"><span>App name</span><input name="name" placeholder="e.g. the bank’s app name" required maxLength={80} /></label>
      <label className="field"><span>Category</span>
        <select name="category">{CATEGORIES.map((c) => <option key={c}>{c}</option>)}</select>
      </label>
      <label className="field"><span>Package name <i>optional</i></span><input name="package" placeholder="e.g. lk.example.mobile" maxLength={120} /></label>
      <Status state={state} />
      <button className="btn" disabled={pending}>{pending ? "Adding…" : "Add app"}</button>
    </form>
  );
}

// MobSF reports can be tens of MB. Only the sections the assess function reads are sent,
// which keeps the request under Vercel's 4.5 MB limit. Secret values never leave the browser.
const KEEP = ["app_name", "package_name", "version_name", "min_sdk", "target_sdk", "manifest_analysis", "network_security", "certificate_analysis", "permissions", "trackers"];
const isObject = (v) => v && typeof v === "object" && !Array.isArray(v);

function trimMobsf(data) {
  if (!isObject(data) || !["manifest_analysis", "code_analysis", "network_security"].some((k) => k in data)) return data;
  const out = Object.fromEntries(KEEP.filter((k) => k in data).map((k) => [k, data[k]]));
  const code = data.code_analysis;
  const rules = isObject(code?.findings) ? code.findings : code;
  if (isObject(rules)) {
    out.code_analysis = {
      findings: Object.fromEntries(Object.entries(rules).filter(([, v]) => isObject(v)).map(([k, v]) => [k, {
        metadata: v.metadata, level: v.level,
        files: isObject(v.files) ? Object.fromEntries(Object.entries(v.files).slice(0, 5)) : undefined,
      }])),
    };
  }
  if (Array.isArray(data.secrets)) out.secrets = data.secrets.map(() => "");
  return out;
}

const ACCEPT = ".json,.apk,.zip,.xml,.yml,.java,.kt,application/json,application/zip,application/vnd.android.package-archive";

const plural = (n, word) => `${n.toLocaleString()} ${word}${n === 1 ? "" : "s"}`;
const pathOf = (f) => (f.relPath || f.webkitRelativePath || f.name).replace(/\\/g, "/");
const topDir = (f) => (pathOf(f).includes("/") ? pathOf(f).split("/")[0] : "");

const SOURCES = [
  { key: "APK", hint: ".apk" },
  { key: "MobSF", hint: "JSON report" },
  { key: "JADX", hint: "folder or .zip" },
  { key: "Apktool", hint: "folder or .zip" },
];

/** One row per loose file, one per folder, with a guess at which tool it came from. */
function group(files) {
  const rows = new Map();
  for (const f of files) {
    const dir = topDir(f);
    const key = dir ? "dir:" + dir : "file:" + f.name + ":" + f.size;
    if (!rows.has(key)) rows.set(key, { key, name: dir || f.name, files: [], size: 0, folder: Boolean(dir) });
    const row = rows.get(key);
    row.files.push(f);
    row.size += f.size;
  }
  for (const row of rows.values()) {
    const lower = row.name.toLowerCase();
    const paths = row.files.map((f) => pathOf(f).toLowerCase());
    if (row.folder) {
      row.kind = paths.some((p) => p.endsWith("/apktool.yml")) ? "Apktool"
        : paths.some((p) => p.endsWith(".java") || p.endsWith(".kt")) ? "JADX" : "Folder";
    } else if (lower.endsWith(".apk")) row.kind = "APK";
    else if (lower.endsWith(".json")) row.kind = /mobsf|report/.test(lower) ? "MobSF" : "JSON";
    else if (lower.endsWith(".zip") || lower.endsWith(".jar")) row.kind = /apktool/.test(lower) ? "Apktool" : /jadx|src|source/.test(lower) ? "JADX" : "Zip";
    else row.kind = "File";
  }
  return [...rows.values()];
}

const kb = (n) => (n >= 1e6 ? `${(n / 1e6).toFixed(1)} MB` : `${Math.max(1, Math.round(n / 1e3))} KB`);

/** Everything under a dropped folder, each file tagged with its path from the folder. */
async function readEntry(entry, prefix = "") {
  if (entry.isFile) {
    const file = await new Promise((ok, fail) => entry.file(ok, fail));
    file.relPath = prefix + file.name;
    return [file];
  }
  const reader = entry.createReader();
  const out = [];
  for (;;) {
    const batch = await new Promise((ok, fail) => reader.readEntries(ok, fail));
    if (!batch.length) break;
    for (const child of batch) out.push(...(await readEntry(child, prefix + entry.name + "/")));
  }
  return out;
}

async function droppedFiles(dt) {
  const entries = [...(dt.items || [])].map((i) => i.webkitGetAsEntry?.()).filter(Boolean);
  if (!entries.length) return [...dt.files];
  const out = [];
  for (const e of entries) out.push(...(await readEntry(e)));
  return out;
}

export function UploadResults({ apps }) {
  const router = useRouter();
  const form = useRef(null);
  const fileInput = useRef(null);
  const folderInput = useRef(null);
  const [state, setState] = useState(null);
  const [all, setAll] = useState([]);
  const [over, setOver] = useState(false);
  const [target, setTarget] = useState(apps.length ? apps[0].id : "new");
  const busy = Boolean(state?.busy);
  const rows = group(all);
  const found = new Set(rows.map((r) => r.kind));

  function addFiles(list) {
    const files = [...list];
    if (!files.length) return;
    setState(null);
    setAll((prev) => {
      const seen = new Set(prev.map((f) => pathOf(f) + ":" + f.size));
      return [...prev, ...files.filter((f) => !seen.has(pathOf(f) + ":" + f.size))];
    });
  }

  async function onDrop(e) {
    e.preventDefault();
    setOver(false);
    if (busy) return;
    try {
      addFiles(await droppedFiles(e.dataTransfer));
    } catch {
      addFiles(e.dataTransfer.files);
    }
  }

  async function submit(e) {
    e.preventDefault();
    const data = new FormData(form.current);
    let appId = data.get("app");
    const newApp = { name: data.get("newName"), category: data.get("newCategory"), fallback: rows[0]?.name.replace(/\.[a-z]+$/i, "") };
    if (!all.length) return setState({ error: "Add files or a folder first." });
    const busyAt = (text) => setState({ busy: text });
    const saved = [];
    let notes = [];
    try {
      const { json, parts, notes: found } = await collect(all, busyAt);
      notes = found;
      if (!json.length && !parts.length) {
        throw new Error("None of these files can be read. Upload a MobSF JSON report, an APK, or Apktool or JADX output (a folder or a .zip of it).");
      }

      // JSON: MobSF reports, tool/scan.py output and manual findings, one result each.
      for (const file of json) {
        busyAt(`Reading ${file.name}…`);
        let data;
        try { data = JSON.parse(await file.text()); } catch { throw new Error(`${file.name} is not valid JSON.`); }
        busyAt(`Mapping ${file.name} to MASVS…`);
        const result = await postAssess(trimMobsf(data)).catch((err) => {
          throw new Error(`${file.name}: ${err.message.includes("4.5 MB") ? "even trimmed, this file is over the 4.5 MB request limit. Convert it with tool/scan.py first." : err.message}`);
        });
        saved.push(await save(result));
      }

      // APK, Apktool and JADX output: one combined result.
      if (parts.length) {
        const result = await assessParts(parts, notes, busyAt);
        notes = result.notes || [];
        saved.push(await save(result));
      }
      setState({ message: saved.join(" "), notes, href: `/apps/${appId}` });
      setAll([]);
      if (target === "new") setTarget(appId);
      router.refresh();
    } catch (err) {
      setState({ error: err.message, notes });
      if (saved.length) router.refresh();
    }

    // The first save of a new app creates it; later results in this upload go to the same app.
    async function save(result) {
      setState({ busy: "Saving…" });
      const out = await saveAssessment(appId, result, appId === "new" ? newApp : null);
      if (out.error) throw new Error(out.error);
      appId = out.appId || appId;
      return out.message;
    }
  }

  return (
    <form ref={form} onSubmit={submit} className="form-fields">
      <label className="field"><span>Save to</span>
        <select name="app" value={target} onChange={(e) => setTarget(e.target.value)}>
          {apps.map((a) => <option key={a.id} value={a.id}>{a.name}</option>)}
          <option value="new">+ New app from this upload</option>
        </select>
      </label>
      {target === "new" && (
        <div className="field-row">
          <label className="field"><span>Name <i>optional, read from the APK</i></span><input name="newName" placeholder="e.g. the bank’s app name" maxLength={80} /></label>
          <label className="field"><span>Category</span>
            <select name="newCategory">{CATEGORIES.map((c) => <option key={c}>{c}</option>)}</select>
          </label>
        </div>
      )}

      <div className="source-chips" aria-label="What this upload contains">
        {SOURCES.map((s) => (
          <span key={s.key} className={"source-chip" + (found.has(s.key) ? " on" : "")}>
            <b>{s.key}</b><small>{found.has(s.key) ? "added" : s.hint}</small>
          </span>
        ))}
      </div>

      <div
        className={"dropzone" + (over ? " over" : "") + (busy ? " busy" : "")}
        onDragOver={(e) => { e.preventDefault(); if (!busy) setOver(true); }}
        onDragLeave={() => setOver(false)}
        onDrop={onDrop}
        onClick={() => !busy && fileInput.current?.click()}
        role="button"
        tabIndex={0}
        onKeyDown={(e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); fileInput.current?.click(); } }}
      >
        <svg width="34" height="34" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
          <path d="M12 15.5V4m0 0L7.5 8.5M12 4l4.5 4.5M4.5 14.5v3a2.5 2.5 0 0 0 2.5 2.5h10a2.5 2.5 0 0 0 2.5-2.5v-3" />
        </svg>
        <p className="dropzone-title">Drop files or folders here</p>
        <p className="dropzone-sub">APK, MobSF JSON, JADX or Apktool output (folder or .zip)</p>
        <div className="dropzone-actions" onClick={(e) => e.stopPropagation()}>
          <button type="button" className="pill-btn" disabled={busy} onClick={() => fileInput.current?.click()}>Choose files</button>
          <button type="button" className="pill-btn" disabled={busy} onClick={() => folderInput.current?.click()}>Choose folder</button>
        </div>
        <input ref={fileInput} type="file" multiple accept={ACCEPT} hidden onChange={(e) => { addFiles(e.target.files); e.target.value = ""; }} />
        <input ref={folderInput} type="file" multiple webkitdirectory="" directory="" hidden onChange={(e) => { addFiles(e.target.files); e.target.value = ""; }} />
      </div>

      {rows.length > 0 && (
        <ul className="upload-list">
          {rows.map((r) => (
            <li key={r.key}>
              <span className={"upload-kind kind-" + r.kind}>{r.kind}</span>
              <span className="upload-name" title={r.name}>{r.name}{r.folder ? "/" : ""}</span>
              <span className="upload-size">{r.folder ? plural(r.files.length, "file") + " · " : ""}{kb(r.size)}</span>
              <button type="button" className="icon-x" aria-label={`Remove ${r.name}`} disabled={busy}
                onClick={() => setAll((prev) => prev.filter((f) => !r.files.includes(f)))}>×</button>
            </li>
          ))}
        </ul>
      )}
      {rows.length > 0 && !busy && <p className="form-sub">Only the manifest, network config and the app’s own code are sent. Secret values never leave your browser.</p>}

      <Status state={state} />
      {state?.notes?.length > 0 && !busy && (
        <ul className="form-notes">{state.notes.map((n, i) => <li key={i}>{n}</li>)}</ul>
      )}
      <button className="btn" disabled={busy || !all.length}>{busy ? "Working…" : all.length ? "Upload and analyse" : "Add files to upload"}</button>
    </form>
  );
}

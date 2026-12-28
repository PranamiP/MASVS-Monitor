"use client";
import { useState, useTransition } from "react";
import { addFinding, removeApp, setCheck } from "../../actions";
import { CONTROLS, GROUPS, LEVELS } from "../../lib/apps";
import { Status } from "../../upload/Forms";

export function CheckSelect({ appId, control, value }) {
  const [current, setCurrent] = useState(value || "");
  const [error, setError] = useState(null);
  const [pending, start] = useTransition();

  function change(e) {
    const next = e.target.value;
    setCurrent(next);
    setError(null);
    start(async () => {
      const res = await setCheck(appId, control, next);
      if (res?.error) { setError(res.error); setCurrent(value || ""); }
    });
  }

  return (
    <>
      <select className="check-select" aria-label={`Manual result for ${control}`} value={current} onChange={change} disabled={pending} data-state={current || "unset"}>
        <option value="">Not set</option>
        <option value="pass">Pass</option>
        <option value="fail">Fail</option>
        <option value="na">N/A</option>
      </select>
      {error && <small className="inline-error" role="alert">{error}</small>}
    </>
  );
}

export function AddFindingForm({ appId }) {
  // onSubmit rather than a form action, so what was typed survives a validation error.
  const [state, setState] = useState(null);
  const [pending, start] = useTransition();
  function submit(e) {
    e.preventDefault();
    const form = e.currentTarget;
    const data = new FormData(form);
    start(async () => {
      const res = await addFinding(appId, null, data);
      setState(res);
      if (!res?.error) form.reset();
    });
  }
  return (
    <form onSubmit={submit} className="finding-form">
      <label className="field span-2"><span>Title</span><input name="title" required maxLength={160} placeholder="e.g. Root detection bypassed with a Frida script" /></label>
      <label className="field"><span>Severity</span>
        <select name="severity" defaultValue="Medium">{LEVELS.map((s) => <option key={s}>{s}</option>)}</select>
      </label>
      <label className="field"><span>MASVS control</span>
        <select name="control" defaultValue="MASVS-RESILIENCE-1">
          {GROUPS.map((g) => (
            <optgroup key={g.key} label={g.name}>
              {CONTROLS.filter((c) => c.group === g.key).map((c) => <option key={c.id} value={c.id}>{c.id.replace("MASVS-", "")}: {c.text}</option>)}
            </optgroup>
          ))}
        </select>
      </label>
      <label className="field"><span>Found with</span>
        <input name="source" list="sources" placeholder="Frida, mitmproxy, Burp Suite…" maxLength={40} />
        <datalist id="sources"><option>Frida</option><option>mitmproxy</option><option>Burp Suite</option><option>JADX</option><option>Apktool</option><option>Manual review</option></datalist>
      </label>
      <label className="field span-2"><span>Evidence</span><textarea name="evidence" rows={3} maxLength={900} placeholder="What you did and what you saw. Leave out real account details." /></label>
      <label className="field span-2"><span>Recommended fix <i>optional, the control’s standard fix is used otherwise</i></span><textarea name="fix" rows={2} maxLength={600} /></label>
      <div className="span-2 form-row">
        <Status state={state} />
        <button className="btn" disabled={pending}>{pending ? "Saving…" : "Add finding"}</button>
      </div>
    </form>
  );
}

export function RemoveApp({ appId, name }) {
  const [state, setState] = useState(null);
  const [pending, start] = useTransition();
  function remove() {
    if (!confirm(`Remove ${name} and all of its results? This cannot be undone.`)) return;
    start(async () => setState(await removeApp(appId)));
  }
  return (
    <div className="danger-row">
      <button type="button" className="btn btn-danger" onClick={remove} disabled={pending}>{pending ? "Removing…" : "Remove app"}</button>
      <Status state={state} />
    </div>
  );
}

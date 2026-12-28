// Derived view of the store: control status per app, coverage and tool-vs-manual evaluation.
// api/_masvs/model.py applies the same rules for the PDF report; keep the two in step.
import standard from "../../api/_masvs/masvs.json";

export const LEVELS = ["High", "Medium", "Low", "Info"];
export const CATEGORIES = ["Mobile banking", "Digital wallet", "QR payments"];
export const STATUSES = ["pass", "fail", "na"];
export const VERSION = standard.version;
export const GROUPS = standard.groups;
export const CONTROLS = standard.controls;
export const BY_ID = Object.fromEntries(CONTROLS.map((c) => [c.id, c]));

export const tally = (list) => Object.fromEntries(LEVELS.map((s) => [s, list.filter((f) => f.severity === s).length]));
export const worstOf = (list) => LEVELS.find((s) => list.some((f) => f.severity === s)) || null;
export const groupOf = (control) => control.split("-")[1];

export function controlRows(app) {
  const runs = app.runs || {};
  const checks = app.checks || {};
  const findings = app.findings || [];
  return CONTROLS.map((c) => {
    const hits = findings.filter((f) => f.control === c.id);
    let manual = checks[c.id]?.status || null;
    if (!manual && hits.some((f) => f.origin !== "tool")) manual = "fail";
    const tool = runs.tool ? (hits.some((f) => f.origin === "tool") ? "fail" : "clear") : null;
    const status = manual || (hits.length ? "fail" : "untested");
    return { control: c, tool, manual, status, hits, worst: worstOf(hits), note: checks[c.id]?.note || "" };
  });
}

export const isTested = (app) => Boolean(app.runs?.tool || app.runs?.manual || app.findings?.length || Object.keys(app.checks || {}).length);

/** Compare static analysis (MobSF, JADX, Apktool) with manual verdicts on controls both looked at. */
export function evaluate(apps) {
  const e = { agreeFail: 0, agreePass: 0, falsePos: 0, missed: 0, rows: [] };
  for (const app of apps) {
    for (const r of controlRows(app)) {
      if (!r.tool || !["pass", "fail"].includes(r.manual)) continue;
      if (!r.control.tool && r.tool === "clear") continue; // outside what static analysis can see
      const kind = r.tool === "fail"
        ? (r.manual === "fail" ? "agreeFail" : "falsePos")
        : (r.manual === "pass" ? "agreePass" : "missed");
      e[kind]++;
      if (kind === "falsePos" || kind === "missed") e.rows.push({ app, control: r.control, kind });
    }
  }
  const { agreeFail: tp, falsePos: fp, missed: fn } = e;
  e.compared = tp + fp + fn + e.agreePass;
  e.precision = tp + fp ? tp / (tp + fp) : null;
  e.recall = tp + fn ? tp / (tp + fn) : null;
  return e;
}

export function coverage(apps) {
  const total = CONTROLS.length * apps.length;
  const done = apps.reduce((n, a) => n + controlRows(a).filter((r) => r.status !== "untested").length, 0);
  return { done, total };
}

/** Pass/fail counts over the 24 controls for one app (untested and n/a left out of the rate). */
export function score(app) {
  const rows = controlRows(app);
  const pass = rows.filter((r) => r.status === "pass").length;
  const fail = rows.filter((r) => r.status === "fail").length;
  const na = rows.filter((r) => r.status === "na").length;
  return { pass, fail, na, untested: rows.length - pass - fail - na, rate: pass + fail ? pass / (pass + fail) : null };
}

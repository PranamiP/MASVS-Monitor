"use server";
// Every change to the saved data goes through here. Results arrive from the
// browser, so each finding and check is validated again before it is stored.
// Actions return { error } instead of throwing: Next.js hides thrown messages in production.
import { createHash } from "crypto";
import { revalidatePath } from "next/cache";
import { redirect } from "next/navigation";
import { update } from "./lib/store";
import { BY_ID, CATEGORIES, LEVELS, STATUSES, groupOf } from "./lib/apps";

const text = (v, max) => String(v ?? "").replace(/\s+/g, " ").trim().slice(0, max);
const findingId = (origin, control, title) => createHash("sha1").update(`${origin}|${control}|${title}`).digest("hex").slice(0, 12);

function findApp(store, id) {
  const app = store.apps.find((a) => a.id === id);
  if (!app) throw new Error("That app is not in the saved data. Add it first.");
  return app;
}

function cleanFinding(f, origin, n) {
  const title = text(f?.title, 160);
  if (!title) throw new Error(`Finding ${n} has no title.`);
  const control = text(f.control, 40).toUpperCase();
  if (!BY_ID[control]) throw new Error(`${title}: unknown MASVS control “${control}”.`);
  if (!LEVELS.includes(f.severity)) throw new Error(`${title}: severity must be High, Medium, Low or Info.`);
  return {
    id: findingId(origin, control, title),
    title,
    severity: f.severity,
    control,
    masvs: "MASVS-" + groupOf(control),
    source: text(f.source, 40) || (origin === "tool" ? "MobSF" : "Manual"),
    origin,
    fix: text(f.fix, 600) || BY_ID[control].fix,
    evidence: text(f.evidence, 900),
  };
}

function cleanChecks(raw) {
  const out = {};
  for (const [id, v] of Object.entries(raw && typeof raw === "object" ? raw : {})) {
    const status = String(v?.status ?? v).toLowerCase();
    if (BY_ID[id] && STATUSES.includes(status)) out[id] = { status, note: text(v?.note, 300) };
  }
  return out;
}

async function guard(fn) {
  try {
    const result = await fn();
    revalidatePath("/", "layout");
    return result || { ok: true };
  } catch (e) {
    return { error: e?.message || "Could not save." };
  }
}

export async function addApp(_prev, form) {
  const name = text(form.get("name"), 80);
  const category = String(form.get("category"));
  if (!name) return { error: "Give the app a name." };
  if (!CATEGORIES.includes(category)) return { error: "Choose a category." };
  let id;
  const result = await guard(() => update((store) => {
    if (store.apps.some((a) => a.name.toLowerCase() === name.toLowerCase())) throw new Error(`${name} is already in the list.`);
    let n = store.apps.length + 1;
    while (store.apps.some((a) => a.id === "app" + n)) n++;
    id = "app" + n;
    store.apps.push({
      id, name, category, package: text(form.get("package"), 120), version: "",
      added: new Date().toISOString(), runs: {}, findings: [], checks: {},
    });
  }));
  if (result.error) return result;
  redirect(`/apps/${id}`);
}

export async function removeApp(appId) {
  const result = await guard(() => update((store) => {
    findApp(store, appId);
    store.apps = store.apps.filter((a) => a.id !== appId);
  }));
  if (result.error) return result;
  redirect("/");
}

/**
 * Save the output of /api/assess. A new scan replaces the earlier findings from the same tools
 * (a new JADX run replaces old JADX findings but keeps MobSF's); manual results add to what is there.
 */
export async function saveAssessment(appId, result, newApp = null) {
  return guard(async () => {
    if (result?.format !== "masvs-assessment" || !Array.isArray(result.findings)) throw new Error("That result did not come from the assess function.");
    if (appId === "new") {
      // Create the app from the upload: the name typed in, else the name or package the scan found.
      const name = text(newApp?.name, 80) || text(result.app?.name, 80) || text(result.app?.package, 80) || text(newApp?.fallback, 80);
      if (!name) throw new Error("Give the new app a name.");
      const category = CATEGORIES.includes(newApp?.category) ? newApp.category : CATEGORIES[0];
      await update((store) => {
        const same = store.apps.find((a) => a.name.toLowerCase() === name.toLowerCase());
        if (same) { appId = same.id; return; }
        let n = store.apps.length + 1;
        while (store.apps.some((a) => a.id === "app" + n)) n++;
        appId = "app" + n;
        store.apps.push({
          id: appId, name, category, package: text(result.app?.package, 120), version: "",
          added: new Date().toISOString(), runs: {}, findings: [], checks: {},
        });
      });
    }
    if (result.findings.length > 2000) throw new Error("Too many findings in one file (over 2000).");
    const origin = result.origin === "tool" ? "tool" : "manual";
    const findings = result.findings.map((f, i) => cleanFinding(f, origin, i + 1));
    const checks = cleanChecks(result.checks);
    const sources = new Set([
      ...(Array.isArray(result.sources) ? result.sources : []).filter((s) => typeof s === "string").map((s) => text(s, 40)),
      ...findings.map((f) => f.source),
    ]);
    let name;
    await update((store) => {
      const app = findApp(store, appId);
      name = app.name;
      const ids = new Set(findings.map((f) => f.id));
      const stale = (f) => (origin === "tool" ? f.origin === "tool" && sources.has(f.source) : ids.has(f.id));
      app.findings = app.findings.filter((f) => !stale(f) && !ids.has(f.id)).concat(findings);
      app.checks = { ...app.checks, ...checks };
      app.runs = { ...app.runs, [origin]: new Date().toISOString() };
      if (!app.package && result.app?.package) app.package = text(result.app.package, 120);
      if (result.app?.version) app.version = text(result.app.version, 40);
    });
    const nChecks = Object.keys(checks).length;
    const label = origin === "tool" ? [...sources].join(", ") || "tool" : "manual";
    return {
      ok: true,
      appId,
      message: `Saved ${findings.length} ${label} finding${findings.length === 1 ? "" : "s"}`
        + (nChecks ? ` and ${nChecks} check${nChecks === 1 ? "" : "s"}` : "") + ` for ${name}.`,
    };
  });
}

/** Record a manual verdict for one control. An empty status clears it. */
export async function setCheck(appId, control, status, note = "") {
  return guard(() => update((store) => {
    const app = findApp(store, appId);
    if (!BY_ID[control]) throw new Error("Unknown control.");
    app.checks = { ...app.checks };
    if (!status) delete app.checks[control];
    else if (STATUSES.includes(status)) app.checks[control] = { status, note: text(note, 300) };
    else throw new Error("Status must be pass, fail or n/a.");
    app.runs = { ...app.runs, manual: new Date().toISOString() };
  }));
}

export async function addFinding(appId, _prev, form) {
  return guard(() => update((store) => {
    const app = findApp(store, appId);
    const f = cleanFinding({
      title: form.get("title"), severity: form.get("severity"), control: form.get("control"),
      source: form.get("source"), evidence: form.get("evidence"), fix: form.get("fix"),
    }, "manual", 1);
    app.findings = app.findings.filter((x) => x.id !== f.id).concat(f);
    app.runs = { ...app.runs, manual: new Date().toISOString() };
    return { ok: true, message: `Added “${f.title}”.` };
  }));
}

export async function removeFinding(appId, findingId) {
  return guard(() => update((store) => {
    const app = findApp(store, appId);
    app.findings = app.findings.filter((f) => f.id !== findingId);
  }));
}

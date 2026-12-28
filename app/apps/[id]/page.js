import { notFound } from "next/navigation";
import { readStore } from "../../lib/store";
import { GROUPS, VERSION, controlRows, coverage, score, tally } from "../../lib/apps";
import { GLYPH, Meter, Notice, Section, SevIcon, SevLegend, StatusPill, Tile, pct, plural } from "../../ui";
import Findings from "../../Findings";
import { AddFindingForm, CheckSelect, RemoveApp } from "./Edit";

export const dynamic = "force-dynamic";

const when = (iso) => (iso ? new Date(iso).toLocaleDateString("en-GB", { day: "numeric", month: "short", year: "numeric" }) : null);

export async function generateMetadata({ params }) {
  const { id } = await params;
  const { store } = await readStore();
  const app = store.apps.find((a) => a.id === id);
  return { title: app ? `${app.name} · MASVS Monitor` : "MASVS Monitor" };
}

export default async function AppPage({ params }) {
  const { id } = await params;
  const { store, mode } = await readStore();
  const app = store.apps.find((a) => a.id === id);
  if (!app) notFound();

  const editable = mode !== "sample";
  const rows = controlRows(app);
  const s = score(app);
  const cov = coverage([app]);
  const totals = tally(app.findings);
  const runs = app.runs || {};

  return (
    <main>
      <header className="large-title">
        <p className="dateline"><a href="/">Overview</a> › {app.category}</p>
        <h1>{app.name}</h1>
        <ul className="meta-row" aria-label="About this app">
          {app.package && <li><code>{app.package}</code></li>}
          {app.version && <li>Version {app.version}</li>}
          <li>{runs.tool ? `Static analysis ${when(runs.tool)}` : "No static analysis yet"}</li>
          <li>{runs.manual ? `Manual testing ${when(runs.manual)}` : "No manual testing yet"}</li>
        </ul>
      </header>

      {!editable && <Notice><strong>This is a sample app.</strong> Editing is off. Add your own apps on <a href="/upload">Add data</a>.</Notice>}

      <div className="tiles tiles-4">
        <Tile tint="gray" glyph={GLYPH.shield} label="Findings" value={app.findings.length}>
          <SevLegend counts={totals} />
        </Tile>
        <Tile tint="red" glyph={GLYPH.alert} label="Controls failed" value={s.fail} unit={`of ${s.pass + s.fail} tested`}>
          <p className="tile-note">{s.fail ? "Each has a recommended fix below" : "None so far"}</p>
        </Tile>
        <Tile tint="green" glyph={GLYPH.check} label="Pass rate" value={pct(s.rate)}>
          <p className="tile-note">{s.pass} passed{s.na ? `, ${s.na} not applicable` : ""}</p>
        </Tile>
        <Tile tint="indigo" glyph={GLYPH.list} label="Coverage" value={cov.done} unit={`of ${cov.total} controls`}>
          <Meter value={cov.done} max={cov.total} label="Controls with a result" />
          <p className="tile-note">{s.untested ? `${s.untested} still to test` : "Every control has a result"}</p>
        </Tile>
      </div>

      <Section
        title="MASVS checklist"
        sub={`The ${rows.length} controls of OWASP MASVS ${VERSION}. Static analysis (MobSF, JADX, Apktool) covers what can be seen in the APK; set the manual result from your own testing.`}
        aside={<ul className="legend" aria-label="Result legend"><li><StatusPill status="pass" /></li><li><StatusPill status="fail" /></li><li><StatusPill status="na" /></li><li><StatusPill status="untested" /></li></ul>}
        flush
      >
        <div className="scroll">
          <table className="checklist">
            <thead>
              <tr><th scope="col">Control</th><th scope="col">Requirement</th><th scope="col">Static</th><th scope="col">Manual</th><th scope="col">Result</th></tr>
            </thead>
            {GROUPS.map((g) => (
              <tbody key={g.key}>
                <tr className="group-row"><th colSpan={5} scope="colgroup">{g.name} <span>{g.desc}</span></th></tr>
                {rows.filter((r) => r.control.group === g.key).map((r) => (
                  <tr key={r.control.id}>
                    <th scope="row"><code>{r.control.id.replace("MASVS-", "")}</code></th>
                    <td className="req">{r.control.text}{r.note && <small>{r.note}</small>}</td>
                    <td><ToolCell row={r} scanned={Boolean(runs.tool)} /></td>
                    <td>{editable ? <CheckSelect appId={app.id} control={r.control.id} value={app.checks?.[r.control.id]?.status} /> : (r.manual ? <StatusPill status={r.manual} /> : <span className="muted">Not set</span>)}</td>
                    <td>
                      <span className="result">
                        <StatusPill status={r.status} />
                        {r.status === "fail" && r.worst && <span className="result-sev" title={`Worst finding: ${r.worst}`}><SevIcon level={r.worst} size={10} />{r.worst}</span>}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            ))}
          </table>
        </div>
      </Section>

      <Section title="Findings and fixes" sub={app.findings.length ? "Most severe first. Open a finding for the evidence and the fix." : undefined} flush>
        <Findings apps={[app]} single editable={editable} />
      </Section>

      {editable && (
        <>
          <Section title="Add a manual finding" sub="For what dynamic testing showed: Frida hooks, intercepted traffic, session handling and so on.">
            <AddFindingForm appId={app.id} />
          </Section>
          <Section title="Remove this app" sub="Deletes the app with its findings and checklist." plain>
            <RemoveApp appId={app.id} name={app.name} />
          </Section>
        </>
      )}
    </main>
  );
}

function ToolCell({ row, scanned }) {
  if (!scanned) return <span className="muted">Not scanned</span>;
  const n = row.hits.filter((f) => f.origin === "tool").length;
  if (n) return <span className="result"><StatusPill status="fail" /><span className="muted">{plural(n, "finding")}</span></span>;
  if (!row.control.tool) return <span className="muted" title="Static analysis cannot check this control">Manual only</span>;
  return <StatusPill status="clear" />;
}

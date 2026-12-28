import Findings from "./Findings";
import { readStore, storageKind } from "./lib/store";
import { CATEGORIES, GROUPS, LEVELS, coverage, evaluate, isTested, score, tally, worstOf } from "./lib/apps";
import { GLYPH, Meter, Notice, Section, SevIcon, SevLegend, Squircle, Tile, count, pct, plural } from "./ui";

export const dynamic = "force-dynamic";

const inArea = (list, key) => list.filter((f) => f.masvs === "MASVS-" + key);
// Most severe first: compare High counts, then Medium, and so on.
const bySeverity = (a, b) => {
  for (const s of LEVELS) { const d = count(b.findings, s) - count(a.findings, s); if (d) return d; }
  return 0;
};

export default async function Home() {
  const { store, mode } = await readStore();
  const apps = store.apps.map((a) => ({ ...a, tested: isTested(a) }));
  const tested = apps.filter((a) => a.tested);
  const all = apps.flatMap((a) => a.findings);
  const totals = tally(all);
  const areas = GROUPS.map((g) => { const hits = inArea(all, g.key); return { ...g, total: hits.length, by: tally(hits) }; });
  const affected = areas.filter((a) => a.total).length;
  const maxArea = Math.max(1, ...areas.map((a) => a.total));
  const exposed = [...tested].sort(bySeverity)[0];
  const cov = coverage(apps);
  const ev = evaluate(apps);
  const today = new Date().toLocaleDateString("en-GB", { weekday: "long", day: "numeric", month: "long" });

  return (
    <main>
      <header className="large-title">
        <p className="dateline">{today}</p>
        <h1>Overview</h1>
        <p className="lede">Security posture of {plural(apps.length, "fintech app")} across {plural(new Set(apps.map((a) => a.category)).size, "category", "categories")}, measured against the OWASP MASVS controls.</p>
      </header>

      {storageKind() === "none" && <Notice kind="error"><strong>Saving is off.</strong> Add Upstash Redis to this Vercel project (Storage tab) and redeploy, so results can be stored.</Notice>}

      <div className="grid-top">
        <section className="card hero-card" aria-labelledby="hero-label">
          <div className="card-label"><Squircle tint="gray" path={GLYPH.shield} /><span id="hero-label">Open findings</span></div>
          <div className="hero-figure">{all.length}</div>
          <p className="hero-sub">Across {plural(tested.length, "tested app")}, in {plural(affected, "MASVS area")}.</p>
          <TallBar counts={totals} total={all.length} />
          <SevLegend counts={totals} />
        </section>

        <div className="tiles">
          <Tile tint="indigo" glyph={GLYPH.phone} label="Apps with results" value={tested.length} unit={`of ${apps.length}`}>
            <Meter value={tested.length} max={apps.length} label="Apps with results" />
            <p className="tile-note">{apps.length - tested.length ? `${plural(apps.length - tested.length, "app")} still to test` : "Every app has results"}</p>
          </Tile>
          <Tile tint="red" glyph={GLYPH.alert} label="High severity" value={totals.High} icon={<SevIcon level="High" size={16} />}>
            <p className="tile-note">{totals.High ? "Fix these first" : "None recorded"}</p>
          </Tile>
          <Tile tint="purple" glyph={GLYPH.list} label="Checklist coverage" value={pct(cov.total ? cov.done / cov.total : null)}>
            <Meter value={cov.done} max={cov.total} label="Controls with a result" />
            <p className="tile-note">{cov.done} of {cov.total} control checks have a result</p>
          </Tile>
          <Tile tint="teal" glyph={GLYPH.target} label="Most exposed app" text={exposed && exposed.findings.length ? <a href={`/apps/${exposed.id}`} className="plain-link">{exposed.name}</a> : "None"}>
            <p className="tile-note">
              {exposed && exposed.findings.length ? `${plural(exposed.findings.length, "finding")} · worst is ${worstOf(exposed.findings)}` : "No findings yet"}
            </p>
          </Tile>
        </div>
      </div>

      <Section
        title="Where the weaknesses are"
        sub="Findings per app and MASVS area. Shape and tint show the worst severity in each cell. Select an app for its checklist."
        aside={<SevLegend />}
      >
        <div className="scroll">
          <table className="heat">
            <thead><tr><th scope="col">App</th>{GROUPS.map((g) => <th key={g.key} scope="col" title={g.desc}>{g.name}</th>)}</tr></thead>
            <tbody>{apps.map((a) => (
              <tr key={a.id}>
                <th scope="row"><a className="app-name app-link" href={`/apps/${a.id}`}>{a.name}</a>{!a.tested && <span className="chip">Not tested</span>}</th>
                {GROUPS.map((g) => {
                  const hits = inArea(a.findings, g.key);
                  const worst = worstOf(hits);
                  const where = `${a.name} · ${g.desc}`;
                  if (!a.tested) return <td key={g.key} className="heat-cell untested" tabIndex={0} data-tip={where} data-tip-value="Not tested"><span className="sr">Not tested</span></td>;
                  if (!worst) return <td key={g.key} className="heat-cell clear" tabIndex={0} data-tip={where} data-tip-value="None recorded"><span aria-label="None recorded">–</span></td>;
                  return (
                    <td key={g.key} className={"heat-cell tint-" + worst} tabIndex={0} data-tip={where} data-tip-value={`${plural(hits.length, "finding")} · worst ${worst}`}>
                      <span className="heat-val"><SevIcon level={worst} />{hits.length}<span className="sr"> findings, worst {worst}</span></span>
                    </td>
                  );
                })}
              </tr>
            ))}</tbody>
          </table>
        </div>
        <p className="foot">A dash means no findings were recorded, not that the app passed that area. A dashed outline means the app hasn’t been tested.</p>
      </Section>

      <div className="grid-mid">
        <Section title="Compare apps" sub="Severity mix, counts and checklist pass rate for each app." aside={<SevLegend />}>
          <div className="scroll">
            <table className="compare">
              <thead><tr><th scope="col">App</th><th scope="col">Severity mix</th>{LEVELS.map((s) => <th key={s} scope="col" className="num">{s}</th>)}<th scope="col" className="num">Total</th><th scope="col" className="num">Pass rate</th></tr></thead>
              <tbody>{apps.map((a) => {
                const c = tally(a.findings);
                const sc = score(a);
                return (
                  <tr key={a.id}>
                    <th scope="row"><a className="app-name app-link" href={`/apps/${a.id}`}>{a.name}</a><small>{a.category}</small></th>
                    <td>{a.tested ? <ThinBar counts={c} name={a.name} /> : <span className="chip">Not tested</span>}</td>
                    {LEVELS.map((s) => <td key={s} className={"num" + (c[s] ? "" : " zero")}>{a.tested ? c[s] : "–"}</td>)}
                    <td className="num total">{a.tested ? a.findings.length : "–"}</td>
                    <td className="num" title={sc.rate == null ? "No pass or fail results yet" : `${sc.pass} passed, ${sc.fail} failed`}>{pct(sc.rate)}</td>
                  </tr>
                );
              })}</tbody>
            </table>
          </div>
        </Section>

        <Section title="By MASVS area" sub="All apps together, split by severity.">
          <ul className="hbars">
            {areas.map((g) => (
              <li key={g.key}>
                <div className="hbar-label"><b>{g.name}</b><small>{g.desc}</small></div>
                <div className="hbar-track">
                  <div className="hbar" style={{ width: `calc((100% - 2.5rem) * ${g.total / maxArea})` }}>
                    {LEVELS.filter((s) => g.by[s]).map((s) => (
                      <span key={s} className={"bg-" + s} style={{ flexGrow: g.by[s] }} tabIndex={0} data-tip={`${g.name} · ${s}`} data-tip-value={plural(g.by[s], "finding")} aria-label={`${g.name}, ${s}: ${g.by[s]}`} />
                    ))}
                  </div>
                  <span className={"hbar-val" + (g.total ? "" : " zero")}>{g.total}</span>
                </div>
              </li>
            ))}
          </ul>
        </Section>
      </div>

      <Categories apps={apps} />
      <Evaluation ev={ev} />

      <Section title="Findings and fixes" sub="Most severe first. Open a finding to see the evidence and the recommended fix." flush>
        <Findings apps={apps} />
      </Section>
    </main>
  );
}

function Categories({ apps }) {
  const cats = CATEGORIES.map((name) => {
    const list = apps.filter((a) => a.category === name);
    const done = list.filter((a) => a.tested);
    const findings = done.flatMap((a) => a.findings);
    const pass = done.reduce((n, a) => n + score(a).pass, 0);
    const fail = done.reduce((n, a) => n + score(a).fail, 0);
    const top = GROUPS.map((g) => ({ g, n: inArea(findings, g.key).length })).sort((x, y) => y.n - x.n)[0];
    return { name, list, done, findings, counts: tally(findings), rate: pass + fail ? pass / (pass + fail) : null, top: top?.n ? top : null };
  }).filter((c) => c.list.length);

  return (
    <Section title="Compare categories" sub="Mobile banking, digital wallets and QR payments side by side. Averages count tested apps only." aside={<SevLegend />}>
      <div className="scroll">
        <table className="compare compare-cats">
          <thead>
            <tr>
              <th scope="col">Category</th><th scope="col">Severity mix</th>
              {LEVELS.map((s) => <th key={s} scope="col" className="num">{s}</th>)}
              <th scope="col" className="num">Per app</th><th scope="col" className="num">Pass rate</th><th scope="col">Weakest area</th>
            </tr>
          </thead>
          <tbody>{cats.map((c) => (
            <tr key={c.name}>
              <th scope="row"><span className="app-name">{c.name}</span><small>{c.done.length} of {plural(c.list.length, "app")} tested</small></th>
              <td>{c.done.length ? <ThinBar counts={c.counts} name={c.name} /> : <span className="chip">Not tested</span>}</td>
              {LEVELS.map((s) => <td key={s} className={"num" + (c.counts[s] ? "" : " zero")}>{c.done.length ? c.counts[s] : "–"}</td>)}
              <td className="num total">{c.done.length ? (c.findings.length / c.done.length).toFixed(1) : "–"}</td>
              <td className="num">{pct(c.rate)}</td>
              <td>{c.top ? <>{c.top.g.name} <span className="muted">· {plural(c.top.n, "finding")}</span></> : <span className="muted">–</span>}</td>
            </tr>
          ))}</tbody>
        </table>
      </div>
    </Section>
  );
}

const KIND = { falsePos: "Static analysis flagged it, manual testing passed it", missed: "Manual testing failed it, static analysis found nothing" };

function Evaluation({ ev }) {
  return (
    <Section
      title="Static analysis against manual testing"
      sub="Controls with both a static analysis result (MobSF, JADX, Apktool) and a manual pass or fail. Manual testing is taken as the truth, so this shows how far the automated scan can be trusted."
      plain
    >
      {!ev.compared ? (
        <div className="card empty"><b>Nothing to compare yet</b><span>Upload static analysis results for an app and set manual results on its checklist.</span></div>
      ) : (
        <div className="grid-eval">
          <div className="card eval-card">
            <div className="eval-figures">
              <div><span className="eval-num">{pct(ev.precision)}</span><span className="eval-label"><b>Precision</b>of the scan’s flags were real</span></div>
              <div><span className="eval-num">{pct(ev.recall)}</span><span className="eval-label"><b>Recall</b>of real failures the scan found</span></div>
            </div>
            <table className="matrix" aria-label="Static analysis result against manual result">
              <thead><tr><td /><th scope="col">Manual: fail</th><th scope="col">Manual: pass</th></tr></thead>
              <tbody>
                <tr><th scope="row">Scan: flagged</th><Cell n={ev.agreeFail} label="Agreed" agree /><Cell n={ev.falsePos} label="False positive" /></tr>
                <tr><th scope="row">Scan: clear</th><Cell n={ev.missed} label="Missed" /><Cell n={ev.agreePass} label="Agreed" agree /></tr>
              </tbody>
            </table>
            <p className="foot">{plural(ev.compared, "control check")} compared. Controls static analysis cannot see (such as server-side session handling) are left out when it reports nothing.</p>
          </div>
          <div className="card card-flush">
            <p className="list-count">{plural(ev.rows.length, "disagreement")}</p>
            <div className="scroll disagree">
              <table className="compare">
                <thead><tr><th scope="col">App</th><th scope="col">Control</th><th scope="col">What happened</th></tr></thead>
                <tbody>{ev.rows.map((r, i) => (
                  <tr key={i}>
                    <th scope="row"><a className="app-link" href={`/apps/${r.app.id}`}>{r.app.name}</a></th>
                    <td><code title={r.control.text}>{r.control.id.replace("MASVS-", "")}</code></td>
                    <td><span className={"kind kind-" + r.kind}>{r.kind === "falsePos" ? "False positive" : "Missed"}</span><small className="kind-note">{KIND[r.kind]}</small></td>
                  </tr>
                ))}</tbody>
              </table>
            </div>
          </div>
        </div>
      )}
    </Section>
  );
}

function Cell({ n, label, agree }) {
  return (
    <td className={"matrix-cell" + (agree ? " agree" : " differ")}>
      <b>{n}</b><span>{label}</span>
    </td>
  );
}

// One whole split into severities: each block prints its share where it fits.
function TallBar({ counts, total }) {
  if (!total) return <div className="tallbar tallbar-empty">No findings recorded yet</div>;
  return (
    <div className="tallbar" role="group" aria-label={"Findings by severity: " + LEVELS.map((s) => `${s} ${counts[s]}`).join(", ")}>
      {LEVELS.filter((s) => counts[s]).map((s) => {
        const share = Math.round((counts[s] / total) * 100);
        return (
          <span key={s} className={"bg-" + s} style={{ flexGrow: counts[s] }} tabIndex={0} data-tip={s + " severity"} data-tip-value={`${counts[s]} · ${share}%`}>
            {share >= 15 && share + "%"}
          </span>
        );
      })}
    </div>
  );
}

// Thin severity mix for a table row: no text, the row's columns carry the figures.
function ThinBar({ counts, name }) {
  const total = LEVELS.reduce((n, s) => n + counts[s], 0);
  if (!total) return <div className="thinbar" data-tip={name} data-tip-value="No findings" tabIndex={0} />;
  return (
    <div className="thinbar">
      {LEVELS.filter((s) => counts[s]).map((s) => (
        <span key={s} className={"bg-" + s} style={{ flexGrow: counts[s] }} tabIndex={0} data-tip={`${name} · ${s}`} data-tip-value={plural(counts[s], "finding")} />
      ))}
    </div>
  );
}

import { readStore, storageKind } from "../lib/store";
import { AddAppForm, UploadResults } from "./Forms";
import { Notice, Squircle } from "../ui";

export const dynamic = "force-dynamic";

const GLYPH = {
  plus: "M12 5.5v13M5.5 12h13",
  doc: "M14 3.5H7.5a2 2 0 0 0-2 2v13a2 2 0 0 0 2 2h9a2 2 0 0 0 2-2V8Zm0 0V8h4.5M9 13h6M9 16.5h4",
};

export default async function Upload() {
  const { store, mode } = await readStore();
  const apps = mode === "sample" ? [] : store.apps;
  const noStorage = storageKind() === "none";

  return (
    <main>
      <header className="large-title">
        <p className="dateline">Data</p>
        <h1>Add data</h1>
        <p className="lede">Register the apps under assessment, then add static analysis results (APK, MobSF, JADX, Apktool) and your manual test results.</p>
      </header>

      {noStorage && <Notice kind="error"><strong>Saving is off.</strong> Vercel’s filesystem is read-only. In the Vercel project open Storage, add Upstash Redis, then redeploy.</Notice>}
      <div className="grid-forms grid-upload">
        <section className="card form-card">
          <Squircle tint="teal" size={40} path={GLYPH.doc} />
          <div>
            <h2>Upload results</h2>
            <p className="form-sub">Drop an <strong>APK</strong>, a <strong>MobSF</strong> JSON report, or <strong>JADX</strong> and <strong>Apktool</strong> output, together or one at a time. Each finding is mapped to a MASVS control. A new scan replaces the earlier findings from the same tool.</p>
          </div>
          <UploadResults apps={apps.map((a) => ({ id: a.id, name: a.name }))} />
        </section>

        <section className="card form-card">
          <Squircle tint="green" size={40} path={GLYPH.plus} />
          <div>
            <h2>Add an app by hand</h2>
            <p className="form-sub">Optional: an upload can create the app for you. Only apps you are authorised to test.</p>
          </div>
          <AddAppForm />
        </section>
      </div>
    </main>
  );
}

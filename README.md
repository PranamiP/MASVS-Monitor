# MASVS fintech security dashboard

A Python toolkit and a Next.js dashboard, in one project, for assessing Android fintech apps
against the OWASP MASVS v2.1 (24 controls in 8 areas). It covers mobile banking, digital
wallet and QR payment apps.

Only test apps you are authorised to test, with your own accounts. Never upload real customer
data.

## How it fits together

```
 Lab machine (your laptop)                    Vercel (one project)
 ─────────────────────────                    ───────────────────────────────────────────
 APK, JADX output, Apktool output ────────────────────► Upload page (Next.js)
 MobSF JSON report (or tool/scan.py output) ──────────────────► │  the browser unzips and
 Frida / mitmproxy / Burp                                       │  gzips; only the manifest,
        └──► manual JSON or form entry ──────────────────────► │  configs and app code go up
                                                               ▼
                                          api/assess.py  (Python: maps results to MASVS)
                                          api/report.py  (Python: builds the PDF report)
                                          app/           (Next.js: overview, per-app checklist,
                                                          comparison, evaluation, findings)
                                                               │
                                                     Upstash Redis (saved results)
```

- `api/*.py` are Vercel Python functions. They use only the standard library, so there is
  nothing to install. `api/_masvs/` holds their shared code. Vercel does not turn files or
  folders that start with `_` into functions.
- `api/_masvs/masvs.json` is the single list of MASVS controls and fixes. Python and the
  dashboard both read it.
- `api/_masvs/artifacts.py` checks Apktool output (manifest, `apktool.yml`, network security
  config), JADX output (the app's own `.java`/`.kt`; `libraries.json` lists the third-party
  packages skipped), and an APK's binary manifest (`axml.py`). Evidence is `file:line` only,
  never the matched value, so no secrets are stored.
- MobSF, JADX and Apktool themselves can't run on Vercel (they need Docker or Java and minutes
  per APK). Run them in the lab and upload what they produce.
- `tool/scan.py` is optional. It combines MobSF, Apktool and JADX output into one small file.
- `tool/dev.py` runs the same Python functions locally.

## Run it locally

You need Node 18.18+ and Python 3.9+ (from python.org; tick "Add to PATH").

```
npm install
npm run dev
```

Open http://127.0.0.1:3000. `npm run dev` starts the Python functions on port 5328 and
Next.js together. Next.js forwards `/api/*` to Python. Saved work goes to `data/store.json`.
Until something is saved, the dashboard shows the sample data in `data/sample.json`.

To start again from the sample data, delete `data/store.json`.

If the dev server starts answering 404 or the browser shows `__webpack_require__.n is not a
function`, Next's dev cache is stale. Stop the server, delete the `.next` folder and run
`npm run dev` again.

## Deploy to Vercel

1. Put this folder in a GitHub repository and import it at vercel.com/new. The defaults are
   right (framework: Next.js).
2. In the project, open Storage → Create → Upstash for Redis, and connect it to the project.
   This adds `KV_REST_API_URL` and `KV_REST_API_TOKEN`. Vercel's disk is read-only, so
   without Redis the site can show data but cannot save anything.
3. Optional: set `SITE_PASSWORD` in Settings → Environment Variables to put the whole site
   behind a password. The pages and the Python functions both check it.
4. Redeploy.

## Assessing an app

1. Run the static tools in the lab (any of them):
   - JADX: `jadx -d app-src app.apk`
   - Apktool: `apktool d app.apk -o app-apktool`
   - MobSF: `docker run -it --rm -p 8000:8000 opensecurity/mobile-security-framework-mobsf:latest`,
     then save the JSON report (or `python tool/scan.py app.apk --key <MOBSF_API_KEY>`).
2. In the dashboard, add the app on the Upload page. Then, under Upload results, pick any mix of:
   the APK, the MobSF JSON report, the JADX and Apktool output folders (or a `.zip` of each),
   or loose files such as `AndroidManifest.xml`. Each tool's findings are kept separately; a new
   upload from a tool replaces that tool's earlier findings.
3. Do the dynamic and manual testing (Frida, mitmproxy, Burp). Record the results on the app's
   page: set Pass, Fail or N/A for each control and add findings with evidence. You can also
   upload them as JSON; the Upload page shows the format.
4. The overview compares apps and categories. Its evaluation section measures static analysis
   against the manual results (precision and recall). The Report button downloads the PDF.

Vercel accepts at most 4.5 MB per request, so the browser does the heavy lifting: it opens
zips and APKs itself, takes only the manifest, configs and the app's own code, gzips it, and
sends big JADX output in batches. From an APK alone only the manifest can be checked (the code
is compiled); add JADX output for the code checks.

`tool/scan.py` can do the same from the command line and write one file to upload:

```
python tool/scan.py app.apk --apktool app-apktool --jadx app-src   # add --key to include MobSF
python tool/scan.py --report mobsf.json
python tool/scan.py app.apk          # no MobSF key: the APK's manifest only
```

## Files

| Path | What it is |
|---|---|
| `app/` | Next.js pages, server actions (`actions.js`), storage (`lib/store.js`) |
| `api/assess.py`, `api/report.py` | Python functions: assess results, PDF report |
| `api/_masvs/` | MASVS standard, mapping rules, scoring, PDF writer, storage |
| `app/upload/collect.js` | Browser side of uploads: zip/APK reader, file filter, gzip, batching |
| `tool/scan.py`, `tool/dev.py` | Lab CLI that combines MobSF/Apktool/JADX output, local Python server |
| `data/sample.json` | Sample data for 9 apps, shown until real results are saved |
| `middleware.js` | Optional site password |

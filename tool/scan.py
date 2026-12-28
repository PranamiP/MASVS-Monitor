"""Turn lab results into one MASVS file to upload to the dashboard.

MobSF, JADX and Apktool can't run on Vercel (they need Java or Docker and minutes per APK),
so they run here and only the small result is uploaded. Combine any of:

  python tool/scan.py app.apk --key <MobSF REST API key>   # MobSF scan (MobSF running in Docker)
  python tool/scan.py app.apk                              # no MobSF: check the APK's manifest only
  python tool/scan.py --report mobsf.json                  # a MobSF JSON report you saved
  python tool/scan.py --apktool out/                       # folder from: apktool d app.apk -o out
  python tool/scan.py --jadx src/                          # folder from: jadx -d src app.apk

  e.g. python tool/scan.py app.apk --apktool out/ --jadx src/ --out bank-masvs.json

  docker run -it --rm -p 8000:8000 opensecurity/mobile-security-framework-mobsf:latest

The output (<name>-masvs.json) goes in the dashboard: Add data > Upload results.
"""
import argparse
import json
import mimetypes
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
import uuid

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "api"))
from _masvs import artifacts  # noqa: E402
from _masvs.assess import assess, combine  # noqa: E402


def call(base, key, path, data=None, files=None):
    headers = {"Authorization": key, "X-Mobsf-Api-Key": key}
    if files:
        boundary = uuid.uuid4().hex
        body = bytearray()
        for field, (name, content) in files.items():
            ctype = mimetypes.guess_type(name)[0] or "application/octet-stream"
            body += (f"--{boundary}\r\nContent-Disposition: form-data; name=\"{field}\"; filename=\"{name}\"\r\n"
                     f"Content-Type: {ctype}\r\n\r\n").encode() + content + b"\r\n"
        body += f"--{boundary}--\r\n".encode()
        headers["Content-Type"] = f"multipart/form-data; boundary={boundary}"
    else:
        body = urllib.parse.urlencode(data or {}).encode()
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    req = urllib.request.Request(base.rstrip("/") + path, data=bytes(body), headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=1800) as res:
            return json.loads(res.read())
    except urllib.error.HTTPError as exc:
        sys.exit(f"MobSF {path} failed: {exc.code} {exc.read()[:300].decode(errors='replace')}")
    except urllib.error.URLError as exc:
        sys.exit(f"Can't reach MobSF at {base} ({exc.reason}). Is the Docker container running?")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("apk", nargs="?", help="APK: scanned with MobSF when --key is given, else its manifest is checked")
    ap.add_argument("--report", help="a MobSF JSON report to convert")
    ap.add_argument("--apktool", metavar="DIR", help="Apktool output folder (apktool d app.apk -o DIR)")
    ap.add_argument("--jadx", metavar="DIR", help="JADX output folder (jadx -d DIR app.apk)")
    ap.add_argument("--mobsf", default=os.environ.get("MOBSF_URL", "http://127.0.0.1:8000"), help="MobSF URL")
    ap.add_argument("--key", default=os.environ.get("MOBSF_API_KEY"), help="MobSF REST API key (or MOBSF_API_KEY)")
    ap.add_argument("--out", help="output file (default <app>-masvs.json)")
    args = ap.parse_args()
    if not (args.apk or args.report or args.apktool or args.jadx):
        ap.error("give an APK, --report, --apktool or --jadx")
    for folder in (args.apktool, args.jadx):
        if folder and not os.path.isdir(folder):
            sys.exit(f"{folder} is not a folder.")

    results, report = [], None
    if args.report:
        with open(args.report, encoding="utf-8-sig") as fh:
            report = json.load(fh)
    elif args.apk and args.key:
        with open(args.apk, "rb") as fh:
            print(f"Uploading {os.path.basename(args.apk)} to {args.mobsf} ...")
            up = call(args.mobsf, args.key, "/api/v1/upload", files={"file": (os.path.basename(args.apk), fh.read())})
        print("Scanning with MobSF (this can take a few minutes) ...")
        call(args.mobsf, args.key, "/api/v1/scan", {"hash": up["hash"]})
        report = call(args.mobsf, args.key, "/api/v1/report_json", {"hash": up["hash"]})
    if report is not None:
        results.append(assess(report))

    files = []
    if args.apktool:
        print(f"Reading Apktool output in {args.apktool} ...")
        files += list(artifacts.files_from_dir(args.apktool))
    if args.jadx:
        print(f"Reading JADX output in {args.jadx} ...")
        files += [f for f in artifacts.files_from_dir(args.jadx) if not f["path"].endswith("AndroidManifest.xml") or not args.apktool]
    if args.apk and not args.key and not args.apktool and not report:
        print("No MobSF key: checking the APK's manifest only.")
        files += artifacts.files_from_apk(args.apk)
    if files:
        try:
            results.append(assess({"format": "masvs-artifacts", "files": files}))
        except ValueError as exc:
            sys.exit(str(exc))

    result = combine(results)
    for note in result.get("notes", []):
        print("Note:", note)
    first = args.apk or args.report or args.apktool or args.jadx
    name = result["app"].get("name") or result["app"].get("package") or os.path.splitext(os.path.basename(first.rstrip("/\\")))[0]
    out = args.out or "".join(c if c.isalnum() else "-" for c in name.lower()).strip("-") + "-masvs.json"
    with open(out, "w", encoding="utf-8") as fh:
        json.dump(result, fh, indent=2, ensure_ascii=False)
    s = result["summary"]
    print(f"{name} [{result['source']}]: {s['findings']} findings ({', '.join(f'{n} {k}' for k, n in s['by_severity'].items() if n) or 'none'})")
    print(f"MASVS controls flagged: {', '.join(c.replace('MASVS-', '') for c in s['controls_flagged']) or 'none'}")
    print(f"Wrote {out}. Upload it in the dashboard: Add data > Upload results.")


if __name__ == "__main__":
    main()

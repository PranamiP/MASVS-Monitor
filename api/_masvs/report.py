"""Build the PDF assessment report from the store."""
from datetime import datetime, timezone

from . import model
from .pdf import PDF, width, wrap
from .standard import CONTROLS, GROUPS, LEVELS, VERSION

INK, INK2, INK3 = "#1d1d1f", "#424245", "#86868b"
RULE, FILL = "#d2d2d7", "#f5f5f7"
SEV = {"High": "#d70015", "Medium": "#b25000", "Low": "#0066cc", "Info": "#6e6e73"}
SEV_FILL = {"High": "#e0352b", "Medium": "#e89a00", "Low": "#0a72e0", "Info": "#a1a1a6"}  # bars; SEV is for text
SEV_BG ={"High": "#fde8e7", "Medium": "#fff1de", "Low": "#e5f0fd", "Info": "#efeff1"}
STATUS = {"fail": ("Fail", "#d70015"), "pass": ("Pass", "#248a3d"), "na": ("N/A", INK3), "untested": ("Not tested", INK3)}


class Report(PDF):
    def h1(self, text, sub=None):
        self.need(80)
        self.gap(8)
        self.text(self.m, self.y - 20, text, 18, "F2")
        self.y -= 28
        if sub:
            self.para(sub, 9.5, color=INK3, after=6)
        self.gap(4)

    def h2(self, text, sub=None):
        self.need(110)  # keep a heading with the start of what follows
        self.gap(6)
        self.text(self.m, self.y - 13, text, 12.5, "F2")
        self.y -= 19
        if sub:
            self.para(sub, 9, color=INK3, after=4)
        self.gap(2)

    def badge(self, x, y, level, size=7.5):
        label = level
        w = width(label, "F2", size) + 10
        self.rect(x, y - 3.5, w, size + 6, SEV_BG[level], radius=3)
        self.text(x + 5, y, label, size, "F2", SEV[level])
        return w

    def table(self, cols, rows, size=8.5, head_size=7.5, zebra=False):
        """cols: [(label, width, align)], rows: [[cell...]]; a cell is text or (text, color, font).
        The widest-text column may wrap; rows grow to fit."""
        x0 = self.m
        lead = size * 1.35

        def header():
            self.need(head_size + 10 + lead * 2)
            x = x0
            for label, w, align in cols:
                (self.text_right if align == "r" else self.text)(x + (w - 4 if align == "r" else 0), self.y - head_size - 2,
                                                                 label.upper(), head_size, "F2", INK3)
                x += w
            self.y -= head_size + 7
            self.line(x0, self.y, x0 + sum(c[1] for c in cols), self.y, INK3, 0.6)

        header()
        for i, row in enumerate(rows):
            cells = [c if isinstance(c, tuple) else (str(c), INK, "F1") for c in row]
            wrapped = [wrap(t, w - 8, f, size) if align != "r" else [t] for (t, _, f), (_, w, align) in zip(cells, cols)]
            height = max(len(w) for w in wrapped) * lead + 6
            if self.need(height + 2):
                header()
            if zebra and i % 2:
                self.rect(x0, self.y - height, sum(c[1] for c in cols), height, FILL)
            x = x0
            for (t, color, font), lines, (_, w, align) in zip(cells, wrapped, cols):
                for n, ln in enumerate(lines):
                    yy = self.y - 3 - lead * (n + 1) + size * 0.3
                    if align == "r":
                        self.text_right(x + w - 4, yy, ln, size, font, color)
                    else:
                        self.text(x, yy, ln, size, font, color)
                x += w
            self.y -= height
            self.line(x0, self.y, x0 + sum(c[1] for c in cols), self.y, RULE, 0.4)
        self.gap(10)

    def stat_row(self, stats):
        self.need(66)
        gap = 10
        w = (self.inner - gap * (len(stats) - 1)) / len(stats)
        for i, (label, value, note) in enumerate(stats):
            x = self.m + i * (w + gap)
            self.rect(x, self.y - 58, w, 58, FILL, radius=8)
            self.text(x + 12, self.y - 17, label.upper(), 7, "F2", INK3)
            size = 18
            while size > 10 and width(str(value), "F2", size) > w - 24:
                size -= 1
            self.text(x + 12, self.y - 38, str(value), size, "F2")
            self.text(x + 12, self.y - 51, note, 7.5, "F1", INK3)
        self.y -= 70

    def sev_bar(self, counts):
        total = sum(counts.values())
        if not total:
            self.para("No findings recorded yet.", 9, color=INK3)
            return
        self.need(44)
        x, y, h = self.m, self.y - 14, 14
        avail = self.inner - 2 * (sum(1 for s in LEVELS if counts[s]) - 1)
        for s in LEVELS:
            if not counts[s]:
                continue
            w = avail * counts[s] / total
            self.rect(x, y, w, h, SEV_FILL[s], radius=3 if w > 6 else 0)
            x += w + 2
        lx = self.m
        for s in LEVELS:
            self.rect(lx, y - 15, 7, 7, SEV_FILL[s], radius=1.5)
            label = f"{s} {counts[s]} ({round(counts[s] * 100 / total)}%)"
            self.text(lx + 11, y - 14, label, 8, "F1", INK2)
            lx += width(label, "F1", 8) + 26
        self.y -= 42


def _pct(value):
    return "–" if value is None else f"{round(value * 100)}%"


def build(store, mode):
    apps = store.get("apps") or []
    tested = [a for a in apps if model.is_tested(a)]
    findings = [f for a in apps for f in a.get("findings") or []]
    totals = model.tally(findings)
    done, total = model.coverage(apps) if apps else (0, 0)
    ev = model.evaluate(apps)
    now = datetime.now(timezone.utc)

    pdf = Report(title="MASVS Security Assessment Report",
                 footer=f"MASVS Security Assessment · OWASP MASVS v{VERSION} · {now:%d %B %Y}")

    # ---- cover
    pdf.text(pdf.m, pdf.y - 10, "SECURITY ASSESSMENT", 8, "F2", "#0066cc")
    pdf.text(pdf.m, pdf.y - 40, "Sri Lankan fintech apps", 26, "F2")
    pdf.text(pdf.m, pdf.y - 64, f"Mobile app security measured against OWASP MASVS v{VERSION}", 12, "F1", INK2)
    pdf.y -= 82
    pdf.para(f"{len(apps)} apps in {len({a.get('category') for a in apps})} categories · "
             f"{len(tested)} with results · generated {now:%d %B %Y, %H:%M} UTC", 9, color=INK3, after=10)
    if mode == "sample":
        pdf.need(40)
        lines = wrap("Sample data. These apps and findings are made up to show the report layout. "
                     "Add real assessment results in the dashboard to replace them.", pdf.inner - 24, "F1", 9)
        h = 14 + 12.5 * len(lines)
        pdf.rect(pdf.m, pdf.y - h, pdf.inner, h, "#fff4e0", radius=8)
        for n, ln in enumerate(lines):
            pdf.text(pdf.m + 12, pdf.y - 16 - n * 12.5, ln, 9, "F1", "#7a4100")
        pdf.y -= h + 12

    # ---- summary
    pdf.h1("Summary")
    pdf.stat_row([
        ("Findings", len(findings), f"in {len(tested)} tested app{'s' * (len(tested) != 1)}"),
        ("High severity", totals["High"], "fix these first" if totals["High"] else "none recorded"),
        ("Apps tested", f"{len(tested)}/{len(apps)}", f"{len(apps) - len(tested)} still to test"),
        ("Controls covered", _pct(done / total if total else None), f"{done} of {total} checks"),
    ])
    pdf.text(pdf.m, pdf.y, "FINDINGS BY SEVERITY", 7, "F2", INK3)
    pdf.gap(6)
    pdf.sev_bar(totals)

    # ---- categories
    pdf.h2("Results by category", "Totals per app category. The average counts only apps with results.")
    rows = []
    for cat in model.CATEGORIES + sorted({a.get("category") for a in apps} - set(model.CATEGORIES) - {None}):
        group = [a for a in apps if a.get("category") == cat]
        if not group:
            continue
        hits = [f for a in group for f in a.get("findings") or []]
        t = model.tally(hits)
        n = sum(model.is_tested(a) for a in group)
        rows.append([(cat, INK, "F2"), f"{n}/{len(group)}", *[t[s] for s in LEVELS], len(hits),
                     f"{len(hits) / n:.1f}" if n else "–"])
    pdf.table([("Category", 150, "l"), ("Tested", 55, "r"), ("High", 50, "r"), ("Medium", 55, "r"), ("Low", 45, "r"),
               ("Info", 45, "r"), ("Total", 45, "r"), ("Per app", 54, "r")], rows)

    # ---- apps
    pdf.h2("App comparison", "Most severe first. Coverage is the share of the 24 MASVS controls with a verdict.")
    order = sorted(apps, key=lambda a: [-model.tally(a.get("findings") or [])[s] for s in LEVELS])
    rows = []
    for a in order:
        f = a.get("findings") or []
        t = model.tally(f)
        cr = model.control_rows(a)
        failed = sum(r["status"] == "fail" for r in cr)
        cov = sum(r["status"] != "untested" for r in cr)
        ok = model.is_tested(a)
        rows.append([(a["name"], INK, "F2"), (a.get("category") or "", INK2, "F1"),
                     *[t[s] if ok else "–" for s in LEVELS], len(f) if ok else "–",
                     failed if ok else "–", f"{round(cov * 100 / len(cr))}%" if ok else "Not tested"])
    pdf.table([("App", 118, "l"), ("Category", 86, "l"), ("High", 36, "r"), ("Med", 36, "r"), ("Low", 34, "r"),
               ("Info", 34, "r"), ("Total", 40, "r"), ("Failed", 40, "r"), ("Coverage", 75, "r")], rows)

    # ---- areas
    pdf.h2("Findings by MASVS area", "All apps together.")
    rows = []
    for g in GROUPS:
        hits = [f for f in findings if f["masvs"] == "MASVS-" + g["key"]]
        t = model.tally(hits)
        rows.append([(g["name"], INK, "F2"), (g["desc"], INK2, "F1"), *[t[s] for s in LEVELS], len(hits)])
    pdf.table([("Area", 80, "l"), ("Covers", 170, "l"), ("High", 50, "r"), ("Medium", 55, "r"), ("Low", 45, "r"),
               ("Info", 44, "r"), ("Total", 55, "r")], rows)

    # ---- evaluation
    pdf.h1("Evaluation: automated scan vs manual testing",
           "Where MobSF and a manual verdict exist for the same control, they are compared. "
           "A false positive is a tool finding that manual testing did not confirm; a miss is a weakness "
           "found manually that the tool did not report.")
    if ev["compared"]:
        pdf.stat_row([
            ("Compared", ev["compared"], "control checks"),
            ("Agreed", ev["agree_fail"] + ev["agree_pass"], f"{ev['agree_fail']} fail, {ev['agree_pass']} pass"),
            ("Precision", _pct(ev["precision"]), f"{ev['false_pos']} false positive{'s' * (ev['false_pos'] != 1)}"),
            ("Recall", _pct(ev["recall"]), f"{ev['missed']} missed by the tool"),
        ])
        if ev["rows"]:
            rows = [[(r["app"], INK, "F2"), r["control"],
                     ("Tool only (possible false positive)", "#b25000", "F1") if r["kind"] == "false_pos"
                     else ("Missed by the tool", "#d70015", "F1")] for r in ev["rows"]]
            pdf.table([("App", 150, "l"), ("Control", 130, "l"), ("Disagreement", 219, "l")], rows)
    else:
        pdf.para("No control has both a MobSF result and a manual verdict yet. Upload a MobSF report and record "
                 "manual checks for the same app to see this comparison.", 9.5, color=INK2, after=10)

    # ---- per app
    for a in order:
        pdf.add_page()
        meta = " · ".join(x for x in [a.get("category"), a.get("package"), a.get("version") and "v" + a["version"]] if x)
        pdf.h1(a["name"], meta or None)
        runs = a.get("runs") or {}
        if not model.is_tested(a):
            pdf.para("Not tested yet.", 10, color=INK2)
            continue
        f = a.get("findings") or []
        t = model.tally(f)
        cr = model.control_rows(a)
        pdf.stat_row([
            ("Findings", len(f), ", ".join(f"{t[s]} {s}" for s in LEVELS if t[s]) or "none"),
            ("Failed controls", sum(r["status"] == "fail" for r in cr), "of 24"),
            ("Passed", sum(r["status"] == "pass" for r in cr), "confirmed by manual testing"),
            ("Sources", " + ".join(k for k, v in (("MobSF", runs.get("tool")), ("Manual", runs.get("manual"))) if v) or "–",
             "static and dynamic analysis"),
        ])
        pdf.h2("MASVS checklist")
        rows = []
        for r in cr:
            label, color = STATUS[r["status"]]
            tool = {"fail": ("Flagged", "#d70015", "F1"), "clear": ("No issue", INK2, "F1"), None: ("–", INK3, "F1")}[r["tool"]]
            if r["tool"] == "clear" and not r["control"]["tool"]:
                tool = ("Out of scope", INK3, "F1")
            manual = {"fail": ("Fail", "#d70015", "F1"), "pass": ("Pass", "#248a3d", "F1"),
                      "na": ("N/A", INK3, "F1"), None: ("–", INK3, "F1")}[r["manual"]]
            result = label + (f" ({r['worst']})" if r["worst"] and r["status"] == "fail" else "")
            rows.append([(r["control"]["id"].replace("MASVS-", ""), INK, "F2"), r["control"]["text"], tool, manual,
                         (result, color, "F2")])
        pdf.table([("Control", 78, "l"), ("Requirement", 228, "l"), ("MobSF", 62, "l"), ("Manual", 46, "l"),
                   ("Result", 85, "l")], rows, size=8)

        if f:
            pdf.h2("Findings and recommended fixes")
            for item in sorted(f, key=lambda x: LEVELS.index(x["severity"])):
                body = wrap(item["title"], pdf.inner - 70, "F2", 10)
                pdf.need(40 + 12 * len(body))
                y = pdf.y - 12
                pdf.badge(pdf.m, y, item["severity"])
                for n, ln in enumerate(body):
                    pdf.text(pdf.m + 62, y - n * 13, ln, 10, "F2")
                pdf.y = y - 13 * (len(body) - 1) - 6
                src = "MobSF (static)" if item.get("origin") == "tool" else item.get("source") or "Manual"
                pdf.para(f"{item['control']} · {src}", 8, color=INK3, x=pdf.m + 62, after=2)
                if item.get("evidence"):
                    pdf.para(item["evidence"], 8.5, color=INK2, x=pdf.m + 62, after=2)
                pdf.para("Fix: " + item["fix"], 8.5, color=INK, x=pdf.m + 62, after=10)

    # ---- method
    pdf.add_page()
    pdf.h1("Method and ethics")
    for title, text in [
        ("Standard", f"OWASP Mobile Application Security Verification Standard (MASVS) v{VERSION}: 24 controls in 8 groups. "
                     "Each finding is mapped to one control. Severity follows High, Medium, Low and Info."),
        ("Static analysis", "APKs were scanned with MobSF (with JADX and Apktool for manual review of decompiled code). "
                            "The MobSF JSON report was converted by this toolkit, which maps each rule to a MASVS control."),
        ("Dynamic analysis", "Behaviour at runtime (sessions, storage, traffic, root and tamper checks) was tested by hand "
                             "with Frida and an intercepting proxy (mitmproxy or Burp Suite) on a test device."),
        ("Evaluation", "Tool results are compared with manual verdicts per control to estimate false positives (tool only) "
                       "and missed issues (manual only). Coverage is the share of controls with a verdict."),
        ("Ethics", "Only publicly available apps were analysed, using the researcher's own accounts and devices. No other "
                   "users' data was accessed, no live service was attacked, and issues should be disclosed to the "
                   "vendors privately before any publication."),
    ]:
        pdf.text(pdf.m, pdf.y - 11, title, 10.5, "F2")
        pdf.y -= 15
        pdf.para(text, 9.5, color=INK2, after=10)
    return pdf.output()

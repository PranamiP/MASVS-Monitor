"""Turn a MobSF report or a manual findings file into MASVS-mapped findings.

Input (any of):
  * a MobSF Android JSON report (static analysis)
  * a list of manual findings, or {"findings": [...], "checks": {...}}
  * an assessment file this tool wrote earlier ({"format": "masvs-assessment", ...})
  * Apktool / JADX output or an APK's manifest ({"format": "masvs-artifacts", "files": [...]}, see artifacts.py)

Output: {"format": "masvs-assessment", "origin": "tool" | "manual", "source", "app",
         "findings": [...], "checks": {...}, "summary": {...}}
"""
import hashlib
import html
import re

from . import artifacts
from .standard import BY_ID, CONTROLS, LEVELS, V1_CONTROL, VERSION, classify, group_of, parse_group

STATUSES = ("pass", "fail", "na")
_SEVERITY = {
    "critical": "High", "high": "High", "error": "High",
    "warning": "Medium", "medium": "Medium", "moderate": "Medium",
    "low": "Low", "hotspot": "Low",
    "info": "Info", "informational": "Info", "note": "Info",
}
_SKIP = {"secure", "good", "pass", "passed", "none"}
_TAG = re.compile(r"<[^>]+>")


def clean(value, limit=600):
    text = html.unescape(_TAG.sub(" ", str(value or "")))
    text = re.sub(r"\s+", " ", text).strip()
    return text[:limit].rstrip() + ("…" if len(text) > limit else "")


def first_sentence(text, limit=140):
    text = clean(text, 2000)
    cut = re.split(r"(?<=[.!?])\s", text, maxsplit=1)[0]
    return cut if len(cut) <= limit else cut[: limit - 1].rstrip() + "…"


def severity(value):
    key = str(value or "").strip().lower()
    if key in _SKIP:
        return None
    return _SEVERITY.get(key) or next((s for s in LEVELS if s.lower() == key), None)


def make(title, sev, control, source, origin, evidence="", fix=""):
    return {
        "id": hashlib.sha1(f"{origin}|{control}|{title}".encode()).hexdigest()[:12],
        "title": title,
        "severity": sev,
        "control": control,
        "masvs": "MASVS-" + group_of(control),
        "source": source,
        "origin": origin,
        "fix": fix or BY_ID[control]["fix"],
        "evidence": evidence,
    }


def dedupe(findings):
    seen, out = {}, []
    for f in findings:
        if f["id"] in seen:
            kept = seen[f["id"]]
            if LEVELS.index(f["severity"]) < LEVELS.index(kept["severity"]):
                kept["severity"] = f["severity"]
            continue
        seen[f["id"]] = f
        out.append(f)
    return out


# ---------------------------------------------------------------- MobSF

def is_mobsf(data):
    return isinstance(data, dict) and any(k in data for k in ("manifest_analysis", "code_analysis", "network_security"))


def _items(section, *keys):
    """MobSF changed its JSON shape between versions; accept a list or a dict holding one."""
    if isinstance(section, list):
        return section
    if isinstance(section, dict):
        for key in keys:
            if isinstance(section.get(key), list):
                return section[key]
    return []


def from_mobsf(report):
    out = []
    add = lambda *a, **k: out.append(make(*a, source="MobSF", origin="tool", **k))

    # Manifest: exported components, backups, debuggable, cleartext, min SDK...
    for item in _items(report.get("manifest_analysis"), "manifest_findings"):
        sev = severity(item.get("severity") or item.get("stat"))
        if not sev:
            continue
        title = first_sentence(item.get("title") or item.get("rule") or "Manifest issue")
        desc = clean(item.get("description") or item.get("desc"))
        comps = item.get("component") or []
        evidence = desc + (" Components: " + ", ".join(map(str, comps[:6])) if comps else "")
        add(title, sev, classify(f"{title} {desc} {item.get('rule', '')}", fallback="MASVS-PLATFORM-1"), evidence=evidence)

    # Code: each rule carries a MASVS v1 id (MSTG-...) that fixes the group.
    code = report.get("code_analysis") or {}
    rules = code.get("findings", code) if isinstance(code, dict) else {}
    for key, item in (rules.items() if isinstance(rules, dict) else []):
        if not isinstance(item, dict):
            continue
        meta = item.get("metadata") or {}
        sev = severity(meta.get("severity") or item.get("level"))
        if not sev:
            continue
        desc = meta.get("description") or key
        group = parse_group(meta.get("masvs"))
        files = item.get("files") or {}
        where = ", ".join(f"{path} ({lines})" if lines else str(path) for path, lines in list(files.items())[:5]) \
            if isinstance(files, dict) else ""
        extra = f" Files: {where}" + (f" and {len(files) - 5} more." if len(files) > 5 else ".") if where else ""
        cwe = f" {meta['cwe']}." if meta.get("cwe") else ""
        control = V1_CONTROL.get(str(meta.get("masvs") or "").upper()) or classify(f"{key} {desc}", group, "MASVS-CODE-4")
        add(first_sentence(desc), sev, control, evidence=clean(desc) + cwe + extra)

    # Network security config.
    for item in _items(report.get("network_security"), "network_findings"):
        sev = severity(item.get("severity"))
        if not sev:
            continue
        desc = clean(item.get("description"))
        scope = item.get("scope") or []
        add(first_sentence(desc), sev, classify(desc, "NETWORK"),
            evidence=desc + (" Scope: " + ", ".join(map(str, scope[:6])) if scope else ""))

    # Signing certificate.
    for item in _items(report.get("certificate_analysis"), "certificate_findings"):
        if isinstance(item, (list, tuple)) and len(item) >= 2:
            sev, desc, title = severity(item[0]), clean(item[1]), clean(item[2] if len(item) > 2 else item[1])
        elif isinstance(item, dict):
            sev, desc, title = severity(item.get("severity")), clean(item.get("description")), clean(item.get("title"))
        else:
            continue
        if sev and sev != "Info":  # info lines here are facts ("Signed Application"), not weaknesses
            add(first_sentence(title or desc), sev, classify(f"{title} {desc}", "RESILIENCE"), evidence=desc)

    # Dangerous permissions, trackers and secrets are summarised as one finding each.
    perms = report.get("permissions") or {}
    danger = sorted(p for p, v in perms.items() if isinstance(v, dict) and str(v.get("status")).lower() == "dangerous") \
        if isinstance(perms, dict) else []
    if danger:
        short = [p.rsplit(".", 1)[-1] for p in danger]
        add(f"Requests {len(danger)} dangerous permission{'s' * (len(danger) != 1)}", "Low" if len(danger) < 6 else "Medium",
            "MASVS-PRIVACY-1", evidence="Permissions: " + ", ".join(short) + ".")

    trackers = report.get("trackers") or {}
    found = trackers.get("trackers") if isinstance(trackers, dict) else None
    if found:
        names = [t.get("name", "") if isinstance(t, dict) else str(t) for t in found]
        add(f"Includes {len(names)} third-party tracker{'s' * (len(names) != 1)}", "Low", "MASVS-PRIVACY-2",
            evidence="Trackers: " + ", ".join(n for n in names if n)[:500] + ".")

    secrets = report.get("secrets") or []
    if isinstance(secrets, list) and secrets:
        add(f"Possible hard-coded secrets ({len(secrets)})", "Medium", "MASVS-CRYPTO-2",
            evidence="Strings that look like keys or credentials were found in the APK. Review each one; values are not stored here.")

    app = {
        "name": clean(report.get("app_name"), 80),
        "package": clean(report.get("package_name"), 120),
        "version": clean(report.get("version_name"), 40),
        "min_sdk": clean(report.get("min_sdk"), 8),
        "target_sdk": clean(report.get("target_sdk"), 8),
    }
    return dedupe(out), app


# ---------------------------------------------------------------- manual

def from_manual(items, origin="manual"):
    if not isinstance(items, list):
        raise ValueError("Findings must be a list.")
    out = []
    for n, item in enumerate(items, 1):
        if not isinstance(item, dict):
            raise ValueError(f"Finding {n} is not an object.")
        title = clean(item.get("title"), 160)
        if not title:
            raise ValueError(f"Finding {n} has no title.")
        sev = severity(item.get("severity"))
        if not sev:
            raise ValueError(f"Finding {n} ({title}): severity must be High, Medium, Low or Info.")
        control = str(item.get("control") or "").upper()
        if control not in BY_ID:
            group = parse_group(item.get("group") or item.get("masvs") or item.get("control"))
            text = f"{title} {item.get('description', '')} {item.get('evidence', '')}"
            control = classify(text, group)
            if not control:
                raise ValueError(f"Finding {n} ({title}): add a MASVS group (e.g. STORAGE) or control (e.g. MASVS-STORAGE-1).")
        source = clean(item.get("source"), 40) or ("MobSF" if origin == "tool" else "Manual")
        out.append(make(title, sev, control, source, origin,
                        evidence=clean(item.get("evidence") or item.get("description"), 900),
                        fix=clean(item.get("fix"), 600)))
    return dedupe(out)


def checks_from(raw):
    if not raw:
        return {}
    if not isinstance(raw, dict):
        raise ValueError("checks must be an object keyed by control, e.g. {\"MASVS-AUTH-1\": \"fail\"}.")
    out = {}
    for cid, value in raw.items():
        cid = str(cid).upper()
        status = (value.get("status") if isinstance(value, dict) else value) or ""
        status = str(status).lower()
        if cid not in BY_ID:
            raise ValueError(f"Unknown control {cid}.")
        if status not in STATUSES:
            raise ValueError(f"{cid}: status must be pass, fail or na.")
        note = clean(value.get("note"), 300) if isinstance(value, dict) else ""
        out[cid] = {"status": status, "note": note}
    return out


# ---------------------------------------------------------------- entry point

def summarise(findings, checks):
    return {
        "findings": len(findings),
        "by_severity": {s: sum(f["severity"] == s for f in findings) for s in LEVELS},
        "controls_flagged": sorted({f["control"] for f in findings}),
        "controls_checked": len(checks),
    }


def assess(data):
    if data is None:
        raise ValueError("Send a JSON body.")
    app, checks, notes, sources = {}, {}, [], []
    if isinstance(data, dict) and data.get("format") == "masvs-assessment":
        origin = "tool" if data.get("origin") == "tool" else "manual"
        findings = from_manual(data.get("findings") or [], origin)
        checks = checks_from(data.get("checks"))
        app = {k: clean(v, 120) for k, v in (data.get("app") or {}).items() if isinstance(v, (str, int))}
        sources = [clean(s, 40) for s in data.get("sources") or [] if isinstance(s, str)]
    elif isinstance(data, dict) and data.get("format") == "masvs-artifacts":
        # Apktool / JADX output, or the manifest from an APK, collected by the upload page or tool/scan.py.
        files = data.get("files")
        if not isinstance(files, list) or not all(isinstance(f, dict) for f in files):
            raise ValueError("files must be a list of {path, text} objects.")
        if data.get("partial"):  # one batch of a large JADX upload: hand the scan state back
            return {"format": "masvs-partial", "carry": artifacts.analyse(files, data.get("carry"), partial=True)}
        origin = "tool"
        raw, app, sources, notes, _ = artifacts.analyse(files, data.get("carry"))
        findings = dedupe([make(f["title"], f["severity"], f["control"], f["source"], origin, f["evidence"], f["fix"]) for f in raw])
    elif is_mobsf(data):
        origin = "tool"
        findings, app = from_mobsf(data)
        sources = ["MobSF"]
    elif isinstance(data, list) or (isinstance(data, dict) and isinstance(data.get("findings"), list)):
        origin = "manual"
        findings = from_manual(data if isinstance(data, list) else data["findings"])
        checks = checks_from(data.get("checks") if isinstance(data, dict) else None)
    else:
        raise ValueError("Not recognised. Upload a MobSF JSON report, Apktool or JADX output, an APK, "
                         "a list of manual findings, or a file made by tool/scan.py.")
    if origin == "tool":
        sources = sorted(set(sources) | {f["source"] for f in findings})
    return {
        "format": "masvs-assessment",
        "masvs": VERSION,
        "origin": origin,
        "source": ", ".join(sources) if origin == "tool" else "Manual testing",
        "sources": sources,
        "app": app,
        "findings": findings,
        "checks": checks,
        "notes": notes,
        "summary": summarise(findings, checks),
    }


def combine(results):
    """Merge several tool assessments (e.g. MobSF + Apktool + JADX) into one file to upload."""
    results = [r for r in results if r]
    findings = dedupe([f for r in results for f in r["findings"]])
    sources = sorted({s for r in results for s in r.get("sources", [])})
    app = {}
    for r in results:
        app.update({k: v for k, v in (r.get("app") or {}).items() if v})
    return {**results[0], "source": ", ".join(sources), "sources": sources, "app": app, "findings": findings,
            "notes": [n for r in results for n in r.get("notes", [])], "summary": summarise(findings, {})}


__all__ = ["assess", "combine", "CONTROLS"]

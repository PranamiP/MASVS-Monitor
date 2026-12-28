"""Derived view of the store: control status per app, coverage and tool-vs-manual evaluation.

app/lib/apps.js applies the same rules for the dashboard; keep the two in step.
"""
from .standard import BY_ID, CONTROLS, LEVELS

CATEGORIES = ["Mobile banking", "Digital wallet", "QR payments"]


def control_rows(app):
    runs = app.get("runs") or {}
    checks = app.get("checks") or {}
    findings = app.get("findings") or []
    rows = []
    for c in CONTROLS:
        hits = [f for f in findings if f["control"] == c["id"]]
        tool_hits = [f for f in hits if f.get("origin") == "tool"]
        manual = (checks.get(c["id"]) or {}).get("status")
        if not manual and any(f.get("origin") != "tool" for f in hits):
            manual = "fail"
        tool = ("fail" if tool_hits else "clear") if runs.get("tool") else None
        status = manual or ("fail" if hits else "untested")
        worst = next((s for s in LEVELS if any(f["severity"] == s for f in hits)), None)
        rows.append({"control": c, "tool": tool, "manual": manual, "status": status, "hits": hits, "worst": worst,
                     "note": (checks.get(c["id"]) or {}).get("note", "")})
    return rows


def is_tested(app):
    runs = app.get("runs") or {}
    return bool(runs.get("tool") or runs.get("manual") or app.get("findings") or app.get("checks"))


def evaluate(apps):
    """Compare MobSF with manual verdicts on controls both looked at."""
    e = {"agree_fail": 0, "agree_pass": 0, "false_pos": 0, "missed": 0, "rows": []}
    for app in apps:
        for r in control_rows(app):
            if not r["tool"] or r["manual"] not in ("pass", "fail"):
                continue
            if not r["control"]["tool"] and r["tool"] == "clear":
                continue  # outside what static analysis can see; not a miss
            if r["tool"] == "fail" and r["manual"] == "fail":
                kind = "agree_fail"
            elif r["tool"] == "clear" and r["manual"] == "pass":
                kind = "agree_pass"
            elif r["tool"] == "fail":
                kind = "false_pos"
            else:
                kind = "missed"
            e[kind] += 1
            if kind in ("false_pos", "missed"):
                e["rows"].append({"app": app["name"], "control": r["control"]["id"], "kind": kind})
    tp, fp, fn = e["agree_fail"], e["false_pos"], e["missed"]
    e["compared"] = tp + fp + fn + e["agree_pass"]
    e["precision"] = tp / (tp + fp) if tp + fp else None
    e["recall"] = tp / (tp + fn) if tp + fn else None
    return e


def coverage(apps):
    total = len(CONTROLS) * len(apps)
    done = sum(r["status"] != "untested" for a in apps for r in control_rows(a))
    return done, total


def tally(findings):
    return {s: sum(f["severity"] == s for f in findings) for s in LEVELS}


__all__ = ["BY_ID", "CATEGORIES", "control_rows", "coverage", "evaluate", "is_tested", "tally"]

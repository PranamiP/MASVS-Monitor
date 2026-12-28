"""Static checks on Apktool and JADX output (and the manifest inside an APK).

Input is a list of files, each {"path": ..., "text": ...} or, for a binary manifest,
{"path": ..., "b64": ...}:

  * AndroidManifest.xml            Apktool output (text) or straight from an APK (binary)
  * apktool.yml                    Apktool's SDK and version info
  * res/xml/*.xml                  a <network-security-config> is checked; other XML is ignored
  * *.java, *.kt                   JADX output; third-party libraries (libraries.json) are skipped

Evidence holds file names and line numbers only, never the matched text, so no secret
values end up in the dashboard.
"""
import base64
import json
import os
import re
import xml.etree.ElementTree as ET

from . import axml
from .standard import BY_ID, LEVELS

A = "{%s}" % axml.ANDROID_NS
LIBRARY_PREFIXES = tuple(json.load(open(os.path.join(os.path.dirname(__file__), "libraries.json"), encoding="utf-8"))["prefixes"])

DANGEROUS = {
    "READ_CALENDAR", "WRITE_CALENDAR", "CAMERA", "READ_CONTACTS", "WRITE_CONTACTS", "GET_ACCOUNTS",
    "ACCESS_FINE_LOCATION", "ACCESS_COARSE_LOCATION", "ACCESS_BACKGROUND_LOCATION", "RECORD_AUDIO",
    "READ_PHONE_STATE", "READ_PHONE_NUMBERS", "CALL_PHONE", "READ_CALL_LOG", "WRITE_CALL_LOG", "ADD_VOICEMAIL",
    "USE_SIP", "PROCESS_OUTGOING_CALLS", "BODY_SENSORS", "SEND_SMS", "RECEIVE_SMS", "READ_SMS",
    "RECEIVE_WAP_PUSH", "RECEIVE_MMS", "READ_EXTERNAL_STORAGE", "WRITE_EXTERNAL_STORAGE",
    "READ_MEDIA_IMAGES", "READ_MEDIA_VIDEO", "READ_MEDIA_AUDIO", "ACTIVITY_RECOGNITION", "POST_NOTIFICATIONS",
    "BLUETOOTH_SCAN", "BLUETOOTH_CONNECT", "NEARBY_WIFI_DEVICES", "MANAGE_EXTERNAL_STORAGE",
    "SYSTEM_ALERT_WINDOW", "QUERY_ALL_PACKAGES", "REQUEST_INSTALL_PACKAGES",
}


def norm(path):
    return str(path).replace("\\", "/")


def is_library(path):
    """'out/sources/com/google/x/A.java' -> True. Works with or without JADX's sources/ folder."""
    p = norm(path)
    p = p.split("/sources/", 1)[1] if "/sources/" in p else (p[8:] if p.startswith("sources/") else p)
    return p.startswith(LIBRARY_PREFIXES)


class Collector:
    def __init__(self):
        self.findings = []

    def add(self, source, control, severity, title, evidence, fix=""):
        assert control in BY_ID and severity in LEVELS
        self.findings.append({"title": title, "severity": severity, "control": control,
                              "source": source, "evidence": evidence[:900], "fix": fix})


# ---------------------------------------------------------------- manifest (Apktool / APK)

def _a(el, name, default=None):
    return el.get(A + name, el.get(name, default))


def _sdk(value):
    try:
        return int(str(value).strip("'\" "))
    except (TypeError, ValueError):
        return None


def scan_manifest(root, out, source, sdk=None):
    """root: the <manifest> element. sdk: {'min': int, 'target': int} from apktool.yml when known."""
    sdk = dict(sdk or {})
    app = root.find("application")
    if app is None:
        app = ET.Element("application")
    uses = root.find("uses-sdk")
    if uses is not None:
        sdk.setdefault("min", _sdk(_a(uses, "minSdkVersion")))
        sdk.setdefault("target", _sdk(_a(uses, "targetSdkVersion")))
    target = sdk.get("target")
    info = {"package": root.get("package", ""), "version": _a(root, "versionName", "") or "",
            "min_sdk": sdk.get("min"), "target_sdk": target}
    if str(info["version"]).startswith("@"):
        info["version"] = ""
    label = str(_a(app, "label", "") or "")
    if label and not label.startswith("@"):  # a resource reference can't be resolved without resources.arsc
        info["name"] = label[:80]

    if _a(app, "debuggable") == "true":
        out.add(source, "MASVS-RESILIENCE-4", "High", "App is debuggable",
                "android:debuggable=\"true\" on <application>. Anyone with the APK can attach a debugger.")
    if _a(app, "testOnly") == "true":
        out.add(source, "MASVS-CODE-4", "Low", "Built as a test-only APK", "android:testOnly=\"true\" on <application>.")

    backup = _a(app, "allowBackup")
    if backup == "true" or (backup is None and (target or 0) < 31):
        has_rules = _a(app, "fullBackupContent") or _a(app, "dataExtractionRules")
        out.add(source, "MASVS-STORAGE-2", "Low" if has_rules else "Medium", "App data can be backed up",
                ("android:allowBackup=\"true\"" if backup == "true" else "android:allowBackup is not set, so it defaults to true")
                + (" (backup rules are set; check they exclude tokens and keys)." if has_rules
                   else ". adb backup or cloud backup can copy the app's private files."))

    cleartext = _a(app, "usesCleartextTraffic")
    nsc = _a(app, "networkSecurityConfig")
    if cleartext == "true":
        out.add(source, "MASVS-NETWORK-1", "High", "Cleartext HTTP traffic allowed",
                "android:usesCleartextTraffic=\"true\" on <application>.")
    elif cleartext is None and not nsc and target is not None and target < 28:
        out.add(source, "MASVS-NETWORK-1", "Medium", "Cleartext HTTP traffic allowed by default",
                f"targetSdkVersion {target} is below 28 and no network security config is set, so HTTP is allowed.")

    if sdk.get("min") is not None and sdk["min"] < 24:
        out.add(source, "MASVS-CODE-1", "Medium" if sdk["min"] < 21 else "Low", "Supports old, unpatched Android versions",
                f"minSdkVersion {sdk['min']}. Android versions below 7.0 (API 24) no longer get security updates.")

    # Exported components with no permission guarding them.
    exposed = {}
    for tag in ("activity", "activity-alias", "service", "receiver", "provider"):
        for el in app.iter(tag):
            name = _a(el, "name", "?")
            filters = el.findall("intent-filter")
            exported = _a(el, "exported")
            is_exported = exported == "true" or (exported is None and filters and tag != "provider") \
                or (exported is None and tag == "provider" and (target or 0) < 17)
            if not is_exported or _a(el, "permission"):
                continue
            launcher = any(c.get(A + "name") == "android.intent.category.LAUNCHER" for f in filters for c in f.iter("category"))
            if launcher:
                continue
            exposed.setdefault(tag, []).append(name.rsplit(".", 1)[-1] if name.startswith(info["package"]) else name)
    severities = {"provider": "High", "service": "Medium", "receiver": "Medium", "activity": "Low", "activity-alias": "Low"}
    for tag, names in exposed.items():
        kind = {"activity": "activities", "activity-alias": "activity aliases"}.get(tag, tag + "s")
        out.add(source, "MASVS-PLATFORM-1", severities[tag], f"Exported {kind} without a permission",
                f"{len(names)} exported: " + ", ".join(names[:8]) + (" and more." if len(names) > 8 else ".")
                + " Other apps can start or call these. Check each one validates its input.")

    granted = [_a(p, "name", "?") for p in app.iter("provider") if _a(p, "grantUriPermissions") == "true"]
    if granted:
        out.add(source, "MASVS-PLATFORM-1", "Low", "Content provider grants URI permissions",
                "grantUriPermissions=\"true\" on: " + ", ".join(granted[:5]) + ".")

    schemes = sorted({_a(d, "scheme") for f in app.iter("intent-filter") for d in f.iter("data")
                      if _a(d, "scheme") and _a(d, "scheme") not in ("http", "https", "content", "file")})
    if schemes:
        out.add(source, "MASVS-PLATFORM-1", "Low", "Custom URL schemes (deep links)",
                "Schemes: " + ", ".join(schemes[:8]) + ". Any app can register the same scheme; never pass tokens or "
                "payment data through these links, and validate every parameter.")

    perms = sorted({_a(p, "name", "").rsplit(".", 1)[-1] for p in root.iter("uses-permission")} & DANGEROUS)
    if perms:
        out.add(source, "MASVS-PRIVACY-1", "Medium" if len(perms) >= 6 else "Low",
                "Requests dangerous permissions",
                f"{len(perms)} dangerous permission{'s' * (len(perms) != 1)}: " + ", ".join(perms) + ".")
    return info, bool(nsc)


def scan_network_config(root, out, source):
    """root: a <network-security-config> element. Returns True if it pins certificates."""
    def where(el):
        doms = [d.text.strip() for d in el.findall("domain") if d.text]
        return "for " + ", ".join(doms[:5]) if doms else "for all domains"

    for el in [root.find("base-config"), *root.iter("domain-config")]:
        if el is None:
            continue
        if el.get("cleartextTrafficPermitted") == "true":
            out.add(source, "MASVS-NETWORK-1", "High" if el.tag == "base-config" else "Medium",
                    "Network security config allows cleartext HTTP",
                    f"cleartextTrafficPermitted=\"true\" {where(el)} ({el.tag}).")
        for cert in el.iter("certificates"):
            if cert.get("src") == "user":
                out.add(source, "MASVS-NETWORK-1", "Medium", "Trusts user-installed CA certificates",
                        f"<certificates src=\"user\"/> in {el.tag} {where(el)}. A CA the user (or malware) installs can read the traffic.")
    return root.find(".//pin-set") is not None


# ---------------------------------------------------------------- JADX sources

# (key, control, severity, title, regex, fix). Matched per line unless the pattern starts with (?s).
SOURCE_RULES = [
    ("ecb", "MASVS-CRYPTO-1", "High", "Encryption uses ECB mode",
     r'Cipher\.getInstance\(\s*"(?:AES|DES|DESede|Blowfish)(?:/ECB/[^"]*)?"\s*[,)]',
     "Use AES/GCM/NoPadding with a random 12-byte IV per message."),
    ("weak-cipher", "MASVS-CRYPTO-1", "High", "Weak cipher (DES, 3DES, RC4 or Blowfish)",
     r'Cipher\.getInstance\(\s*"(?:DES|DESede|RC4|ARCFOUR|Blowfish)\b', ""),
    ("weak-hash", "MASVS-CRYPTO-1", "Medium", "Weak hash (MD5 or SHA-1)",
     r'MessageDigest\.getInstance\(\s*"(?:MD5|MD4|SHA-?1)"', "Use SHA-256 or better; for passwords use a slow KDF."),
    ("static-iv", "MASVS-CRYPTO-1", "Medium", "Fixed initialisation vector",
     r'new IvParameterSpec\(\s*(?:new byte\[\]\s*\{|"[^"]*"\.getBytes)', "Generate a new random IV for every encryption."),
    ("seeded-random", "MASVS-CRYPTO-1", "Medium", "SecureRandom with a fixed seed",
     r'new SecureRandom\(\s*[^)\s]|\bSecureRandom\b.*\.setSeed\(', "Do not seed SecureRandom yourself."),
    ("hardcoded-key", "MASVS-CRYPTO-2", "High", "Hard-coded encryption key",
     r'new SecretKeySpec\(\s*(?:"[^"]*"|new byte\[\]\s*\{)', "Generate keys in the Android Keystore; never ship them in the APK."),
    ("hardcoded-secret", "MASVS-CRYPTO-2", "Medium", "Hard-coded credential or API secret",
     r'(?i)\b\w*(?:secret|passw(?:or)?d|api_?key|private_?key|client_?secret|auth_?token)\w*\s*=\s*"[^"\s]{8,}"',
     "Move secrets to the server; anything in the APK can be extracted."),
    ("cloud-key", "MASVS-CRYPTO-2", "Medium", "Cloud API key in code",
     r'"(?:AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_\-]{35}|sk_live_[0-9A-Za-z]{16,}|xox[bpoa]-[0-9A-Za-z-]{10,})"',
     "Restrict the key to this app's package and signature, or move the call to the server."),
    ("trust-all", "MASVS-NETWORK-1", "High", "TLS certificate checks disabled",
     r'(?s)void\s+checkServerTrusted\s*\([^)]*\)\s*(?:throws\s+[\w.,\s]+)?\{\s*\}',
     "Remove the custom TrustManager; use the platform default."),
    ("hostname", "MASVS-NETWORK-1", "High", "Hostname verification disabled",
     r'(?s)boolean\s+verify\s*\(\s*String\s+\w+\s*,\s*SSLSession\s+\w+\s*\)\s*\{\s*return\s+true;|ALLOW_ALL_HOSTNAME_VERIFIER|NoopHostnameVerifier',
     "Use the default HostnameVerifier."),
    ("webview-ssl", "MASVS-NETWORK-1", "High", "WebView ignores TLS errors",
     r'(?s)onReceivedSslError\s*\([^)]*\)\s*\{[^}]{0,300}?\.proceed\(\)', "Call handler.cancel() on SSL errors."),
    ("http-url", "MASVS-NETWORK-1", "Low", "Cleartext http:// URL in code",
     r'"http://(?!localhost|127\.0\.0\.1|10\.0\.2\.2|schemas\.|www\.w3\.org|ns\.adobe\.com|xml\.org|java\.sun\.com|xmlpull\.org|purl\.org|www\.apache\.org)[^"\s]{4,}"',
     "Use https:// for every endpoint."),
    ("js-interface", "MASVS-PLATFORM-2", "Medium", "WebView exposes a JavaScript interface",
     r'\.addJavascriptInterface\(', "Load only your own HTTPS content in WebViews with a JavaScript interface."),
    ("webview-file", "MASVS-PLATFORM-2", "Medium", "WebView allows file access",
     r'\.setAllow(?:FileAccess|UniversalAccessFromFileURLs|FileAccessFromFileURLs|ContentAccess)\(\s*true', ""),
    ("webview-js", "MASVS-PLATFORM-2", "Low", "WebView has JavaScript enabled",
     r'\.setJavaScriptEnabled\(\s*true', "Enable JavaScript only for trusted, HTTPS-only content."),
    ("webview-debug", "MASVS-RESILIENCE-4", "Medium", "WebView debugging enabled",
     r'setWebContentsDebuggingEnabled\(\s*true', "Enable WebView debugging only in debug builds."),
    ("world-mode", "MASVS-STORAGE-1", "High", "Files created world-readable or world-writable",
     r'MODE_WORLD_(?:READABLE|WRITEABLE)', "Use MODE_PRIVATE."),
    ("external-storage", "MASVS-STORAGE-1", "Low", "Writes to external storage",
     r'getExternalStorageDirectory\(|getExternalStoragePublicDirectory\(|getExternalFilesDir\(',
     "Keep sensitive files in internal storage (getFilesDir)."),
    ("prefs-secret", "MASVS-STORAGE-1", "Medium", "Sensitive value saved in SharedPreferences",
     r'(?i)\.put(?:String|Int|Long)\(\s*"[^"]*(?:password|passwd|token|session|secret|\bpin\b|cvv|card)[^"]*"',
     "Use EncryptedSharedPreferences or the Keystore for tokens and secrets."),
    ("log-secret", "MASVS-STORAGE-2", "Medium", "Sensitive data may be written to the log",
     r'(?i)\bLog\.[vdiwe]\([^;]*(?:password|token|session|secret|\bpin\b|otp|cvv|card ?number)',
     "Remove logs of sensitive values; strip Log calls from release builds with R8."),
    ("log", "MASVS-STORAGE-2", "Low", "Debug logging in release code",
     r'\bLog\.[vd]\(', "Strip verbose and debug logging from release builds."),
    ("sql-concat", "MASVS-CODE-4", "Medium", "SQL built by string concatenation",
     r'\.(?:rawQuery|execSQL)\(\s*"[^"]*"\s*\+', "Use parameterised queries (selectionArgs or ? placeholders)."),
    ("dynamic-code", "MASVS-CODE-4", "Low", "Loads code at runtime",
     r'new (?:DexClassLoader|PathClassLoader|InMemoryDexClassLoader)\(', "Load code only from the APK; verify anything downloaded."),
    ("mutable-pending", "MASVS-PLATFORM-1", "Low", "PendingIntent without FLAG_IMMUTABLE",
     r'PendingIntent\.get(?:Activity|Broadcast|Service)\([^;]*,\s*0\s*\)', "Pass FLAG_IMMUTABLE unless the intent must be mutable."),
    ("biometric-no-crypto", "MASVS-AUTH-2", "Medium", "Biometric prompt not tied to a key",
     r'\.authenticate\(\s*[\w.]*(?:[Pp]romptInfo|[Ii]nfo)\w*\s*\)',
     "Pass a CryptoObject backed by a Keystore key that requires user authentication."),
    ("clipboard", "MASVS-PLATFORM-3", "Info", "Copies data to the clipboard",
     r'\.setPrimaryClip\(', "Do not copy account numbers, OTPs or tokens to the clipboard."),
]
SOURCE_RULES = [(k, c, s, t, re.compile(rx, re.M), fix, rx.startswith("(?s)")) for k, c, s, t, rx, fix in SOURCE_RULES]

# Things whose absence is a finding. Checked over all the app's own code together.
SIGNALS = {
    "pinning": re.compile(r"CertificatePinner|TrustKit|PinningTrustManager|\"sha256/[A-Za-z0-9+/=]{20,}"),
    "flag_secure": re.compile(r"FLAG_SECURE"),
    "root": re.compile(r"(?i)rootbeer|isRooted|/system/xbin/su|/system/bin/su|Superuser\.apk|test-keys|magisk|"
                       r"SafetyNet|IntegrityManager|PlayIntegrity|isDeviceRooted"),
    "debugger": re.compile(r"Debug\.isDebuggerConnected|TracerPid|waitingForDebugger"),
    "tamper": re.compile(r"GET_SIGNATURES|GET_SIGNING_CERTIFICATES|signingInfo|getInstallerPackageName|getInstallSourceInfo"),
}


def load_state(carry):
    """Scan state handed back by an earlier batch (the upload page sends big JADX output in parts)."""
    if not carry:
        return {}, set(), 0, 0
    if not isinstance(carry, dict):
        raise ValueError("carry must be an object.")
    keys = {r[0] for r in SOURCE_RULES}
    hits = {}
    for key, places in (carry.get("hits") or {}).items():
        if key in keys and isinstance(places, list):
            hits[key] = [str(p)[:300] for p in places[:400]]
    signals = {s for s in carry.get("signals") or [] if s in SIGNALS}
    num = lambda v: v if isinstance(v, int) and 0 <= v < 10_000_000 else 0
    return hits, signals, num(carry.get("count")), num(carry.get("short"))


def scan_sources(files, out, source="JADX", carry=None, emit=True):
    """files: iterable of (path, text) for the app's own JADX output.
    Returns the scan state {hits, signals, count, short}; adds findings to out when emit is true."""
    hits, signals, count, short = load_state(carry)
    for path, text in files:
        count += 1
        stem = os.path.splitext(os.path.basename(path))[0]
        short += len(stem) <= 2
        rel = norm(path).split("/sources/", 1)[-1]
        for key, rx in SIGNALS.items():
            if key not in signals and rx.search(text):
                signals.add(key)
        for key, control, sev, title, rx, fix, multi in SOURCE_RULES:
            for m in rx.finditer(text):
                line = text.count("\n", 0, m.start()) + 1
                h = hits.setdefault(key, [])
                if len(h) < 400:
                    h.append(f"{rel}:{line}")
    state = {"hits": hits, "signals": sorted(signals), "count": count, "short": short}
    if not emit:
        return state
    by_key = {r[0]: r for r in SOURCE_RULES}
    for key, places in hits.items():
        _, control, sev, title, _, fix, _ = by_key[key]
        if key == "log" and "log-secret" in hits:
            continue
        files_hit = len({p.rsplit(":", 1)[0] for p in places})
        out.add(source, control, sev, title,
                f"{len(places)}{'+' if len(places) >= 400 else ''} place{'s' * (len(places) != 1)} in {files_hit} file{'s' * (files_hit != 1)}: "
                + ", ".join(places[:6]) + (" …" if len(places) > 6 else "."), fix)
    return state


# ---------------------------------------------------------------- entry point

def wanted(path):
    """True for the files analyse() reads. The upload page applies the same test in the browser."""
    p = norm(path)
    name = p.rsplit("/", 1)[-1]
    if name in ("AndroidManifest.xml", "apktool.yml"):
        return True
    if name.endswith(".xml"):
        return "/res/xml/" in "/" + p or name.startswith("network_security")
    return name.endswith((".java", ".kt")) and not is_library(p)


def files_from_dir(folder):
    """Read an Apktool or JADX output folder (for tool/scan.py)."""
    for base, dirs, names in os.walk(folder):
        dirs[:] = [d for d in dirs if d not in ("original", "build", "smali", "unknown") and not d.startswith(("smali_", "."))]
        for name in names:
            full = os.path.join(base, name)
            rel = norm(os.path.relpath(full, folder))
            if wanted(rel):
                with open(full, "rb") as fh:
                    data = fh.read()
                if name == "AndroidManifest.xml" and axml.is_binary_xml(data):
                    yield {"path": rel, "b64": base64.b64encode(data).decode()}
                else:
                    yield {"path": rel, "text": data.decode("utf-8", "replace")}


def files_from_apk(path):
    """The binary manifest inside an APK (for tool/scan.py)."""
    import zipfile
    with zipfile.ZipFile(path) as z:
        return [{"path": "AndroidManifest.xml", "b64": base64.b64encode(z.read("AndroidManifest.xml")).decode()}]


def _xml(f):
    if f.get("b64"):
        data = base64.b64decode(f["b64"])
        return axml.parse(data), "APK"
    text = f.get("text") or ""
    if not text.lstrip().startswith("<"):
        raise ValueError(f"{f.get('path')}: not XML.")
    return ET.fromstring(text.encode("utf-8")), "Apktool"


def analyse(files, carry=None, partial=False):
    """files: iterable of {"path", "text"|"b64"}. Returns (findings, app, sources, notes, classes).

    Big JADX output comes in batches: each batch but the last has partial=True and returns only
    the scan state, which the next batch sends back as carry."""
    if partial:
        code = ((norm(f.get("path", "")), f.get("text") or "") for f in files)
        return scan_sources(((p, t) for p, t in code if p.endswith((".java", ".kt")) and not is_library(p)),
                            None, carry=carry, emit=False)
    out = Collector()
    manifests, configs, sdk, app, sources, notes = [], [], {}, {}, set(), []

    def code_files():
        for f in files_list:
            p = norm(f.get("path", ""))
            if p.endswith((".java", ".kt")) and not is_library(p):
                yield p, f.get("text") or ""

    files_list = []
    for f in files:
        p = norm(f.get("path", ""))
        name = p.rsplit("/", 1)[-1]
        if name == "AndroidManifest.xml":
            manifests.append(f)
        elif name == "apktool.yml":
            text = f.get("text") or ""
            for key, field in (("min", "minSdkVersion"), ("target", "targetSdkVersion")):
                m = re.search(rf"{field}:\s*'?\"?(\d+)", text)
                if m:
                    sdk[key] = int(m.group(1))
            m = re.search(r"versionName:\s*'?\"?([^'\"\n]+)", text)
            if m:
                app.setdefault("version", m.group(1).strip())
            sources.add("Apktool")
        elif name.endswith(".xml") and "network-security-config" in (f.get("text") or "")[:2000]:
            configs.append(f)
        elif name.endswith((".java", ".kt")):
            files_list.append(f)

    has_config = pinned = False
    for f in configs:
        try:
            root, _ = _xml(f)
        except (ValueError, ET.ParseError) as exc:
            notes.append(f"Skipped {f.get('path')}: {exc}")
            continue
        if root.tag == "network-security-config":
            has_config = True
            pinned = scan_network_config(root, out, "Apktool") or pinned
            sources.add("Apktool")

    for f in manifests[:1]:
        try:
            root, src = _xml(f)
        except (ValueError, ET.ParseError, Exception) as exc:  # binary parse errors are varied
            raise ValueError(f"Could not read {f.get('path')}: {exc}") from None
        info, _ = scan_manifest(root, out, src, sdk)
        sources.add(src)
        app.update({k: str(v) for k, v in info.items() if v not in (None, "")})
    if len(manifests) > 1:
        notes.append(f"{len(manifests)} manifests given; only the first was checked.")

    state = scan_sources(code_files(), out, carry=carry)
    count, signals, short = state["count"], set(state["signals"]), state["short"]
    if count:
        sources.add("JADX")
        if "pinning" not in signals and not pinned:
            out.add("JADX", "MASVS-NETWORK-2", "Medium", "No certificate pinning found",
                    "Neither the code (CertificatePinner, TrustKit, sha256/ pins) nor a network security config <pin-set> pins certificates."
                    + ("" if has_config else " No network security config was checked."))
        if "flag_secure" not in signals:
            out.add("JADX", "MASVS-PLATFORM-3", "Medium", "Screens not protected from screenshots",
                    "FLAG_SECURE is not used anywhere in the app's code, so balances and card details can appear in screenshots and the recent-apps view.")
        if "root" not in signals:
            out.add("JADX", "MASVS-RESILIENCE-1", "Low", "No root detection found",
                    "No root or Play Integrity checks (RootBeer, su paths, test-keys, Play Integrity API) in the app's code.")
        if "debugger" not in signals:
            out.add("JADX", "MASVS-RESILIENCE-4", "Low", "No debugger detection found",
                    "No Debug.isDebuggerConnected or TracerPid checks in the app's code.")
        if "tamper" not in signals:
            out.add("JADX", "MASVS-RESILIENCE-2", "Low", "No signature or installer check found",
                    "The app does not read its own signing certificate or installer, so a repackaged copy runs unnoticed.")
        if count >= 30 and short / count < 0.15:
            out.add("JADX", "MASVS-RESILIENCE-3", "Low", "Code is not obfuscated",
                    f"Only {short} of {count} app classes have short obfuscated names. Enable R8/ProGuard minification for release builds.")
    elif files_list:
        notes.append("All Java/Kotlin files were third-party libraries; none of the app's own code was checked.")

    if not (manifests or configs or count or "Apktool" in sources):
        raise ValueError("Nothing to check: give an AndroidManifest.xml, a network security config, apktool.yml, "
                         "or the app's .java/.kt files from JADX.")
    return out.findings, app, sorted(sources), notes, count

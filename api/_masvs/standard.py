"""OWASP MASVS v2.1 controls and the rules that map a finding to a control."""
import json
import os
import re

with open(os.path.join(os.path.dirname(__file__), "masvs.json"), encoding="utf-8") as fh:
    _DATA = json.load(fh)

VERSION = _DATA["version"]
GROUPS = _DATA["groups"]
CONTROLS = _DATA["controls"]
BY_ID = {c["id"]: c for c in CONTROLS}
GROUP_KEYS = [g["key"] for g in GROUPS]
LEVELS = ["High", "Medium", "Low", "Info"]

# MASVS v1 / MSTG categories (still used by MobSF) to v2 groups.
V1_GROUP = {"ARCH": "CODE", "STORAGE": "STORAGE", "CRYPTO": "CRYPTO", "AUTH": "AUTH",
            "NETWORK": "NETWORK", "PLATFORM": "PLATFORM", "CODE": "CODE", "RESILIENCE": "RESILIENCE",
            "PRIVACY": "PRIVACY"}

# MSTG v1 requirements whose v2 home is in a different group.
V1_CONTROL = {"MSTG-PLATFORM-2": "MASVS-CODE-4", "MSTG-ARCH-9": "MASVS-CODE-2", "MSTG-CODE-5": "MASVS-CODE-3",
              "MSTG-STORAGE-12": "MASVS-PRIVACY-3", "MSTG-AUTH-1": "MASVS-AUTH-1"}

# Ordered: the first rule whose pattern matches wins. Specific rules come before broad ones.
_RULES = [
    ("MASVS-NETWORK-2", r"pinn|certificatepinner|trustkit|public key pin"),
    ("MASVS-NETWORK-1", r"clear ?text|http://|insecure (connection|network)|trust ?manager|trust all|hostname ?verif|"
                        r"\bssl\b|\btls\b|network security config|user (installed )?certificates?|insecure protocol"),
    ("MASVS-PLATFORM-2", r"webview|javascript|addjavascriptinterface|setallowfileaccess|universal ?access"),
    ("MASVS-PLATFORM-1", r"exported|\bintent|content provider|broadcast|pendingintent|deep ?link|task ?affinity|"
                         r"launch ?mode|\bipc\b"),
    ("MASVS-PLATFORM-3", r"flag_secure|screenshot|screen ?capture|clipboard|tapjack|overlay|keyboard cache"),
    ("MASVS-STORAGE-2", r"allowbackup|backup|\blog(s|ging|cat|ged)?\b(?![ -]?(in|on|out)\b)|leak"),
    ("MASVS-CRYPTO-2", r"hard-?coded|hard coded|api key|private key|encryption key|secret key|keystore|key management"),
    ("MASVS-CRYPTO-1", r"\bmd5\b|\bmd4\b|sha-?1\b|\bdes\b|3des|\brc4\b|\becb\b|\bcbc\b|insecure random|"
                       r"random number|weak (hash|crypto|cipher|algorithm)|cipher|padding|static iv"),
    ("MASVS-STORAGE-1", r"sharedpreferences|shared preferences|external storage|sd ?card|sqlite|database|"
                        r"world (readable|writable)|mode_world|plain ?text|unencrypted|temp(orary)? file|"
                        r"stored|storage"),
    ("MASVS-RESILIENCE-4", r"debuggable|debugger|\bfrida\b|anti-?debug|instrumentation|hook"),
    ("MASVS-RESILIENCE-1", r"\broot|emulator|safetynet|play integrity|jailbreak|magisk"),
    ("MASVS-RESILIENCE-2", r"tamper|signature|signed|signing|repackag|janus|integrity|debug certificate"),
    ("MASVS-RESILIENCE-3", r"obfuscat|proguard|\br8\b|reverse engineer|decompil"),
    ("MASVS-CODE-1", r"min ?sdk|minimum sdk|android version|unpatched|older android|api level"),
    ("MASVS-CODE-4", r"injection|rawquery|raw sql|path traversal|zip ?slip|input validation|deserializ|sanitiz"),
    ("MASVS-CODE-3", r"librar|dependenc|outdated|known vulnerab|cve-\d"),
    ("MASVS-CODE-2", r"force(d)? update|in-app update|update mechanism|old version"),
    ("MASVS-AUTH-2", r"biometric|fingerprint|face (id|unlock|login)|local auth"),
    ("MASVS-AUTH-3", r"step-?up|\botp\b|transaction signing|\b2fa\b|two-factor|multi-factor|\bmfa\b"),
    ("MASVS-AUTH-1", r"session|token|log ?out|log ?in|authenticat|authori[sz]|password|\bjwt\b|idle|timeout|credential"),
    ("MASVS-PRIVACY-2", r"tracker|device id|\bimei\b|android_id|advertising id|fingerprinting|analytics"),
    ("MASVS-PRIVACY-1", r"permission|location|contacts|camera|microphone|\bsms\b|call log"),
    ("MASVS-PRIVACY-3", r"privacy policy|consent|disclos|data safety"),
    ("MASVS-PRIVACY-4", r"delete (my )?account|data deletion|export (my )?data|user control"),
]
RULES = [(cid, re.compile(rx, re.I)) for cid, rx in _RULES]


def group_of(control_id):
    return control_id.split("-")[1]


def parse_group(value):
    """'STORAGE', 'MASVS-STORAGE', 'MSTG-STORAGE-14' or 'masvs-storage-1' -> 'STORAGE' (or None)."""
    if not value:
        return None
    for part in re.split(r"[-_\s]+", str(value).upper()):
        if part in V1_GROUP:
            return V1_GROUP[part]
    return None


def classify(text, group=None, fallback=None):
    """Pick the MASVS v2.1 control for a finding.

    With a known group, only that group's rules are tried, and the group's first
    control is the fallback. Without one, every rule is tried in order.
    """
    for cid, rx in RULES:
        if group and group_of(cid) != group:
            continue
        if rx.search(text):
            return cid
    if group:
        return next(c["id"] for c in CONTROLS if c["group"] == group)
    return fallback

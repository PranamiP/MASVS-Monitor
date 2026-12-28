"""Read Android's binary XML (the AndroidManifest.xml inside an APK) into an ElementTree.

Only the standard library is used, so this runs on Vercel too. Apktool does the same job
more completely; this is the fallback when Apktool is not available.
"""
import struct
import xml.etree.ElementTree as ET

ANDROID_NS = "http://schemas.android.com/apk/res/android"

# Attribute resource ids, for apps whose attribute names are stripped by an obfuscator.
_ATTR_IDS = {
    0x01010003: "name", 0x01010006: "permission", 0x0101000F: "debuggable", 0x01010010: "exported",
    0x0101001B: "grantUriPermissions", 0x01010027: "scheme", 0x01010028: "host", 0x0101020C: "minSdkVersion",
    0x01010270: "targetSdkVersion", 0x01010272: "testOnly", 0x01010280: "allowBackup",
    0x010104EC: "usesCleartextTraffic", 0x01010527: "networkSecurityConfig", 0x0101021B: "versionCode",
    0x0101021C: "versionName", 0x01010018: "authorities", 0x01010001: "label",
}

_RES_XML, _STRING_POOL, _RES_MAP = 0x0003, 0x0001, 0x0180
_START_NS, _END_NS, _START_EL, _END_EL = 0x0100, 0x0101, 0x0102, 0x0103


def is_binary_xml(data):
    return len(data) > 8 and data[:2] == b"\x03\x00"


def _strings(data, start):
    _, header, _, count, _, flags, strings_start, _ = struct.unpack_from("<HHIIIIII", data, start)
    utf8 = bool(flags & 0x100)
    offsets = struct.unpack_from(f"<{count}I", data, start + header)
    base = start + strings_start
    out = []
    for off in offsets:
        p = base + off
        try:
            if utf8:
                n = data[p]  # length in UTF-16 units, then in bytes; each 1 or 2 bytes
                p += 2 if n & 0x80 else 1
                n = data[p]
                if n & 0x80:
                    n = ((n & 0x7F) << 8) | data[p + 1]
                    p += 2
                else:
                    p += 1
                out.append(data[p:p + n].decode("utf-8", "replace"))
            else:
                n = struct.unpack_from("<H", data, p)[0]
                p += 2
                if n & 0x8000:
                    n = ((n & 0x7FFF) << 16) | struct.unpack_from("<H", data, p)[0]
                    p += 2
                out.append(data[p:p + 2 * n].decode("utf-16-le", "replace"))
        except (IndexError, struct.error):
            out.append("")
    return out


def _value(strings, raw, dtype, value):
    if dtype == 0x03:  # string
        return strings[value] if value < len(strings) else ""
    if dtype == 0x12:  # boolean
        return "true" if value else "false"
    if dtype in (0x10, 0x11):  # int
        return str(value if value < 0x80000000 else value - 0x100000000)
    if dtype == 0x01:  # reference
        return f"@{value:08x}"
    if raw != 0xFFFFFFFF and raw < len(strings):
        return strings[raw]
    return str(value)


def parse(data):
    """Binary XML bytes -> root ElementTree element. Android attributes use the {android ns}name form."""
    if not is_binary_xml(data):
        raise ValueError("Not an Android binary XML file.")
    strings, res_ids, root, stack = [], [], None, []
    pos = struct.unpack_from("<H", data, 2)[0]
    while pos + 8 <= len(data):
        ctype, header, size = struct.unpack_from("<HHI", data, pos)
        if size < 8:
            break
        if ctype == _STRING_POOL:
            strings = _strings(data, pos)
        elif ctype == _RES_MAP:
            res_ids = list(struct.unpack_from(f"<{(size - header) // 4}I", data, pos + header))
        elif ctype == _START_EL:
            ns, name, attr_start, attr_size, attr_count = struct.unpack_from("<IIHHH", data, pos + 16)
            el = ET.Element(strings[name] if name < len(strings) else "unknown")
            p = pos + 16 + attr_start
            for _ in range(attr_count):
                a_ns, a_name, raw, _, _, dtype, value = struct.unpack_from("<IIIHBBI", data, p)
                p += attr_size or 20
                key = strings[a_name] if a_name < len(strings) else ""
                if not key and a_name < len(res_ids):
                    key = _ATTR_IDS.get(res_ids[a_name], f"attr_{res_ids[a_name]:08x}")
                uri = strings[a_ns] if a_ns != 0xFFFFFFFF and a_ns < len(strings) else ""
                if a_name < len(res_ids) and res_ids[a_name] in _ATTR_IDS:
                    uri, key = ANDROID_NS, _ATTR_IDS[res_ids[a_name]]
                el.set(f"{{{uri}}}{key}" if uri else key, _value(strings, raw, dtype, value))
            if stack:
                stack[-1].append(el)
            else:
                root = el
            stack.append(el)
        elif ctype == _END_EL and stack:
            stack.pop()
        pos += size
    if root is None:
        raise ValueError("No elements in the binary XML.")
    return root

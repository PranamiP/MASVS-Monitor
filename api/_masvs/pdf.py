"""A tiny PDF writer (standard library only), enough for a text-and-table report.

Uses the built-in Helvetica fonts, so nothing has to be embedded or installed.
"""
import zlib

A4 = (595.28, 841.89)

# Helvetica and Helvetica-Bold advance widths (per 1000 em) for code points 32..126.
_W = {
    "F1": [278, 278, 355, 556, 556, 889, 667, 191, 333, 333, 389, 584, 278, 333, 278, 278, 556, 556, 556, 556, 556,
           556, 556, 556, 556, 556, 278, 278, 584, 584, 584, 556, 1015, 667, 667, 722, 722, 667, 611, 778, 722, 278,
           500, 667, 556, 833, 722, 778, 667, 778, 722, 667, 611, 722, 667, 944, 667, 667, 611, 278, 278, 278, 469,
           556, 333, 556, 556, 500, 556, 556, 278, 556, 556, 222, 222, 500, 222, 833, 556, 556, 556, 556, 333, 500,
           278, 556, 500, 722, 500, 500, 500, 334, 260, 334, 584],
    "F2": [278, 333, 474, 556, 556, 889, 722, 238, 333, 333, 389, 584, 278, 333, 278, 278, 556, 556, 556, 556, 556,
           556, 556, 556, 556, 556, 333, 333, 584, 584, 584, 611, 975, 722, 722, 722, 722, 667, 611, 778, 722, 278,
           556, 722, 611, 833, 722, 778, 667, 778, 722, 667, 611, 722, 667, 944, 667, 667, 611, 333, 278, 333, 584,
           556, 333, 556, 611, 556, 611, 556, 333, 611, 611, 278, 278, 556, 278, 889, 611, 611, 611, 611, 389, 556,
           333, 611, 556, 778, 556, 556, 500, 389, 280, 389, 584],
}
_EXTRA = {"–": 556, "—": 1000, "…": 1000, "’": 222, "‘": 222, "“": 333, "”": 333, "•": 350, "·": 278, "×": 584}
_SUBST = {"→": "->", "≥": ">=", "≤": "<=", "✓": "", "✗": ""}


def hex_rgb(value):
    value = value.lstrip("#")
    return tuple(int(value[i:i + 2], 16) / 255 for i in (0, 2, 4))


def _prep(text):
    text = str(text)
    for a, b in _SUBST.items():
        text = text.replace(a, b)
    return text.encode("cp1252", "replace").decode("cp1252")


def width(text, font="F1", size=10):
    total = 0
    for ch in _prep(text):
        code = ord(ch)
        total += _W[font][code - 32] if 32 <= code <= 126 else _EXTRA.get(ch, 556)
    return total * size / 1000


def _escape(text):
    out = bytearray()
    for byte in _prep(text).encode("cp1252", "replace"):
        if byte in (0x28, 0x29, 0x5C):
            out += b"\\" + bytes([byte])
        elif byte < 32 or byte > 126:
            out += b"\\%03o" % byte
        else:
            out.append(byte)
    return out.decode("latin-1")


def wrap(text, max_width, font="F1", size=10):
    lines = []
    for para in str(text).split("\n"):
        line = ""
        for word in para.split(" "):
            trial = f"{line} {word}" if line else word
            if width(trial, font, size) <= max_width:
                line = trial
                continue
            if line:
                lines.append(line)
            while width(word, font, size) > max_width:  # break very long tokens (paths, hashes)
                cut = len(word)
                while cut > 1 and width(word[:cut], font, size) > max_width:
                    cut -= 1
                lines.append(word[:cut])
                word = word[cut:]
            line = word
        lines.append(line)
    return lines


class PDF:
    def __init__(self, title="Report", margin=48, footer=""):
        self.w, self.h = A4
        self.m = margin
        self.title = title
        self.footer = footer
        self.pages = []
        self.add_page()

    # ---- page and cursor
    def add_page(self):
        self.ops = []
        self.pages.append(self.ops)
        self.y = self.h - self.m

    @property
    def inner(self):
        return self.w - 2 * self.m

    def need(self, height):
        """Start a new page when fewer than `height` points are left."""
        if self.y - height < self.m + 20:
            self.add_page()
            return True
        return False

    def gap(self, points):
        self.y -= points

    # ---- drawing (y is the top of the element, measured from the bottom of the page)
    def text(self, x, y, value, size=10, font="F1", color="#1d1d1f"):
        r, g, b = hex_rgb(color)
        self.ops.append(f"BT /{font} {size:.2f} Tf {r:.3f} {g:.3f} {b:.3f} rg {x:.2f} {y:.2f} Td ({_escape(value)}) Tj ET")

    def text_right(self, x_right, y, value, size=10, font="F1", color="#1d1d1f"):
        self.text(x_right - width(value, font, size), y, value, size, font, color)

    def rect(self, x, y, w, h, fill="#000000", radius=0):
        r, g, b = hex_rgb(fill)
        if radius and w > 2 * radius and h > 2 * radius:
            k = radius * 0.5523
            x2, y2 = x + w, y + h
            path = (f"{x + radius:.2f} {y:.2f} m {x2 - radius:.2f} {y:.2f} l "
                    f"{x2 - radius + k:.2f} {y:.2f} {x2:.2f} {y + radius - k:.2f} {x2:.2f} {y + radius:.2f} c "
                    f"{x2:.2f} {y2 - radius:.2f} l {x2:.2f} {y2 - radius + k:.2f} {x2 - radius + k:.2f} {y2:.2f} {x2 - radius:.2f} {y2:.2f} c "
                    f"{x + radius:.2f} {y2:.2f} l {x + radius - k:.2f} {y2:.2f} {x:.2f} {y2 - radius + k:.2f} {x:.2f} {y2 - radius:.2f} c "
                    f"{x:.2f} {y + radius:.2f} l {x:.2f} {y + radius - k:.2f} {x + radius - k:.2f} {y:.2f} {x + radius:.2f} {y:.2f} c f")
            self.ops.append(f"{r:.3f} {g:.3f} {b:.3f} rg {path}")
        else:
            self.ops.append(f"{r:.3f} {g:.3f} {b:.3f} rg {x:.2f} {y:.2f} {w:.2f} {h:.2f} re f")

    def line(self, x1, y1, x2, y2, color="#d2d2d7", lw=0.6):
        r, g, b = hex_rgb(color)
        self.ops.append(f"{r:.3f} {g:.3f} {b:.3f} RG {lw:.2f} w {x1:.2f} {y1:.2f} m {x2:.2f} {y2:.2f} l S")

    # ---- flowing text
    def para(self, value, size=10, font="F1", color="#1d1d1f", lead=1.4, x=None, max_width=None, after=4):
        x = self.m if x is None else x
        max_width = max_width or (self.w - self.m - x)
        for ln in wrap(value, max_width, font, size):
            self.need(size * lead)
            self.y -= size * lead
            self.text(x, self.y + size * 0.28, ln, size, font, color)
        self.y -= after

    # ---- output
    def output(self):
        objs = []

        def add(body):
            objs.append(body if isinstance(body, bytes) else body.encode("latin-1"))
            return len(objs)

        catalog = add("")  # placeholder, filled below
        pages_id = add("")
        f1 = add("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>")
        f2 = add("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>")
        kids = []
        total = len(self.pages)
        for n, ops in enumerate(self.pages, 1):
            foot = []
            if self.footer:
                foot.append(f"BT /F1 8 Tf 0.525 0.525 0.545 rg {self.m:.2f} 26 Td ({_escape(self.footer)}) Tj ET")
            label = f"Page {n} of {total}"
            foot.append(f"BT /F1 8 Tf 0.525 0.525 0.545 rg {self.w - self.m - width(label, 'F1', 8):.2f} 26 Td ({label}) Tj ET")
            stream = zlib.compress("\n".join(ops + foot).encode("latin-1"))
            content = add(b"<< /Length %d /Filter /FlateDecode >>\nstream\n" % len(stream) + stream + b"\nendstream")
            kids.append(add(f"<< /Type /Page /Parent {pages_id} 0 R /MediaBox [0 0 {self.w:.2f} {self.h:.2f}] "
                            f"/Resources << /Font << /F1 {f1} 0 R /F2 {f2} 0 R >> >> /Contents {content} 0 R >>"))
        objs[pages_id - 1] = f"<< /Type /Pages /Kids [{' '.join(f'{k} 0 R' for k in kids)}] /Count {total} >>".encode()
        objs[catalog - 1] = f"<< /Type /Catalog /Pages {pages_id} 0 R >>".encode()
        info = add(f"<< /Title ({_escape(self.title)}) /Producer (MASVS dashboard) >>")

        out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
        offsets = []
        for i, body in enumerate(objs, 1):
            offsets.append(len(out))
            out += b"%d 0 obj\n" % i + body + b"\nendobj\n"
        xref = len(out)
        out += b"xref\n0 %d\n0000000000 65535 f \n" % (len(objs) + 1)
        out += b"".join(b"%010d 00000 n \n" % off for off in offsets)
        out += b"trailer\n<< /Size %d /Root %d 0 R /Info %d 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (len(objs) + 1, catalog, info, xref)
        return bytes(out)

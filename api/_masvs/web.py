"""Small helpers shared by the Vercel Python functions in api/."""
import base64
import hmac
import json
import os
import zlib

MAX_BODY = 4_500_000  # Vercel's request body limit
MAX_INFLATED = 120_000_000  # a gzipped upload may unpack to at most this


def send(h, status, body, ctype="application/json", headers=None):
    if isinstance(body, (dict, list)):
        body = json.dumps(body, ensure_ascii=False)
    if isinstance(body, str):
        body = body.encode("utf-8")
        if ctype.startswith(("application/json", "text/")) and "charset" not in ctype:
            ctype += "; charset=utf-8"
    h.send_response(status)
    h.send_header("Content-Type", ctype)
    h.send_header("Content-Length", str(len(body)))
    h.send_header("Cache-Control", "no-store")
    h.send_header("X-Content-Type-Options", "nosniff")
    for key, value in (headers or {}).items():
        h.send_header(key, value)
    h.end_headers()
    if h.command != "HEAD":
        h.wfile.write(body)


def authorized(h):
    """Python functions skip Next.js middleware, so check the site password here too."""
    password = os.environ.get("SITE_PASSWORD")
    if not password:
        return True
    header = h.headers.get("Authorization") or ""
    if header.startswith("Basic "):
        try:
            given = base64.b64decode(header[6:]).decode("utf-8").split(":", 1)[-1]
        except Exception:
            given = ""
        if hmac.compare_digest(given.encode(), password.encode()):
            return True
    send(h, 401, {"error": "Password required."}, headers={"WWW-Authenticate": 'Basic realm="MASVS dashboard"'})
    return False


def read_json(h):
    length = int(h.headers.get("Content-Length") or 0)
    if length <= 0:
        raise ValueError("Send a JSON body.")
    if length > MAX_BODY:
        raise ValueError("The file is larger than 4.5 MB. Use tool/scan.py to convert it first.")
    raw = h.rfile.read(length)
    # The upload page gzips large uploads (JADX sources) to fit Vercel's 4.5 MB limit.
    # A custom header, not Content-Encoding, so no proxy unpacks it on the way.
    if (h.headers.get("X-Body-Encoding") or "").lower() == "gzip":
        inflate = zlib.decompressobj(16 + zlib.MAX_WBITS)
        try:
            raw = inflate.decompress(raw, MAX_INFLATED)
        except zlib.error as exc:
            raise ValueError(f"The compressed upload is damaged ({exc}).") from None
        if inflate.unconsumed_tail:
            raise ValueError(f"The upload unpacks to over {MAX_INFLATED // 1_000_000} MB. Upload fewer files at a time.")
    try:
        return json.loads(raw.decode("utf-8-sig"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"That file is not valid JSON ({exc}).") from None


def json_route(h, fn):
    """Run fn() and send its result as JSON; a ValueError becomes a 400 with its message."""
    if not authorized(h):
        return
    try:
        send(h, 200, fn())
    except ValueError as exc:
        send(h, 400, {"error": str(exc)})
    except Exception as exc:  # keep the function alive and say what failed
        send(h, 500, {"error": f"Unexpected error: {type(exc).__name__}: {exc}"})

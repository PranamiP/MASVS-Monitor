"""Read the saved assessments: Upstash Redis on Vercel, data/store.json locally, else the sample.

The dashboard (app/lib/store.js) writes the same key and file, so both sides see one store.
"""
import json
import os
import urllib.request

KEY = "masvs:store"
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
FILE = os.path.join(ROOT, "data", "store.json")
SAMPLE = os.path.join(ROOT, "data", "sample.json")


def _redis():
    url = os.environ.get("KV_REST_API_URL") or os.environ.get("UPSTASH_REDIS_REST_URL")
    token = os.environ.get("KV_REST_API_TOKEN") or os.environ.get("UPSTASH_REDIS_REST_TOKEN")
    return (url.rstrip("/"), token) if url and token else None


def load():
    """Return (store, mode). mode is 'redis', 'file' or 'sample'."""
    redis = _redis()
    if redis:
        url, token = redis
        req = urllib.request.Request(url, data=json.dumps(["GET", KEY]).encode(), method="POST",
                                     headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=10) as res:
            value = json.loads(res.read()).get("result")
        if value:
            return json.loads(value), "redis"
    elif os.path.exists(FILE):
        with open(FILE, encoding="utf-8") as fh:
            return json.load(fh), "file"
    with open(SAMPLE, encoding="utf-8") as fh:
        return json.load(fh), "sample"

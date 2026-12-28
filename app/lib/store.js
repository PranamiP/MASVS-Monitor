// The saved assessments. One JSON document, kept in Upstash Redis on Vercel
// (whose filesystem is read-only) and in data/store.json on your own machine.
// The Python functions read the same key and file (api/_masvs/store.py).
import { promises as fs } from "fs";
import path from "path";
import sample from "../../data/sample.json";

const KEY = "masvs:store";
const FILE = path.join(process.cwd(), "data", "store.json");

function redis() {
  const url = process.env.KV_REST_API_URL || process.env.UPSTASH_REDIS_REST_URL;
  const token = process.env.KV_REST_API_TOKEN || process.env.UPSTASH_REDIS_REST_TOKEN;
  return url && token ? { url: url.replace(/\/$/, ""), token } : null;
}

async function command(args) {
  const { url, token } = redis();
  const res = await fetch(url, {
    method: "POST",
    headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
    body: JSON.stringify(args),
    cache: "no-store",
  });
  const body = await res.json().catch(() => ({}));
  if (!res.ok || body.error) throw new Error(`Storage error: ${body.error || res.status}`);
  return body.result;
}

export function storageKind() {
  return redis() ? "redis" : process.env.VERCEL ? "none" : "file";
}

/** { store, mode }: mode is "redis", "file" or "sample" (nothing saved yet). */
export async function readStore() {
  if (redis()) {
    const value = await command(["GET", KEY]);
    if (value) return { store: JSON.parse(value), mode: "redis" };
  } else {
    try {
      return { store: JSON.parse(await fs.readFile(FILE, "utf8")), mode: "file" };
    } catch (e) {
      if (e.code !== "ENOENT") throw e;
    }
  }
  return { store: structuredClone(sample), mode: "sample" };
}

async function save(store) {
  const text = JSON.stringify(store);
  if (redis()) return command(["SET", KEY, text]);
  if (process.env.VERCEL) {
    throw new Error("Nothing can be saved yet: in Vercel, open Storage, add Upstash Redis to this project and redeploy.");
  }
  await fs.mkdir(path.dirname(FILE), { recursive: true });
  await fs.writeFile(FILE, JSON.stringify(store, null, 1));
}

/** Read, change and write the store. The first save starts empty, replacing the sample. */
export async function update(change) {
  const { store, mode } = await readStore();
  const next = mode === "sample" ? { version: 1, apps: [] } : store;
  const result = await change(next);
  await save(next);
  return result;
}

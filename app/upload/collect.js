// Reads what the lab produced, in the browser, and sends only what the Python checks need.
//
//   .apk           only AndroidManifest.xml is taken out (binary XML, decoded by Python)
//   .zip / folder  Apktool output (AndroidManifest.xml, apktool.yml, res/xml/*) and
//                  JADX output (sources/**/*.java, .kt); third-party libraries are left out
//   loose files    the same files picked one by one
//
// Vercel accepts at most 4.5 MB per request, so the text is gzipped and large JADX output
// goes in batches. Each batch returns the scan state, which the next batch sends back.
import libraries from "../../api/_masvs/libraries.json";

const LIBRARY_PREFIXES = libraries.prefixes;
const SKIP_DIRS = new Set(["original", "build", "unknown", "__MACOSX"]);
const MAX_FILE = 25e6; // one source file bigger than this is generated code, not worth sending
const BATCH_TEXT = 12e6; // uncompressed text per request; gzips to roughly 1.5-3 MB
const MAX_REQUEST = 4.3e6;

const norm = (p) => String(p).replace(/\\/g, "/").replace(/^\/+/, "");
const baseName = (p) => p.slice(p.lastIndexOf("/") + 1);

/** Same test as is_library() in api/_masvs/artifacts.py. */
export function isLibrary(path) {
  let p = norm(path);
  const i = p.indexOf("/sources/");
  p = i >= 0 ? p.slice(i + 9) : p.startsWith("sources/") ? p.slice(8) : p;
  return LIBRARY_PREFIXES.some((x) => p.startsWith(x));
}

/** Same test as wanted() in api/_masvs/artifacts.py, plus the folders Apktool keeps originals in. */
export function wanted(path) {
  const p = norm(path);
  const dirs = p.split("/").slice(0, -1);
  if (dirs.some((d) => SKIP_DIRS.has(d) || d.startsWith("smali") || d.startsWith("."))) return false;
  const name = baseName(p);
  if (name === "AndroidManifest.xml" || name === "apktool.yml") return true;
  if (name.endsWith(".xml")) return ("/" + p).includes("/res/xml/") || name.startsWith("network_security");
  return (name.endsWith(".java") || name.endsWith(".kt")) && !isLibrary(p);
}

const isCode = (p) => p.endsWith(".java") || p.endsWith(".kt");
const isBinaryXml = (bytes) => bytes.length > 8 && bytes[0] === 0x03 && bytes[1] === 0x00;

function toBase64(bytes) {
  let s = "";
  for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
  return btoa(s);
}

// ------------------------------------------------------------------ zip (APK, JADX/Apktool output zipped)

async function bytesOf(blob) {
  return new Uint8Array(await blob.arrayBuffer());
}

function u64(view, at) {
  return Number(view.getBigUint64(at, true));
}

/** Central directory of a zip, read from its end; only the parts needed are loaded. */
async function zipEntries(file) {
  const tailLen = Math.min(file.size, 22 + 65535 + 20);
  const tailStart = file.size - tailLen;
  const tail = new DataView((await bytesOf(file.slice(tailStart))).buffer);
  let eocd = -1;
  for (let i = tailLen - 22; i >= 0; i--) {
    if (tail.getUint32(i, true) === 0x06054b50) { eocd = i; break; }
  }
  if (eocd < 0) throw new Error(`${file.name} is not a zip file.`);
  let count = tail.getUint16(eocd + 10, true);
  let cdSize = tail.getUint32(eocd + 12, true);
  let cdOffset = tail.getUint32(eocd + 16, true);
  if ((cdOffset === 0xffffffff || count === 0xffff) && eocd >= 20 && tail.getUint32(eocd - 20, true) === 0x07064b50) {
    const at = u64(tail, eocd - 12);
    const z = new DataView((await bytesOf(file.slice(at, at + 56))).buffer);
    if (z.getUint32(0, true) === 0x06064b50) {
      count = u64(z, 32);
      cdSize = u64(z, 40);
      cdOffset = u64(z, 48);
    }
  }
  if (cdOffset + cdSize > file.size) throw new Error(`${file.name} is damaged or incomplete.`);
  const cd = await bytesOf(file.slice(cdOffset, cdOffset + cdSize));
  const view = new DataView(cd.buffer);
  const utf8 = new TextDecoder();
  const entries = [];
  for (let p = 0, n = 0; n < count && p + 46 <= cd.length; n++) {
    if (view.getUint32(p, true) !== 0x02014b50) break;
    const flags = view.getUint16(p + 8, true);
    const method = view.getUint16(p + 10, true);
    let csize = view.getUint32(p + 20, true);
    let usize = view.getUint32(p + 24, true);
    const nameLen = view.getUint16(p + 28, true);
    const extraLen = view.getUint16(p + 30, true);
    const commentLen = view.getUint16(p + 32, true);
    let offset = view.getUint32(p + 42, true);
    const name = norm(utf8.decode(cd.subarray(p + 46, p + 46 + nameLen)));
    // Zip64 sizes live in extra field 0x0001, in this order, only for the fields set to 0xffffffff.
    for (let x = p + 46 + nameLen, end = x + extraLen; x + 4 <= end;) {
      const id = view.getUint16(x, true);
      const len = view.getUint16(x + 2, true);
      if (id === 0x0001) {
        let q = x + 4;
        if (usize === 0xffffffff) { usize = u64(view, q); q += 8; }
        if (csize === 0xffffffff) { csize = u64(view, q); q += 8; }
        if (offset === 0xffffffff) offset = u64(view, q);
      }
      x += 4 + len;
    }
    if (!name.endsWith("/")) entries.push({ name, method, csize, usize, offset, encrypted: Boolean(flags & 1) });
    p += 46 + nameLen + extraLen + commentLen;
  }
  return entries;
}

async function zipRead(file, e) {
  if (e.encrypted) throw new Error(`${e.name} is password-protected.`);
  const head = new DataView((await bytesOf(file.slice(e.offset, e.offset + 30))).buffer);
  if (head.getUint32(0, true) !== 0x04034b50) throw new Error(`${e.name}: damaged zip entry.`);
  const start = e.offset + 30 + head.getUint16(26, true) + head.getUint16(28, true);
  const blob = file.slice(start, start + e.csize);
  if (e.method === 0) return bytesOf(blob);
  if (e.method === 8) {
    if (typeof DecompressionStream === "undefined") throw new Error("This browser cannot unzip files. Use a current Chrome, Edge, Firefox or Safari.");
    return new Uint8Array(await new Response(blob.stream().pipeThrough(new DecompressionStream("deflate-raw"))).arrayBuffer());
  }
  throw new Error(`${e.name}: unsupported compression (method ${e.method}).`);
}

// ------------------------------------------------------------------ collecting

/**
 * Turn the picked files into { json: File[], parts: [{path, size, read()}], notes }.
 * read() resolves to {path, text} or {path, b64}; nothing large is read until it is sent.
 */
export async function collect(picked, onProgress = () => {}) {
  const json = [];
  const parts = [];
  const notes = [];
  const skipped = { library: 0, other: 0, big: 0 };

  const fromBytes = (path, bytes) =>
    path.endsWith("AndroidManifest.xml") && isBinaryXml(bytes)
      ? { path, b64: toBase64(bytes) }
      : { path, text: new TextDecoder().decode(bytes) };

  const add = (path, size, read) => {
    if (size > MAX_FILE) { skipped.big++; return; }
    parts.push({ path, size, read });
  };

  for (const file of picked) {
    const path = norm(file.relPath || file.webkitRelativePath || file.name);
    const lower = file.name.toLowerCase();
    if (lower.endsWith(".json")) {
      json.push(file);
    } else if (lower.endsWith(".apk") || lower.endsWith(".zip") || lower.endsWith(".jar")) {
      onProgress(`Opening ${file.name}…`);
      const entries = await zipEntries(file);
      if (lower.endsWith(".apk")) {
        const m = entries.find((e) => e.name === "AndroidManifest.xml");
        if (!m) throw new Error(`${file.name} has no AndroidManifest.xml. Is it an APK?`);
        add(`${file.name}/AndroidManifest.xml`, m.usize, async () => fromBytes("AndroidManifest.xml", await zipRead(file, m)));
        continue;
      }
      let found = 0;
      for (const e of entries) {
        if (!wanted(e.name)) {
          if (isCode(e.name) && isLibrary(e.name)) skipped.library++;
          else skipped.other++;
          continue;
        }
        found++;
        add(`${file.name}/${e.name}`, e.usize, async () => fromBytes(e.name, await zipRead(file, e)));
      }
      if (!found) notes.push(`${file.name}: no Apktool or JADX files found inside.`);
    } else if (wanted(path)) {
      add(path, file.size, async () => fromBytes(path, await bytesOf(file)));
    } else if (isCode(path) && isLibrary(path)) {
      skipped.library++;
    } else {
      skipped.other++;
    }
  }
  if (skipped.library) {
    notes.push(`${skipped.library.toLocaleString()} third-party library file${skipped.library === 1 ? " was" : "s were"} left out.`);
  }
  if (skipped.big) notes.push(`${skipped.big} file${skipped.big === 1 ? " was" : "s were"} over 25 MB and left out.`);
  return { json, parts, notes, skipped };
}

// ------------------------------------------------------------------ sending

class TooBig extends Error {}

async function gzip(text) {
  if (typeof CompressionStream === "undefined") return null;
  return new Uint8Array(await new Response(new Blob([text]).stream().pipeThrough(new CompressionStream("gzip"))).arrayBuffer());
}

/** POST to the Python assess function, gzipped when large. */
export async function postAssess(payload) {
  const json = JSON.stringify(payload);
  const headers = { "Content-Type": "application/json" };
  let body = json;
  if (json.length > 256e3) {
    const packed = await gzip(json);
    if (packed) {
      body = packed;
      headers["X-Body-Encoding"] = "gzip";
    }
  }
  const size = typeof body === "string" ? new Blob([body]).size : body.length;
  if (size > MAX_REQUEST) throw new TooBig("Over the 4.5 MB request limit.");
  const res = await fetch("/api/assess", { method: "POST", headers, body });
  const result = await res.json().catch(() => null);
  if (!res.ok || !result) {
    throw new Error(result?.error || (res.status === 413
      ? "The upload is over Vercel’s 4.5 MB limit."
      : `The assess function answered ${res.status}. Is the Python side running?`));
  }
  return result;
}

async function readAll(parts) {
  const files = [];
  for (const p of parts) files.push(await p.read());
  return files;
}

/** Send code in batches, splitting any batch that is still too big after gzip. Returns the scan state. */
async function sendCode(batch, carry, notes, onBatch) {
  try {
    const files = await readAll(batch);
    const result = await postAssess({ format: "masvs-artifacts", partial: true, files, carry });
    onBatch(batch.length);
    return result.carry;
  } catch (err) {
    if (!(err instanceof TooBig)) throw err;
    if (batch.length === 1) {
      notes.push(`${batch[0].path} is too large to send and was left out.`);
      onBatch(1);
      return carry;
    }
    const mid = Math.ceil(batch.length / 2);
    carry = await sendCode(batch.slice(0, mid), carry, notes, onBatch);
    return sendCode(batch.slice(mid), carry, notes, onBatch);
  }
}

/** Analyse the collected Apktool/JADX/APK files. Resolves to a masvs-assessment result. */
export async function assessParts(parts, notes, onProgress = () => {}) {
  const code = parts.filter((p) => isCode(p.path));
  const fromApk = (p) => p.path.toLowerCase().includes(".apk/");
  const manifests = parts.filter((p) => p.path.endsWith("AndroidManifest.xml"));
  // Apktool's readable manifest says the same as the APK's binary one, so the APK's is then not sent.
  // Of several manifests the shortest path goes first (Apktool's root one before JADX's resources/ copy).
  const best = manifests
    .filter((p) => !fromApk(p) || manifests.every(fromApk))
    .sort((a, b) => a.path.split("/").length - b.path.split("/").length)[0];
  const rest = parts.filter((p) => !isCode(p.path) && (!p.path.endsWith("AndroidManifest.xml") || p === best));
  if (!code.length && rest.some(fromApk)) {
    notes.push("From an APK only the manifest can be checked here. For the code, add JADX output (a folder or .zip).");
  }

  const batches = [];
  let current = [];
  let size = 0;
  for (const p of code) {
    if (current.length && size + p.size > BATCH_TEXT) {
      batches.push(current);
      current = [];
      size = 0;
    }
    current.push(p);
    size += p.size;
  }
  if (current.length) batches.push(current);

  let carry = null;
  let done = 0;
  const onBatch = (n) => {
    done += n;
    onProgress(`Checking code: ${done.toLocaleString()} of ${code.length.toLocaleString()} files…`);
  };
  if (code.length) onProgress(`Checking code: 0 of ${code.length.toLocaleString()} files…`);
  // All batches but the last return only the scan state; the last one is sent with the manifest and config.
  const last = batches.pop() || [];
  for (const batch of batches) carry = await sendCode(batch, carry, notes, onBatch);

  onProgress("Mapping findings to MASVS…");
  const files = [...(await readAll(rest)), ...(await readAll(last))];
  let result;
  try {
    result = await postAssess({ format: "masvs-artifacts", files, carry });
  } catch (err) {
    if (!(err instanceof TooBig) || !last.length) throw err;
    carry = await sendCode(last, carry, notes, onBatch);
    result = await postAssess({ format: "masvs-artifacts", files: await readAll(rest), carry });
  }
  result.notes = [...notes, ...(result.notes || [])];
  return result;
}

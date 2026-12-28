// npm run dev: starts the Python functions (tool/dev.py) and Next.js together,
// so the site works locally exactly as it does on Vercel. Extra arguments go to next dev,
// for example: npm run dev -- -p 3005
import { spawn, spawnSync } from "node:child_process";
import { readdirSync } from "node:fs";
import { fileURLToPath } from "node:url";
import path from "node:path";

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");
const win = process.platform === "win32";

function findPython() {
  const tries = [];
  if (process.env.PYTHON) tries.push([process.env.PYTHON]);
  if (win) tries.push(["py", "-3"]);
  tries.push(["python3"], ["python"]);
  // A terminal opened before Python was installed has an old PATH; look where python.org installs it.
  if (win) {
    for (const base of [path.join(process.env.LOCALAPPDATA || "", "Programs", "Python"), process.env.ProgramFiles || ""]) {
      let dirs = [];
      try { dirs = readdirSync(base).filter((d) => /^Python3\d+$/.test(d)).sort((a, b) => Number(b.slice(7)) - Number(a.slice(7))); } catch {}
      for (const d of dirs) tries.push([path.join(base, d, "python.exe")]);
    }
  }
  for (const [cmd, ...pre] of tries) {
    const r = spawnSync(cmd, [...pre, "-c", "import sys; print(sys.version_info >= (3, 9))"], { encoding: "utf8" });
    if (r.status === 0 && r.stdout.trim() === "True") return [cmd, pre];
  }
  return null;
}

const children = [];
function stop(code = 0) {
  for (const c of children) if (c.exitCode === null) c.kill();
  process.exit(code);
}
process.on("SIGINT", () => stop(0));
process.on("SIGTERM", () => stop(0));

const py = findPython();
if (py) {
  const [cmd, pre] = py;
  children.push(spawn(cmd, [...pre, "tool/dev.py"], { cwd: root, stdio: "inherit" }));
} else {
  console.warn(
    "\n[dev] Python 3.9 or newer was not found, so /api/assess and /api/report will not work.\n" +
      "[dev] Install it from python.org (tick \"Add to PATH\"), or set PYTHON to its path.\n",
  );
}

// Run Next's own entry file with this Node, so no shell is needed on Windows.
const nextBin = path.join(root, "node_modules", "next", "dist", "bin", "next");
const next = spawn(process.execPath, [nextBin, "dev", "-H", "127.0.0.1", ...process.argv.slice(2)], {
  cwd: root,
  stdio: "inherit",
});
children.push(next);
next.on("exit", (code) => stop(code ?? 1));

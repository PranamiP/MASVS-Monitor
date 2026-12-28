"""Run the api/*.py functions locally the way Vercel does: http://127.0.0.1:5328/api/<name>.

`npm run dev` starts this next to Next.js, which forwards /api/* here (see next.config.mjs).
Modules are reloaded on every request, so edits show up without a restart.
"""
import importlib.util
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

API = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "api")
PORT = int(os.environ.get("PY_PORT", "5328"))


def load(name):
    for mod in [m for m in sys.modules if m == "_masvs" or m.startswith("_masvs.")]:
        del sys.modules[mod]
    path = os.path.join(API, name + ".py")
    spec = importlib.util.spec_from_file_location(f"api_{name}", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.handler


class Dispatch(BaseHTTPRequestHandler):
    def route(self, method):
        name = self.path.split("?")[0].rstrip("/").removeprefix("/api/")
        if not name.isidentifier() or name.startswith("_") or not os.path.exists(os.path.join(API, name + ".py")):
            self.send_error(404, "No such function")
            return
        fn = getattr(load(name), "do_" + method, None)
        if not fn:
            self.send_error(405)
            return
        fn(self)

    def do_GET(self):
        self.route("GET")

    def do_POST(self):
        self.route("POST")

    def log_message(self, fmt, *args):
        sys.stderr.write("[py] %s\n" % (fmt % args))


if __name__ == "__main__":
    server = ThreadingHTTPServer(("127.0.0.1", PORT), Dispatch)
    print(f"[py] Python functions on http://127.0.0.1:{PORT}/api/", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass

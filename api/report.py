"""GET /api/report: the assessment report as a PDF, built from the saved results."""
import os
import sys
from datetime import date
from http.server import BaseHTTPRequestHandler

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from _masvs import report, store  # noqa: E402
from _masvs.web import authorized, send  # noqa: E402


class handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if not authorized(self):
            return
        try:
            data, mode = store.load()
            pdf = report.build(data, mode)
        except Exception as exc:
            send(self, 500, {"error": f"Could not build the report: {type(exc).__name__}: {exc}"})
            return
        name = f"masvs-report-{date.today():%Y-%m-%d}.pdf"
        send(self, 200, pdf, "application/pdf", {"Content-Disposition": f'inline; filename="{name}"'})

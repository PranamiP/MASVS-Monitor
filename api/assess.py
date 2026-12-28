"""POST /api/assess: map a MobSF report or manual findings to OWASP MASVS v2.1 controls.

Returns the normalised result; the dashboard saves it to the chosen app.
"""
import os
import sys
from http.server import BaseHTTPRequestHandler

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from _masvs.assess import assess  # noqa: E402
from _masvs.web import json_route, read_json, send  # noqa: E402


class handler(BaseHTTPRequestHandler):
    def do_POST(self):
        json_route(self, lambda: assess(read_json(self)))

    def do_GET(self):
        send(self, 405, {"error": "POST a MobSF JSON report or a list of manual findings."}, headers={"Allow": "POST"})

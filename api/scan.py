"""Web demo. Pasted code is parsed, never run."""
import json
import sys
from http.server import BaseHTTPRequestHandler
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from repoguard.scan import scan  # noqa: E402

MAX_BYTES = 200_000
MAX_LINES = 40


class handler(BaseHTTPRequestHandler):
    def reply(self, status, body):
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        try:
            size = int(self.headers.get("Content-Length", 0))
        except ValueError:
            return self.reply(400, {"error": "Bad request."})
        if size > MAX_BYTES:
            return self.reply(413, {"error": "Paste at most 200 KB."})
        try:
            body = json.loads(self.rfile.read(size))
            code, requirements = body["code"], body["requirements"]
            if not (isinstance(code, str) and isinstance(requirements, str)):
                raise TypeError
        except (ValueError, KeyError, TypeError):
            return self.reply(400, {"error": "Send code and requirements as text."})
        if len(requirements.splitlines()) > MAX_LINES:
            return self.reply(400, {"error": f"Paste at most {MAX_LINES} requirement lines."})
        try:
            self.reply(200, scan({"app.py": code}, requirements))
        except OSError:
            self.reply(502, {"error": "Could not reach osv.dev, so nothing was checked. Try again."})

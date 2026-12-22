"""The local dashboard: the React page and a small JSON API, on this computer only (127.0.0.1)."""
from __future__ import annotations

import json
import mimetypes
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from .monitor import Monitor
from .store import Store

DIST = Path(__file__).resolve().parent.parent / "web" / "dist"


def handler_for(db_path: str):
    class Handler(BaseHTTPRequestHandler):
        def send(self, code, body: bytes, kind: str = "application/json"):
            self.send_response(code)
            for k, v in (("Content-Type", kind), ("Content-Length", str(len(body))), ("X-Content-Type-Options", "nosniff"), ("X-Frame-Options", "DENY"),
                         ("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'"), ("Cache-Control", "no-store")):
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def json(self, data, code=200):
            self.send(code, json.dumps(data).encode())

        def do_GET(self):  # noqa: N802
            url = urlsplit(self.path)
            if url.path.startswith("/api/"):
                store = Store(db_path)
                try:
                    m = Monitor(store)
                    if url.path == "/api/status":
                        return self.json(m.status())
                    if url.path == "/api/search":
                        try:
                            return self.json(m.search(parse_qs(url.query).get("q", [""])[0], 300))
                        except ValueError as e:
                            return self.json({"error": str(e)}, 400)
                    parts = url.path.split("/")
                    if len(parts) == 4 and parts[2] == "incidents" and parts[3].isdigit():
                        inc = m.incident(int(parts[3]))
                        return self.json(inc) if inc else self.json({"error": "not found"}, 404)
                    return self.json({"error": "not found"}, 404)
                finally:
                    store.close()
            file = (DIST / (url.path.lstrip("/") or "index.html")).resolve()
            if DIST in file.parents and file.is_file():
                return self.send(200, file.read_bytes(), mimetypes.guess_type(file.name)[0] or "application/octet-stream")
            self.send(404, b"Not found", "text/plain")

        def do_POST(self):  # noqa: N802
            # Closing or reopening an incident. The custom header can't be sent by another website's form.
            parts = self.path.split("/")
            if self.headers.get("X-LogWatch") != "1" or len(parts) != 5 or parts[1:3] != ["api", "incidents"] or not parts[3].isdigit() or parts[4] not in ("close", "reopen"):
                return self.json({"error": "forbidden"}, 403)
            n = min(int(self.headers.get("Content-Length") or 0), 8192)
            try:
                note = str(json.loads(self.rfile.read(n) or b"{}").get("note", ""))[:1000]
            except (ValueError, AttributeError):
                note = ""
            store = Store(db_path)
            try:
                m = Monitor(store)
                m.close_incident(int(parts[3]), note) if parts[4] == "close" else m.reopen_incident(int(parts[3]))
            finally:
                store.close()
            self.json({"ok": True})

        def log_message(self, *args):
            pass
    return Handler


def serve(db_path: str, port: int = 8769) -> None:
    print(f"LogWatch dashboard: http://127.0.0.1:{port}  (Ctrl+C to stop)")
    ThreadingHTTPServer(("127.0.0.1", port), handler_for(db_path)).serve_forever()

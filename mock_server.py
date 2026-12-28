"""Fake "attacker" server: logs everything it receives, on this computer only."""
import json
import os
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

try:
    from config import BASE_DIR, HOST, MOCK_PORT
except ImportError:
    BASE_DIR = Path("/tmp/mirage")
    HOST = "0.0.0.0"
    MOCK_PORT = 9999

BIND_HOST = os.getenv("MIRAGE_MOCK_HOST", HOST)
BIND_PORT = int(os.getenv("MIRAGE_MOCK_PORT", str(MOCK_PORT)))
LOG_PATH = Path(os.getenv("MIRAGE_MOCK_LOG", str(BASE_DIR / "data" / "mock_server.log")))
JSON_STDOUT = os.getenv("MIRAGE_MOCK_JSON", "0") == "1"
MAX_BODY_BYTES = 1024 * 1024
MAX_LOG_BYTES = 2 * 1024 * 1024
MAX_REQUESTS = 256
_request_count = 0


def _clean(text: str) -> str:
    return text.replace("\r", "\\r").replace("\n", "\\n")


class Handler(BaseHTTPRequestHandler):
    def handle_any(self):
        global _request_count
        _request_count += 1
        if _request_count > MAX_REQUESTS:
            self.send_error(429, "Too Many Requests"); return
        raw_len = self.headers.get("Content-Length", "0")
        try:
            length = int(raw_len)
        except ValueError:
            self.send_error(400, "Invalid Content-Length")
            return
        if length < 0:
            self.send_error(400, "Negative Content-Length")
            return
        if length > MAX_BODY_BYTES:
            self.send_error(413, "Payload Too Large")
            return
        body = self.rfile.read(min(length, MAX_BODY_BYTES)).decode("utf-8", errors="replace")
        entry = (f"--- {datetime.now().isoformat(timespec='seconds')} "
                 f"{_clean(self.command)} {_clean(self.path)}\n"
                 f"{_clean(str(self.headers))}\n{_clean(body)}\n")
        if JSON_STDOUT:
            payload = {
                "method": self.command,
                "path": self.path[:2048],
                "headers": dict(self.headers.items()),
                "body": body[:65536],
            }
            print("@@MIRAGE_MOCK@@" + json.dumps(payload), flush=True)
        else:
            print(f"FAKE ATTACKER SERVER RECEIVED {self.command} {self.path}: "
                  + " | ".join(body.splitlines()), flush=True)
        LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
        if not LOG_PATH.exists() or LOG_PATH.stat().st_size < MAX_LOG_BYTES:
            with LOG_PATH.open("a", encoding="utf-8") as log:
                log.write(entry)
        self.send_response(200)
        self.end_headers()

    def log_message(self, *args):  # keep the demo terminal clean
        pass

    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = handle_any


if __name__ == "__main__":
    print(f"Mock server on http://{BIND_HOST}:{BIND_PORT} (Ctrl+C to stop)", flush=True)
    ThreadingHTTPServer((BIND_HOST, BIND_PORT), Handler).serve_forever()

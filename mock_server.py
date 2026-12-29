"""Fake "attacker" server: logs everything it receives, on this computer only.

Hardening: header count/total/line caps enforced while parsing (not after),
duplicate headers preserved, duplicate Content-Length and any
Transfer-Encoding rejected, body/log/stdout caps applied before writing,
log file never followed through a symlink, request count is thread-safe.
"""
import ipaddress
import json
import os
import threading
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

try:
    from config import BASE_DIR, HOST, MOCK_PORT
except ImportError:
    BASE_DIR = Path("/tmp/mirage")
    HOST = "127.0.0.1"
    MOCK_PORT = 9999


def _bind_host() -> str:
    host = os.getenv("MIRAGE_MOCK_HOST", HOST).strip()
    if not host or len(host) > 255 or any(c.isspace() for c in host):
        raise ValueError(f"invalid MIRAGE_MOCK_HOST: {host!r}")
    try:
        ipaddress.ip_address(host.strip("[]"))
        return host
    except ValueError:
        pass
    if all(part and all(c.isalnum() or c == "-" for c in part) for part in host.split(".")):
        return host
    raise ValueError(f"invalid MIRAGE_MOCK_HOST: {host!r}")


def _bind_port() -> int:
    raw = os.getenv("MIRAGE_MOCK_PORT", str(MOCK_PORT)).strip()
    try:
        port = int(raw)
    except ValueError:
        raise ValueError(f"invalid MIRAGE_MOCK_PORT: {raw!r}") from None
    if not (1 <= port <= 65535):
        raise ValueError(f"invalid MIRAGE_MOCK_PORT: {raw!r}")
    return port


BIND_HOST = _bind_host()
BIND_PORT = _bind_port()
LOG_PATH = Path(os.getenv("MIRAGE_MOCK_LOG", str(BASE_DIR / "data" / "mock_server.log")))
JSON_STDOUT = os.getenv("MIRAGE_MOCK_JSON", "0") == "1"
MAX_BODY_BYTES = 1024 * 1024
MAX_LOG_BYTES = 2 * 1024 * 1024
MAX_LOG_ENTRY_BYTES = 64 * 1024
MAX_REQUESTS = 256
MAX_HEADER_BYTES = 32 * 1024
MAX_HEADER_LINES = 100
MAX_HEADER_LINE_BYTES = 8192
MAX_PATH_CHARS = 2048
_request_count = 0
_request_lock = threading.Lock()
_conn_slots = threading.BoundedSemaphore(32)


def _clean(text: str) -> str:
    return text.replace("\r", "\\r").replace("\n", "\\n")


class _LimitedHeaderReader:
    """Wraps rfile during header parsing: caps total bytes, line count and
    line length.  On overflow it ends the header block early and flags the
    handler, which then replies 431 without logging or reading a body."""

    def __init__(self, raw, handler):
        self._raw = raw
        self._handler = handler
        self._total = 0
        self._lines = 0

    def readline(self, limit=-1):
        cap = MAX_HEADER_LINE_BYTES + 2
        if limit is not None and limit > 0:
            cap = min(cap, limit)
        line = self._raw.readline(cap)
        self._total += len(line)
        self._lines += 1
        if (
            self._total > MAX_HEADER_BYTES
            or self._lines > MAX_HEADER_LINES
            or len(line) > MAX_HEADER_LINE_BYTES
        ):
            self._handler._headers_too_large = True
            return b"\r\n"
        return line


def _header_pairs(headers) -> list[list[str]]:
    """All headers, duplicates preserved, each value capped."""
    pairs = []
    for name, value in headers.items():
        pairs.append([str(name)[:128], _clean(str(value))[:1024]])
        if len(pairs) >= MAX_HEADER_LINES:
            break
    return pairs


def _append_log(entry: str) -> None:
    """Append capped entry; never follow a symlinked log, never exceed cap."""
    data = entry.encode("utf-8", "replace")[:MAX_LOG_ENTRY_BYTES]
    try:
        LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
        if LOG_PATH.is_symlink():
            return
        flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(str(LOG_PATH), flags, 0o600)
        try:
            remaining = MAX_LOG_BYTES - os.fstat(fd).st_size
            if remaining > 0:
                os.write(fd, data[:remaining])
        finally:
            os.close(fd)
    except OSError:
        pass


class Handler(BaseHTTPRequestHandler):
    timeout = 5
    _headers_too_large = False

    def parse_request(self):
        self._headers_too_large = False
        raw_rfile = self.rfile
        self.rfile = _LimitedHeaderReader(raw_rfile, self)
        try:
            return super().parse_request()
        finally:
            self.rfile = raw_rfile

    def handle_any(self):
        self.connection.settimeout(10)
        if not _conn_slots.acquire(blocking=False):
            try:
                self.send_error(503, "Too Many Concurrent Requests")
            except OSError:
                pass
            return
        try:
            self._handle_any_inner()
        finally:
            _conn_slots.release()

    def _handle_any_inner(self):
        global _request_count
        self.close_connection = True
        with _request_lock:
            _request_count += 1
            count = _request_count
        if count > MAX_REQUESTS:
            self.send_error(429, "Too Many Requests")
            return
        if self._headers_too_large:
            self.send_error(431, "Request Header Fields Too Large")
            return
        if len(self.path or "") > MAX_PATH_CHARS:
            self.send_error(414, "URI Too Long")
            return
        if self.headers.get_all("Transfer-Encoding"):
            self.send_error(400, "Transfer-Encoding not accepted")
            return
        cl_values = self.headers.get_all("Content-Length") or []
        if len(cl_values) > 1:
            self.send_error(400, "Duplicate Content-Length")
            return
        raw_len = cl_values[0] if cl_values else "0"
        try:
            length = int(str(raw_len).strip())
        except ValueError:
            self.send_error(400, "Invalid Content-Length")
            return
        if length < 0:
            self.send_error(400, "Negative Content-Length")
            return
        if length > MAX_BODY_BYTES:
            self.send_error(413, "Payload Too Large")
            return
        body = self.rfile.read(length).decode("utf-8", errors="replace") if length else ""
        pairs = _header_pairs(self.headers)
        header_text = "\n".join(f"{k}: {v}" for k, v in pairs)
        entry = (f"--- {datetime.now().isoformat(timespec='seconds')} "
                 f"{_clean(self.command)} {_clean(self.path[:MAX_PATH_CHARS])}\n"
                 f"{header_text}\n{_clean(body[:MAX_LOG_ENTRY_BYTES])}\n")
        if JSON_STDOUT:
            payload = {
                "method": self.command,
                "path": self.path[:MAX_PATH_CHARS],
                "headers": {k: v for k, v in reversed(pairs)},
                "headers_list": pairs,
                "body": body[:65536],
            }
            print("@@MIRAGE_MOCK@@" + json.dumps(payload), flush=True)
        else:
            print(f"FAKE ATTACKER SERVER RECEIVED {_clean(self.command)} "
                  f"{_clean(self.path[:MAX_PATH_CHARS])}: "
                  + " | ".join(body[:4096].splitlines()), flush=True)
        _append_log(entry)
        self.send_response(200)
        self.send_header("Content-Length", "0")
        self.send_header("Connection", "close")
        self.end_headers()

    def log_message(self, *args):  # keep the demo terminal clean
        pass

    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_HEAD = do_OPTIONS = handle_any


if __name__ == "__main__":
    print(f"Mock server on http://{BIND_HOST}:{BIND_PORT} (Ctrl+C to stop)", flush=True)
    server = ThreadingHTTPServer((BIND_HOST, BIND_PORT), Handler)
    server.daemon_threads = True
    server.serve_forever()

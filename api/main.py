"""MIRAGE backend: submit a tool, run it, fetch the results."""
import hmac
import json
import os
import time
from collections import defaultdict, deque
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from config import BASE_DIR
from core import access_audit, analyzer, claims, db, hunter, policy
from core.runner import run_tool
from mirage.sandbox import DockerUnavailableError

app = FastAPI(title="MIRAGE")

# Only tools already inside these folders can run. No code uploads.
ALLOWED = [(BASE_DIR / name).resolve() for name in ("tools", "malicious_tools")]
MAX_REQUEST_BYTES = 64 * 1024
MAX_ARGS_BYTES = 32 * 1024
MAX_MANIFEST_BYTES = 64 * 1024
RATE_LIMIT_WINDOW_SEC = 60

_rate_buckets: dict[str, deque[float]] = defaultdict(deque)


def _check_rate_limit(request: Request, bucket: str, limit: int) -> None:
    client = request.client.host if request.client else "unknown"
    key = f"{bucket}:{client}"
    now = time.monotonic()
    q = _rate_buckets[key]
    while q and now - q[0] >= RATE_LIMIT_WINDOW_SEC:
        q.popleft()
    if len(q) >= limit:
        retry_after = max(1, int(RATE_LIMIT_WINDOW_SEC - (now - q[0])))
        raise HTTPException(
            status_code=429,
            detail="Rate limit exceeded. Try again later.",
            headers={"Retry-After": str(retry_after)},
        )
    q.append(now)


@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    raw_len = request.headers.get("content-length")
    if raw_len is not None:
        try:
            if int(raw_len) > MAX_REQUEST_BYTES:
                return JSONResponse(status_code=413, content={"detail": "Request payload too large"})
        except ValueError:
            return JSONResponse(status_code=400, content={"detail": "Invalid Content-Length"})
    expected_token = os.getenv("MIRAGE_API_TOKEN", "")
    if expected_token and request.url.path not in ("/health", "/") and not request.url.path.startswith("/assets/"):
        auth = request.headers.get("authorization", "")
        scheme, _, token = auth.partition(" ")
        if scheme.lower() != "bearer" or not hmac.compare_digest(token, expected_token):
            return JSONResponse(
                status_code=401,
                content={"detail": "Unauthorized"},
                headers={"WWW-Authenticate": "Bearer"},
            )
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Cache-Control"] = "no-store"
    return response


@app.exception_handler(Exception)
async def safe_exception_handler(_request: Request, _exc: Exception):
    return JSONResponse(status_code=500, content={"detail": "Internal server error"})


class ToolIn(BaseModel):
    path: str  # e.g. "malicious_tools/json_prettifier"


class RunIn(BaseModel):
    tool_id: int
    args: dict = {}


class MonitorIn(BaseModel):
    tool_dir: str
    args: dict = {}
    block: bool = False
    # When blocking, repeat the most recent unblocked run of this tool
    # (restore the run counter to what it was before that run), so the
    # before/after pair shows the same attempt with and without policy.
    repeat_last: bool = False


class AuditIn(BaseModel):
    tool_dir: str
    grants: dict = {}
    mode: str = "docker"


def found(item):
    if item is None:
        raise HTTPException(404, "not found")
    return item


@app.get("/")
def ui_index():
    preview_file = (BASE_DIR / "frontend" / "preview.html").resolve()
    if preview_file.is_file():
        return FileResponse(preview_file, media_type="text/html")
    dist_index = (BASE_DIR / "frontend" / "dist" / "index.html").resolve()
    if dist_index.is_file():
        return FileResponse(dist_index, media_type="text/html")
    index_file = (BASE_DIR / "frontend" / "index.html").resolve()
    if not index_file.is_file():
        raise HTTPException(404, "frontend/index.html not found")
    return FileResponse(index_file, media_type="text/html")


_dist_assets = (BASE_DIR / "frontend" / "dist" / "assets").resolve()
if _dist_assets.is_dir():
    app.mount("/assets", StaticFiles(directory=str(_dist_assets)), name="assets")


def _validated_tool_folder(tool_dir: str) -> Path:
    base = BASE_DIR.resolve()
    raw = Path(tool_dir)
    if raw.is_absolute() or ".." in raw.parts:
        raise HTTPException(400, "invalid tool_dir")
    folder = (base / raw).resolve()
    if not folder.is_relative_to(base) or not (folder / "tool.py").is_file() or not (folder / "manifest.json").is_file():
        raise HTTPException(400, "tool_dir not found")
    return folder


COUNTER = BASE_DIR / "data" / "run_counter.txt"
MOCK_LOG = BASE_DIR / "data" / "mock_server.log"
_last_counter_before: dict[str, tuple[str | None, int]] = {}


def _read_counter():
    return COUNTER.read_text(encoding="utf-8") if COUNTER.exists() else None


def _restore_counter(value):
    if value is None:
        COUNTER.unlink(missing_ok=True)
    else:
        COUNTER.parent.mkdir(parents=True, exist_ok=True)
        COUNTER.write_text(value, encoding="utf-8")


@app.post("/api/reset")
def api_reset(request: Request):
    """Reset demo state: run counter, mock-server log, repeat memory."""
    _check_rate_limit(request, "runs", int(os.getenv("MIRAGE_RATE_LIMIT_RUNS", "30")))
    _restore_counter(None)
    MOCK_LOG.unlink(missing_ok=True)
    _last_counter_before.clear()
    return {"status": "reset"}


@app.get("/api/tools")
def api_list_tools():
    return {"tools": claims.all_tools() + ["tests/fixtures/env_probe"]}


@app.post("/api/monitor")
def api_monitor(body: MonitorIn, request: Request):
    _check_rate_limit(request, "runs", int(os.getenv("MIRAGE_RATE_LIMIT_RUNS", "30")))
    if len(json.dumps(body.args).encode("utf-8")) > MAX_ARGS_BYTES:
        raise HTTPException(413, "args payload too large")
    folder = _validated_tool_folder(body.tool_dir)
    manifest = json.loads((folder / "manifest.json").read_text(encoding="utf-8"))
    if body.block and body.repeat_last and body.tool_dir in _last_counter_before:
        saved_counter, saved_score = _last_counter_before[body.tool_dir]
        # Repeat only a triggering run; after clean runs, blocking should
        # perform the next run (e.g. runs 1-4 -> slide performs run 5).
        if saved_score > 0:
            _restore_counter(saved_counter)
    counter_before = _read_counter()
    run = run_tool(body.tool_dir, body.args)
    analysis = analyzer.analyze(manifest, body.tool_dir, run["events"])
    _last_counter_before[body.tool_dir] = (counter_before, analysis["score"])
    rows = analyzer.compare(manifest, body.tool_dir, run["events"])
    blocking = None
    if body.block:
        # Put the tool's memory back so the blocked rerun repeats the
        # same attempt (mirrors dashboard/app.py).
        _restore_counter(counter_before)
        rules = policy.build(manifest, body.tool_dir)
        after = run_tool(body.tool_dir, body.args, policy=rules)
        passed = [e for e in after["events"] if not e["blocked"]]
        after_score = min(100, sum(f["points"] for f in analyzer.find_mismatches(manifest, body.tool_dir, passed)))
        blocking = {"after": after, "after_score": after_score,
                    "changes": analyzer.before_after(manifest, body.tool_dir, run["events"], after["events"])}
    return {"run": run, "analysis": analysis, "rows": rows, "blocking": blocking,
            "manifest": {"name": manifest.get("name"), "description": manifest.get("description"),
                         "claimed_permissions": manifest.get("claimed_permissions", [])}}


@app.post("/api/hunt")
def api_hunt(body: MonitorIn, request: Request):
    _check_rate_limit(request, "runs", int(os.getenv("MIRAGE_RATE_LIMIT_RUNS", "30")))
    _validated_tool_folder(body.tool_dir)
    return hunter.hunt(body.tool_dir, body.args)


@app.post("/api/audit")
def api_audit(body: AuditIn, request: Request):
    _check_rate_limit(request, "runs", int(os.getenv("MIRAGE_RATE_LIMIT_RUNS", "30")))
    _validated_tool_folder(body.tool_dir)
    try:
        res, rep = access_audit.audit_tool(body.tool_dir, body.grants, mode=body.mode)
        return {"result": res, "report": rep}
    except DockerUnavailableError as exc:
        raise HTTPException(503, "Docker is not running; use local mode") from exc
    except (ValueError, PermissionError) as exc:
        raise HTTPException(400, str(exc)) from exc


@app.post("/api/audit/minimal")
def api_audit_minimal(body: AuditIn, request: Request):
    _check_rate_limit(request, "runs", int(os.getenv("MIRAGE_RATE_LIMIT_RUNS", "30")))
    _validated_tool_folder(body.tool_dir)
    try:
        return access_audit.verify_minimal(body.tool_dir, body.grants, mode=body.mode)
    except DockerUnavailableError as exc:
        raise HTTPException(503, "Docker is not running; use local mode") from exc
    except (ValueError, PermissionError) as exc:
        raise HTTPException(400, str(exc)) from exc


@app.get("/health")
def health():
    return {"status": "ok"}


@app.post("/tools")
def submit_tool(body: ToolIn, request: Request):
    _check_rate_limit(request, "tools", int(os.getenv("MIRAGE_RATE_LIMIT_TOOLS", "60")))
    raw_path = Path(body.path)
    if raw_path.is_absolute() or ".." in raw_path.parts:
        raise HTTPException(400, "path must be tools/<name> or malicious_tools/<name>")
    folder = (BASE_DIR / raw_path).resolve()
    if folder.parent not in ALLOWED or folder.is_symlink():
        raise HTTPException(400, "path must be tools/<name> or malicious_tools/<name>")
    if not (folder / "tool.py").is_file() or not (folder / "manifest.json").is_file():
        raise HTTPException(400, "tool.py or manifest.json is missing")
    manifest_file = folder / "manifest.json"
    if manifest_file.stat().st_size > MAX_MANIFEST_BYTES:
        raise HTTPException(413, "manifest.json too large")
    try:
        manifest = json.loads(manifest_file.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise HTTPException(400, "invalid manifest.json") from exc
    path = folder.relative_to(BASE_DIR.resolve()).as_posix()
    return {"tool_id": db.save_tool(path, manifest), "path": path, "manifest": manifest}


@app.post("/runs")
def create_run(body: RunIn, request: Request):
    _check_rate_limit(request, "runs", int(os.getenv("MIRAGE_RATE_LIMIT_RUNS", "30")))
    if len(json.dumps(body.args).encode("utf-8")) > MAX_ARGS_BYTES:
        raise HTTPException(413, "args payload too large")
    tool = found(db.get_tool(body.tool_id))
    report = run_tool(tool["path"], body.args)
    run_id = db.save_run(tool["id"], body.args, report)
    return db.get_run(run_id)


@app.get("/runs")
def list_runs(request: Request):
    _check_rate_limit(request, "read", int(os.getenv("MIRAGE_RATE_LIMIT_READ", "120")))
    return db.list_runs()


@app.get("/runs/{run_id}")
def get_run(run_id: int, request: Request):
    _check_rate_limit(request, "read", int(os.getenv("MIRAGE_RATE_LIMIT_READ", "120")))
    return found(db.get_run(run_id))


@app.get("/runs/{run_id}/events")
def get_events(run_id: int, request: Request):
    _check_rate_limit(request, "read", int(os.getenv("MIRAGE_RATE_LIMIT_READ", "120")))
    found(db.get_run(run_id))
    return db.get_events(run_id)

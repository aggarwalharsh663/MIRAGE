"""Cross-platform process-tree containment and truthful termination verification.

Containment hierarchy:
- Windows: Win32 Job Object (KILL_ON_JOB_CLOSE + ACTIVE_PROCESS, no breakaway).
- Linux (when delegated cgroup v2 is writable): dedicated per-execution cgroup v2.
- POSIX fallback: dedicated session/pgid + PPID/marker-env descendant tree scan.
"""
from __future__ import annotations

import os
import signal
import subprocess
import time
from pathlib import Path
from typing import Any

TERMINATION_REQUESTED = "termination_requested"
TERMINATION_IN_PROGRESS = "termination_in_progress"
TREE_TERMINATED = "tree_terminated"
TERMINATION_INCOMPLETE = "termination_incomplete"
CONTAINMENT_UNAVAILABLE = "containment_unavailable"

if os.name == "nt":
    import ctypes
    import ctypes.wintypes as wt

    _k32 = ctypes.WinDLL("kernel32", use_last_error=True)

    _JOB_OBJECT_LIMIT_ACTIVE_PROCESS = 0x00000008
    _JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000
    _JobObjectBasicAccountingInformation = 1
    _JobObjectExtendedLimitInformation = 9

    class _IO_COUNTERS(ctypes.Structure):
        _fields_ = [
            ("ReadOperationCount", ctypes.c_uint64),
            ("WriteOperationCount", ctypes.c_uint64),
            ("OtherOperationCount", ctypes.c_uint64),
            ("ReadTransferCount", ctypes.c_uint64),
            ("WriteTransferCount", ctypes.c_uint64),
            ("OtherTransferCount", ctypes.c_uint64),
        ]

    class _JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("PerProcessUserTimeLimit", ctypes.c_int64),
            ("PerJobUserTimeLimit", ctypes.c_int64),
            ("LimitFlags", wt.DWORD),
            ("MinimumWorkingSetSize", ctypes.c_size_t),
            ("MaximumWorkingSetSize", ctypes.c_size_t),
            ("ActiveProcessLimit", wt.DWORD),
            ("Affinity", ctypes.c_size_t),
            ("PriorityClass", wt.DWORD),
            ("SchedulingClass", wt.DWORD),
        ]

    class _JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("BasicLimitInformation", _JOBOBJECT_BASIC_LIMIT_INFORMATION),
            ("IoInfo", _IO_COUNTERS),
            ("ProcessMemoryLimit", ctypes.c_size_t),
            ("JobMemoryLimit", ctypes.c_size_t),
            ("PeakProcessMemoryUsed", ctypes.c_size_t),
            ("PeakJobMemoryUsed", ctypes.c_size_t),
        ]

    class _JOBOBJECT_BASIC_ACCOUNTING_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("TotalUserTime", ctypes.c_int64),
            ("TotalKernelTime", ctypes.c_int64),
            ("ThisPeriodTotalUserTime", ctypes.c_int64),
            ("ThisPeriodTotalKernelTime", ctypes.c_int64),
            ("TotalPageFaultCount", wt.DWORD),
            ("TotalProcesses", wt.DWORD),
            ("ActiveProcesses", wt.DWORD),
            ("TotalTerminatedProcesses", wt.DWORD),
        ]

    _k32.CreateJobObjectW.argtypes = [wt.LPVOID, wt.LPCWSTR]
    _k32.CreateJobObjectW.restype = wt.HANDLE
    _k32.SetInformationJobObject.argtypes = [wt.HANDLE, ctypes.c_int, wt.LPVOID, wt.DWORD]
    _k32.SetInformationJobObject.restype = wt.BOOL
    _k32.AssignProcessToJobObject.argtypes = [wt.HANDLE, wt.HANDLE]
    _k32.AssignProcessToJobObject.restype = wt.BOOL
    _k32.TerminateJobObject.argtypes = [wt.HANDLE, wt.UINT]
    _k32.TerminateJobObject.restype = wt.BOOL
    _k32.QueryInformationJobObject.argtypes = [wt.HANDLE, ctypes.c_int, wt.LPVOID, wt.DWORD, ctypes.POINTER(wt.DWORD)]
    _k32.QueryInformationJobObject.restype = wt.BOOL
    _k32.CloseHandle.argtypes = [wt.HANDLE]
    _k32.CloseHandle.restype = wt.BOOL


def _find_posix_cgroup_parent() -> Path | None:
    """Return a writable cgroup v2 directory if available on Linux."""
    if os.name == "nt":
        return None
    try:
        self_cg = Path("/proc/self/cgroup")
        if not self_cg.is_file():
            return None
        for line in self_cg.read_text(encoding="utf-8", errors="replace").splitlines():
            parts = line.split(":", 2)
            if len(parts) == 3 and parts[0] == "0":
                rel = parts[2].lstrip("/")
                cand = Path("/sys/fs/cgroup") / rel
                parent = cand.parent if cand.name else Path("/sys/fs/cgroup")
                if os.access(parent, os.W_OK | os.X_OK):
                    return parent
    except OSError:
        return None
    return None


def _posix_pid_starttime(pid: int) -> str | None:
    """Return /proc/<pid>/stat starttime token (field 22) to guard against PID reuse."""
    try:
        stat = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8", errors="replace")
        rparen = stat.rfind(")")
        if rparen == -1:
            return None
        fields = stat[rparen + 2:].split()
        if len(fields) >= 20:
            return fields[19]
    except OSError:
        return None
    return None


def _posix_descendant_pids(root_pid: int, tree_marker: str = "") -> set[int]:
    """Enumerate live (non-zombie) descendant PIDs via /proc (PPID walk + _MIRAGE_TREE_ID marker) or ps."""
    found: set[int] = set()
    proc_root = Path("/proc")
    if proc_root.is_dir():
        ppid_map: dict[int, int] = {}
        zombies: set[int] = set()
        for entry in proc_root.iterdir():
            if not entry.name.isdigit():
                continue
            pid = int(entry.name)
            try:
                stat = (entry / "stat").read_text(encoding="utf-8", errors="replace")
                rparen = stat.rfind(")")
                if rparen != -1:
                    fields = stat[rparen + 2:].split()
                    if len(fields) >= 2:
                        if fields[0] == "Z":
                            zombies.add(pid)
                            continue
                        ppid_map[pid] = int(fields[1])
                if tree_marker:
                    env_bytes = (entry / "environ").read_bytes()
                    if f"_MIRAGE_TREE_ID={tree_marker}".encode("utf-8") in env_bytes:
                        found.add(pid)
            except OSError:
                continue
        frontier = {root_pid}
        while frontier:
            nxt = {p for p, pp in ppid_map.items() if pp in frontier and p not in found}
            found |= nxt
            frontier = nxt
        found -= zombies
        found.discard(root_pid)
        return found
    try:
        res = subprocess.run(["ps", "-eo", "pid=,ppid="], capture_output=True, text=True, timeout=2)
        ppid_map = {}
        for line in res.stdout.splitlines():
            parts = line.split()
            if len(parts) == 2 and parts[0].isdigit() and parts[1].isdigit():
                ppid_map[int(parts[0])] = int(parts[1])
        frontier = {root_pid}
        while frontier:
            nxt = {p for p, pp in ppid_map.items() if pp in frontier and p not in found}
            found |= nxt
            frontier = nxt
        found.discard(root_pid)
    except Exception:
        pass
    return found


class ProcessTree:
    """Manages a dedicated containment boundary for a subprocess and all its descendants."""

    def __init__(self, active_process_limit: int = 64, tree_id: str = ""):
        self.proc: subprocess.Popen[Any] | None = None
        self.tree_id = tree_id
        self.status: str = "init"
        self.containment_mode: str = CONTAINMENT_UNAVAILABLE
        self.containment_guarantee: str = "none"
        self._contained: bool = False
        self._job: int | None = None
        self._pgid: int | None = None
        self._cgroup_dir: Path | None = None
        self._tracked_pids: set[int] = set()
        self._tracked_starttimes: dict[int, str] = {}
        self._closed = False
        self._active_limit = active_process_limit

        if os.name == "nt":
            job = _k32.CreateJobObjectW(None, None)
            if not job:
                raise OSError(ctypes.get_last_error(), "CreateJobObjectW failed")
            info = _JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
            info.BasicLimitInformation.LimitFlags = (
                _JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | _JOB_OBJECT_LIMIT_ACTIVE_PROCESS
            )
            info.BasicLimitInformation.ActiveProcessLimit = active_process_limit
            if not _k32.SetInformationJobObject(
                job, _JobObjectExtendedLimitInformation, ctypes.byref(info), ctypes.sizeof(info)
            ):
                err = ctypes.get_last_error()
                _k32.CloseHandle(job)
                raise OSError(err, "SetInformationJobObject failed")
            self._job = job
            self.containment_mode = "win32_job_object"
            self.containment_guarantee = "kernel_job_object"
        else:
            cg_parent = _find_posix_cgroup_parent()
            if cg_parent is not None and tree_id:
                cg_dir = cg_parent / f"mirage_{tree_id}"
                try:
                    cg_dir.mkdir(exist_ok=True)
                    self._cgroup_dir = cg_dir
                    self.containment_mode = "cgroup_v2"
                    self.containment_guarantee = "kernel_cgroup_v2"
                except OSError:
                    self._cgroup_dir = None
            if self._cgroup_dir is None:
                self.containment_mode = "posix_pgid_tree_scan"
                self.containment_guarantee = "best_effort_posix_scan"

    def popen_kwargs(self, timeout: int | float = 30) -> dict[str, Any]:
        """Return platform-specific Popen keyword arguments to isolate the process tree."""
        if os.name == "nt":
            return {"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP}
        def _posix_preexec() -> None:
            try:
                import resource
                mem_bytes = 1024 * 1024 * 1024  # 1 GiB virtual address cap
                cpu_secs = max(5, int(timeout) + 5)
                for lim, val in (
                    (resource.RLIMIT_AS, (mem_bytes, mem_bytes)),
                    (resource.RLIMIT_CPU, (cpu_secs, cpu_secs)),
                    (resource.RLIMIT_NOFILE, (256, 256)),
                ):
                    try:
                        cur_soft, cur_hard = resource.getrlimit(lim)
                        new_soft = min(val[0], cur_hard) if cur_hard != resource.RLIM_INFINITY else val[0]
                        new_hard = min(val[1], cur_hard) if cur_hard != resource.RLIM_INFINITY else val[1]
                        resource.setrlimit(lim, (new_soft, new_hard))
                    except (ValueError, OSError):
                        pass
            except Exception:
                pass
        return {"start_new_session": True, "preexec_fn": _posix_preexec}

    def attach(self, proc: subprocess.Popen[Any]) -> None:
        """Bind a freshly spawned Popen process into the containment boundary."""
        self.proc = proc
        self.status = "active"
        if os.name == "nt":
            if self._job:
                if not _k32.AssignProcessToJobObject(self._job, int(proc._handle)):
                    if proc.poll() is None:
                        self._contained = False
                        self.containment_mode = CONTAINMENT_UNAVAILABLE
                        self.containment_guarantee = "none"
                        raise OSError(ctypes.get_last_error(), "AssignProcessToJobObject failed")
                self._contained = True
            else:
                self._contained = False
                self.containment_guarantee = "none"
        else:
            self._pgid = proc.pid
            self._tracked_pids.add(proc.pid)
            st = _posix_pid_starttime(proc.pid)
            if st is not None:
                self._tracked_starttimes[proc.pid] = st
            if self._cgroup_dir is not None:
                try:
                    (self._cgroup_dir / "cgroup.procs").write_text(str(proc.pid), encoding="utf-8")
                    self._contained = True
                    return
                except OSError:
                    self._cgroup_dir = None
                    self.containment_mode = "posix_pgid_tree_scan"
                    self.containment_guarantee = "best_effort_posix_scan"
            self._contained = True

    def active_count(self) -> int:
        """Return the number of active processes remaining in the containment unit (0 when empty)."""
        if os.name == "nt":
            if not self._job or not self._contained:
                return 0 if (self.proc is None or self.proc.poll() is not None) else 1
            acc = _JOBOBJECT_BASIC_ACCOUNTING_INFORMATION()
            if _k32.QueryInformationJobObject(
                self._job, _JobObjectBasicAccountingInformation, ctypes.byref(acc), ctypes.sizeof(acc), None
            ):
                return int(acc.ActiveProcesses)
            return 1  # fail closed if query fails
        if self._cgroup_dir is not None:
            try:
                pids = [p for p in (self._cgroup_dir / "cgroup.procs").read_text(encoding="utf-8").splitlines() if p.strip()]
                return len(pids)
            except OSError:
                return 1
        alive = 0
        if self._pgid is not None:
            try:
                os.killpg(self._pgid, 0)
                alive += 1
            except ProcessLookupError:
                pass
            except PermissionError:
                alive += 1
        if self.proc is not None:
            for dpid in _posix_descendant_pids(self.proc.pid, self.tree_id):
                self._tracked_pids.add(dpid)
                if dpid not in self._tracked_starttimes:
                    st = _posix_pid_starttime(dpid)
                    if st is not None:
                        self._tracked_starttimes[dpid] = st
        for pid in list(self._tracked_pids):
            if pid == (self.proc.pid if self.proc else None) and self.proc and self.proc.poll() is not None:
                self._tracked_pids.discard(pid)
                continue
            expected_st = self._tracked_starttimes.get(pid)
            if expected_st is not None:
                cur_st = _posix_pid_starttime(pid)
                if cur_st is not None and cur_st != expected_st:
                    self._tracked_pids.discard(pid)
                    continue
            try:
                os.kill(pid, 0)
                alive += 1
            except ProcessLookupError:
                self._tracked_pids.discard(pid)
            except PermissionError:
                alive += 1
        return alive

    def terminate(self, grace_timeout: float = 0.3, wait_timeout: float = 2.0) -> dict[str, Any]:
        """Terminate the entire process tree and return truthful containment-verified status."""
        self.status = TERMINATION_REQUESTED
        if not self._contained:
            if self.proc is not None and self.proc.poll() is None:
                self.proc.kill()
                try:
                    self.proc.wait(timeout=wait_timeout)
                except subprocess.TimeoutExpired:
                    pass
            self.status = CONTAINMENT_UNAVAILABLE
            return {
                "status": self.status,
                "tree_terminated": False,
                "remaining": self.active_count(),
                "containment_mode": self.containment_mode,
                "containment_guarantee": self.containment_guarantee,
            }

        self.status = TERMINATION_IN_PROGRESS
        if os.name == "nt":
            if self._job:
                _k32.TerminateJobObject(self._job, 124)
            elif self.proc is not None and self.proc.poll() is None:
                self.proc.kill()
        elif self._cgroup_dir is not None:
            kill_file = self._cgroup_dir / "cgroup.kill"
            if kill_file.exists():
                try:
                    kill_file.write_text("1", encoding="utf-8")
                except OSError:
                    pass
            for sig in (signal.SIGTERM, signal.SIGKILL):
                try:
                    pids = [int(p) for p in (self._cgroup_dir / "cgroup.procs").read_text(encoding="utf-8").splitlines() if p.strip().isdigit()]
                except OSError:
                    pids = []
                if not pids:
                    break
                for pid in pids:
                    try:
                        os.kill(pid, sig)
                    except ProcessLookupError:
                        pass
                if sig == signal.SIGTERM:
                    time.sleep(min(grace_timeout, 0.2))
        else:
            if self.proc is not None:
                self._tracked_pids |= _posix_descendant_pids(self.proc.pid, self.tree_id)
            if self._pgid is not None:
                try:
                    os.killpg(self._pgid, signal.SIGTERM)
                except ProcessLookupError:
                    pass
            for pid in list(self._tracked_pids):
                try:
                    os.kill(pid, signal.SIGTERM)
                except ProcessLookupError:
                    pass
            deadline = time.monotonic() + grace_timeout
            while time.monotonic() < deadline and self.active_count() > 0:
                if self.proc is not None:
                    self.proc.poll()
                time.sleep(0.02)
            if self.proc is not None:
                self._tracked_pids |= _posix_descendant_pids(self.proc.pid, self.tree_id)
            if self._pgid is not None:
                try:
                    os.killpg(self._pgid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
            for pid in list(self._tracked_pids):
                try:
                    os.kill(pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass

        if self.proc is not None:
            try:
                self.proc.wait(timeout=wait_timeout)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                try:
                    self.proc.wait(timeout=1.0)
                except subprocess.TimeoutExpired:
                    pass

        deadline = time.monotonic() + wait_timeout
        remaining = self.active_count()
        while remaining > 0 and time.monotonic() < deadline:
            if os.name == "nt" and self._job:
                _k32.TerminateJobObject(self._job, 124)
            elif os.name != "nt" and self._cgroup_dir is not None:
                try:
                    for p in (self._cgroup_dir / "cgroup.procs").read_text(encoding="utf-8").splitlines():
                        if p.strip().isdigit():
                            os.kill(int(p), signal.SIGKILL)
                except OSError:
                    pass
            elif os.name != "nt":
                if self._pgid is not None:
                    try:
                        os.killpg(self._pgid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                for pid in list(self._tracked_pids):
                    try:
                        os.kill(pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
            time.sleep(0.02)
            remaining = self.active_count()

        if remaining == 0 and self.containment_guarantee in ("kernel_job_object", "kernel_cgroup_v2"):
            self.status = TREE_TERMINATED
            verified_clean = True
        else:
            # Best-effort POSIX scan without cgroup v2 cannot prove double-fork/setsid/scrubbed-env
            # descendants are dead; never falsely claim tree_terminated=True.
            self.status = TERMINATION_INCOMPLETE
            verified_clean = False
        return {
            "status": self.status,
            "tree_terminated": verified_clean,
            "remaining": remaining,
            "containment_mode": self.containment_mode,
            "containment_guarantee": self.containment_guarantee,
        }

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        if os.name == "nt" and self._job:
            _k32.CloseHandle(self._job)
            self._job = None
        if self._cgroup_dir is not None:
            try:
                self._cgroup_dir.rmdir()
            except OSError:
                pass
            self._cgroup_dir = None

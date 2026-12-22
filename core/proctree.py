"""Cross-platform process-tree containment and termination (Win32 Job Objects / POSIX pgid)."""
from __future__ import annotations

import os
import signal
import subprocess
import time
from typing import Any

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


class ProcessTree:
    """Manages a dedicated containment boundary for a subprocess and all its descendants."""

    def __init__(self, active_process_limit: int = 64):
        self.proc: subprocess.Popen[Any] | None = None
        self._job: int | None = None
        self._pgid: int | None = None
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

    def popen_kwargs(self) -> dict[str, Any]:
        """Return platform-specific Popen keyword arguments to isolate the process tree."""
        if os.name == "nt":
            return {"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP}
        return {"start_new_session": True}

    def attach(self, proc: subprocess.Popen[Any]) -> None:
        """Bind a freshly spawned Popen process into the containment boundary."""
        self.proc = proc
        if os.name == "nt":
            if self._job:
                if not _k32.AssignProcessToJobObject(self._job, int(proc._handle)):
                    # If the process already exited before attach, poll() will not be None.
                    if proc.poll() is None:
                        raise OSError(ctypes.get_last_error(), "AssignProcessToJobObject failed")
        else:
            self._pgid = proc.pid

    def active_count(self) -> int:
        """Return the number of active processes remaining in the tree (0 when clean)."""
        if os.name == "nt":
            if not self._job:
                return 0 if (self.proc is None or self.proc.poll() is not None) else 1
            acc = _JOBOBJECT_BASIC_ACCOUNTING_INFORMATION()
            if _k32.QueryInformationJobObject(
                self._job, _JobObjectBasicAccountingInformation, ctypes.byref(acc), ctypes.sizeof(acc), None
            ):
                return int(acc.ActiveProcesses)
            return 0 if (self.proc is None or self.proc.poll() is not None) else 1
        if self._pgid is None:
            return 0
        try:
            os.killpg(self._pgid, 0)
            return 1
        except ProcessLookupError:
            return 0
        except PermissionError:
            return 1

    def terminate(self, grace_timeout: float = 0.3, wait_timeout: float = 2.0) -> tuple[bool, int]:
        """Terminate the entire process tree, escalating to forced kill if needed.

        Returns (all_terminated, remaining_active_count).
        """
        if os.name == "nt":
            if self._job:
                _k32.TerminateJobObject(self._job, 124)
            elif self.proc is not None and self.proc.poll() is None:
                self.proc.kill()
        else:
            if self._pgid is not None:
                try:
                    os.killpg(self._pgid, signal.SIGTERM)
                except ProcessLookupError:
                    pass
                deadline = time.monotonic() + grace_timeout
                while time.monotonic() < deadline and self.active_count() > 0:
                    if self.proc is not None:
                        self.proc.poll()
                    time.sleep(0.02)
                if self.active_count() > 0:
                    try:
                        os.killpg(self._pgid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
            elif self.proc is not None and self.proc.poll() is None:
                self.proc.kill()

        # Reap direct child and verify no descendant remains active.
        if self.proc is not None:
            try:
                self.proc.wait(timeout=wait_timeout)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=1.0)

        deadline = time.monotonic() + wait_timeout
        remaining = self.active_count()
        while remaining > 0 and time.monotonic() < deadline:
            if os.name == "nt" and self._job:
                _k32.TerminateJobObject(self._job, 124)
            elif os.name != "nt" and self._pgid is not None:
                try:
                    os.killpg(self._pgid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
            time.sleep(0.02)
            remaining = self.active_count()
        return (remaining == 0, remaining)

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        if os.name == "nt" and self._job:
            _k32.CloseHandle(self._job)
            self._job = None

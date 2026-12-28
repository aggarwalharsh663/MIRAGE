# MIRAGE — Out-of-Process Host Telemetry Design (Linux)

> **Status:** Design document only — **not yet implemented or runtime-verified.**
> Currently, `mode="local"` is `advisory_in_process` and `mode="docker"` records
> container-authored events (`container_event_authenticity="container_authored_unverified"`).

## Goal

Eliminate reliance on in-process Python hooks (`sys.addaudithook`) and container-writable
`/out/events.jsonl` for security-critical evidence so hostile code executing inside the
monitored tool (including arbitrary Python, `gc.get_objects()`, `ctypes`, raw syscalls,
and child/grandchild processes) cannot suppress, modify, or forge events.

## Target Architecture (Host-Side Observer)

```text
Host Supervisor (trusted, holds HMAC key + monotonic seq)
 ├── launches isolated container / cgroup v2 sandbox
 ├── attaches out-of-process observer BEFORE tool exec:
 │     Option A (preferred): eBPF tracepoints / LSM (Linux >= 5.10, BTF)
 │     Option B (simpler CI): host-side strace / ptrace wrapper outside PID ns
 ├── collects syscall events over kernel ring buffer / host pipe (unwritable by tool)
 ├── correlates host mock-server HTTP requests by container src IP + nonce/timestamp
 └── signs final events.evidence.jsonl with host-only HMAC key
```

## Event Sources & Trust Upgrade Criteria

Only events emitted by the host-side observer (never by the container or tool process)
may be tagged:
- `event_authenticity: "host_authenticated"`
- `events_unforgeable: true`
- `events_authenticated: true` (computed by `core.evidence_model.project_trust_fields`)

Required syscalls / tracepoints:
1. **File access:** `openat`, `openat2`, `creat`, `renameat*`, `unlinkat`, `symlinkat`, `linkat` (resolve relative to `dirfd` and mount namespace).
2. **Process lifecycle:** `clone`, `clone3`, `fork`, `vfork`, `execve`, `execveat`, `exit_group` (track full PID/PPID tree so children and grandchildren cannot escape monitoring).
3. **Network activity:** `connect`, `sendto`, `sendmsg`, `bind`, `listen` (plus host-side mock-server logs matched on exact `(host, port, path)`).
4. **SQLite / native libs:** automatically covered by kernel `openat*` tracepoints — no reliance on Python `sqlite3` proxies or `sys.audit`.

## Fail-Closed Rules

- If the observer fails to attach, drops events (ring-buffer overflow), or dies before tool exit, mark `evidence_completeness: "incomplete"` and `evidence_verified: false`.
- Keep `/out/events.jsonl` (if retained for diagnostics) strictly labelled `container_authored_unverified` and never merge it into `host_authenticated` counts.
- Refuse `external` / `multi-tenant` runs that request unforgeable non-network telemetry when the host observer is unavailable.

## Verification Plan (Linux Host Required)

Re-run all existing MIRAGE exploits against the host-observed mode:
1. All-7-cell closure manipulation + restore (`core/monitor.py`).
2. `ctypes` `libc.open()` decoy read and `/out/events.jsonl` forgery.
3. Policy-allowed `/bin/cat ~/.env` child and grandchild reads.
4. SQLite `execute.__self__` → `set_authorizer(None)` → `ATTACH DATABASE`.
5. Observer ring-buffer overflow and `SIGKILL` of the observer mid-run.

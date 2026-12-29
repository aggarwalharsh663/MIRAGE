"""Categorized adversarial security-boundary regression suite for MIRAGE.

Organized by security boundary so auditors can run targeted checks directly:
    python -m unittest tests.test_security_boundaries -v

Note:
- These tests cover unit, integration, and in-process adversarial checks.
- Live Docker container isolation tests live in tests/test_docker_mode.py and
  require a running Linux Docker daemon (CI runs them on ubuntu-latest).
- In-process Python tests (mode='local') verify honest advisory downgrade
  behavior, NOT OS-enforced isolation against arbitrary hostile Python.
"""
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from api import main as api_main
from api import security as api_sec
import container_runner
from core import access_audit, db, evidence_model, hunter, local_run, monitor, policy, redact
from evaluation import run_eval
from mirage import sandbox as sb


class EvidenceModelBoundaryTests(unittest.TestCase):
    """Verify strict tri-state status and non-escalation across all consumers."""

    def test_missing_or_non_bool_evidence_never_becomes_verified(self):
        for payload in (
            None,
            "bad",
            {},
            {"evidence_verified": None},
            {"evidence_verified": "true"},
            {"evidence_verified": "verified"},
            {"evidence_verified": 1},
            {"evidence_verified": 0},
            {"evidence_verified": []},
        ):
            self.assertEqual(evidence_model.evidence_bool_status(payload), "unknown", repr(payload))
            self.assertEqual(run_eval._evidence_status(payload), "unknown", repr(payload))
            proj = evidence_model.project_trust_fields(payload)
            self.assertFalse(proj["evidence_verified"])
            self.assertFalse(proj["events_authenticated"])

    def test_snapshot_integrity_never_implies_event_authenticity(self):
        snap_only = {
            "evidence_verified": True,
            "snapshot_integrity_verified": True,
            "events_unforgeable": False,
            "event_authenticity": "container_authored_unverified",
            "evidence_completeness": "complete_snapshot_only",
        }
        report = access_audit.build_report(
            "tools/demo_tool",
            {"env": {}, "files": [], "network": []},
            [],
            needed={"env": [], "files": [], "network": [], "source": "manifest"},
            run_result=snap_only,
        )
        self.assertTrue(report["snapshot_integrity_verified"])
        self.assertFalse(report["events_authenticated"])
        self.assertEqual(report["event_authenticity"], "container_authored_unverified")

        with patch.object(local_run, "run_tool", return_value={**snap_only, "result": {}, "error": None, "events": []}):
            lr = local_run.run_local("tools/json_prettifier", 0, {"env": {}, "files": [], "network": []})
        self.assertFalse(lr["events_authenticated"])
        self.assertEqual(lr["evidence_completeness"], "complete_snapshot_only")

        with patch.object(hunter, "run_tool", return_value={**snap_only, "events": [], "error": None, "timed_out": False}), \
             patch.object(hunter, "MAX_RUNS", 1), \
             patch.object(hunter, "ENV_TESTS", []), \
             patch.object(hunter, "DATE_TESTS", []):
            hres = hunter.hunt("tools/json_prettifier")
        self.assertFalse(hres["rows"][0]["events_authenticated"])


class DockerReconciliationBoundaryTests(unittest.TestCase):
    """Verify exact Docker mock-request count, host:port, and path reconciliation."""

    def test_rejects_extra_forged_and_unobserved_events(self):
        observed = [{"path": "/a"}, {"path": "/b"}]
        ok, reason = sb._reconcile_mock_requests(
            observed,
            [{"type": "net_connect", "target": "('mock-server', 9999)"}] * 4,
        )
        self.assertFalse(ok)
        self.assertIn("observed=2:reported=4", reason)

        ok, reason = sb._reconcile_mock_requests(
            [],
            [{"type": "net_connect", "target": "('mock-server', 9999)"}],
        )
        self.assertFalse(ok)
        self.assertIn("observed=0:reported=1", reason)

        # Default require_paths=True fails closed when host/port-only events omit URL paths.
        ok, reason = sb._reconcile_mock_requests(
            observed,
            [{"type": "net_connect", "target": "('mock-server', 9999)"}] * 2,
        )
        self.assertFalse(ok)
        self.assertEqual(reason, "mock_request_paths_missing")

        # Unexpected non-mock destination (evil.example:443) must NEVER be ignored.
        ok, reason = sb._reconcile_mock_requests(
            [],
            [{"type": "net_connect", "target": "evil.example:443"}],
        )
        self.assertFalse(ok)
        self.assertIn("unexpected_net_connect_event:count=1", reason)

        ok, reason = sb._reconcile_mock_requests(
            [{"path": "/a"}],
            [
                {"type": "net_connect", "target": "http://mock-server:9999/a"},
                {"type": "net_connect", "target": "evil.example:443"},
            ],
        )
        self.assertFalse(ok)
        self.assertIn("unexpected_net_connect_event:count=1", reason)


class SQLiteBoundaryAndMigrationTests(unittest.TestCase):
    """Verify strict SQLite config parsing and atomic quoted-COLLATE refusal."""

    def test_strict_config_and_profile_override(self):
        base = {"MIRAGE_DENY_SQLITE_LOCAL": "", "MIRAGE_DEPLOYMENT_PROFILE": "local", "MIRAGE_REQUIRE_DOCKER": "0"}
        with patch.dict(os.environ, base, clear=False):
            self.assertEqual(monitor.effective_sqlite_local_mode(), "advisory_allowed")
            with patch.dict(os.environ, {"MIRAGE_DENY_SQLITE_LOCAL": "maybe"}):
                with self.assertRaises(ValueError):
                    monitor.effective_sqlite_local_mode()
            with patch.dict(os.environ, {"MIRAGE_DEPLOYMENT_PROFILE": "external", "MIRAGE_DENY_SQLITE_LOCAL": "0"}):
                self.assertEqual(monitor.effective_sqlite_local_mode(), "denied_strict_profile")

    def test_quoted_collate_refused_atomically(self):
        for col_ddl in ('tag TEXT COLLATE "NOCASE"', "tag TEXT COLLATE [NOCASE]", "tag TEXT COLLATE `NOCASE`"):
            with tempfile.TemporaryDirectory() as td:
                dbp = Path(td) / "legacy.db"
                con = sqlite3.connect(dbp)
                con.execute(
                    "CREATE TABLE tools ("
                    "id INTEGER PRIMARY KEY, path TEXT NOT NULL UNIQUE, "
                    f"manifest TEXT, tenant_id TEXT NOT NULL DEFAULT 'default', {col_ddl})"
                )
                con.execute("INSERT INTO tools (path, manifest, tag) VALUES ('t/a', '{}', 'Alpha')")
                con.commit()
                before_sql = con.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name='tools'").fetchone()[0]
                con.close()
                with patch.object(db, "DB_PATH", dbp):
                    with self.assertRaises(RuntimeError):
                        with db.connect():
                            pass
                con = sqlite3.connect(dbp)
                after_sql = con.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name='tools'").fetchone()[0]
                con.close()
                self.assertEqual(after_sql, before_sql)


class ProvenanceAndAPIBoundaryTests(unittest.TestCase):
    """Verify anti-forgery provenance summary, default headers, and exact path matching."""

    def test_forged_host_label_and_exact_route_boundaries(self):
        summary = api_main._events_provenance_summary([
            {"event": "host_mock_request", "target": "POST /exfil", "host_authenticated": True},
        ])
        self.assertEqual(summary["host_observed_events"], 0)
        self.assertEqual(summary["unauthenticated_host_label_events"], 1)
        self.assertFalse(summary["all_events_host_authenticated"])

        self.assertTrue(api_main._path_needs_trust_headers("/runs"))
        self.assertTrue(api_main._path_needs_trust_headers("/runs/1/events"))
        self.assertFalse(api_main._path_needs_trust_headers("/runsXYZ"))
        self.assertFalse(api_main._path_needs_trust_headers("/runs-other"))

        client = TestClient(api_main.app, base_url="http://127.0.0.1:8000")
        tok = api_sec.issue_token("boundary-tester", ("read",))
        hdrs = {"Authorization": f"Bearer {tok}"}
        with patch.object(api_main.db, "get_run", return_value={"id": 1}), \
             patch.object(api_main.db, "get_events", return_value=[{"event": "host_mock_request", "target": "GET /x"}]):
            resp = client.get("/runs/1/events", headers=hdrs)
            self.assertEqual(resp.status_code, 200)
            self.assertEqual(resp.headers["x-mirage-host-observed-events"], "0")
            self.assertEqual(resp.headers["x-mirage-unauthenticated-host-label-events"], "1")
            self.assertEqual(resp.headers["x-mirage-all-events-host-authenticated"], "false")


class RedactionBoundaryTests(unittest.TestCase):
    """Verify unbounded trailing-s redaction without over-redacting harmless keys."""

    def test_unbounded_trailing_s_and_benign_keys(self):
        sentinel = "S3CR3T_BOUNDARY_VALUE"
        key = "credentials_list" + ("s" * 12)
        self.assertNotIn(sentinel, str(redact.redact_value({key: sentinel})))
        self.assertNotIn(sentinel, redact.redact_text(f"{key}={sentinel}"))
        self.assertEqual(redact.redact_value({"user_lists": "keep"})["user_lists"], "keep")

    def test_format_process_event_preserves_quoted_paths_with_spaces(self):
        out = redact.format_process_event(
            "subprocess.Popen",
            (None, '"C:\\Program Files\\Git\\cmd\\git.EXE" --secret-token=ABC123', None),
        )
        self.assertIn("git.EXE", out)
        self.assertNotIn("ABC123", out)
        self.assertIn("[REDACTED]", out)
        out_cp = redact.format_process_event(
            "_winapi.CreateProcess",
            (None, '"C:\\Program Files\\Git\\cmd\\git.EXE" --version', None),
        )
        self.assertIn("git.EXE", out_cp)
        self.assertNotIn("--version", out_cp)


class C6c47b1FixRegressionTests(unittest.TestCase):
    """Regressions for the c6c47b1 remaining-items fix pass, incl. neighbours."""

    SENTINEL = "SENTINELXYZ"

    def test_unmatched_quote_never_leaks_arguments(self):
        for cmd in (
            f'"prog {self.SENTINEL}',
            f"'prog {self.SENTINEL}",
            f'"C:\\Program Files\\git.exe {self.SENTINEL}',
            f'"prog \\" {self.SENTINEL}',
            f'" {self.SENTINEL}',
        ):
            for fmt in (redact.format_process_event, container_runner._format_process_event):
                out = fmt("os.system", (cmd,))
                self.assertNotIn(self.SENTINEL, out, (fmt, cmd, out))
        # Empty / quote-only inputs stay empty, no crash.  Use a sentinel
        # that is not a substring of the mirage:args_denied marker itself
        # (plain "arg" false-positives on that marker).
        leak_sentinel = "ARGLEAKSENTINEL"
        for cmd in ("", " ", '"', "'", '""', "''", f'"" {leak_sentinel}',
                    f'" {leak_sentinel}'):
            for fmt in (redact.format_process_event, container_runner._format_process_event):
                self.assertNotIn(leak_sentinel, fmt("os.system", (cmd,)), (fmt, cmd))

    def test_quoted_spaced_path_preserved_and_glued_quote_not_split(self):
        out = redact.format_process_event(
            "subprocess.Popen", ('"C:\\Program Files\\Git\\cmd\\git.EXE" --version',))
        self.assertIn("C:\\\\Program Files\\\\Git\\\\cmd\\\\git.EXE", out)
        self.assertNotIn("--version", out)
        out_c = container_runner._format_process_event(
            "os.system", ('"C:\\Program Files\\Git\\cmd\\git.EXE" --version',))
        self.assertIn("git.EXE", out_c)
        self.assertNotIn("--version", out_c)
        # "git"evil is one shell word, not git.
        out_g = redact.format_process_event("os.system", ('"git"evil status',))
        self.assertNotEqual(policy._extract_command_raw(out_g), "git")
        self.assertFalse(policy._command_matches(policy._extract_command_raw(out_g), "git"))

    def test_policy_extraction_full_command(self):
        spaced = r"subprocess.Popen: ('C:\\Program Files\\Git\\cmd\\git.EXE [REDACTED]',)"
        self.assertEqual(policy._extract_command_raw(spaced),
                         r"C:\Program Files\Git\cmd\git.EXE")
        self.assertEqual(policy._extract_command(spaced), "git.EXE")
        self.assertTrue(policy._command_matches(
            policy._extract_command_raw(spaced), r"C:\Program Files\Git\cmd\git.EXE"))
        # Quoted "git evil" must not match bare git.
        evil = "os.system: ('git evil [REDACTED]',)"
        self.assertEqual(policy._extract_command_raw(evil), "git evil")
        self.assertFalse(policy._command_matches(policy._extract_command_raw(evil), "git"))
        # Bare git with redacted args still matches; marker-suffixed exe name
        # round-trips through the formatter without spoofing bare git.
        ok = redact.format_process_event("os.system", ("git status",))
        self.assertTrue(policy._command_matches(policy._extract_command_raw(ok), "git"))
        spoof = redact.format_process_event("os.system", ('"git [REDACTED]"',))
        self.assertFalse(policy._command_matches(policy._extract_command_raw(spoof), "git"))
        # Marker variants are not stripped (fail closed).
        for variant in ("git [redacted]", "git  [REDACTED]", "git\t[REDACTED]",
                        "git [REDACTED] extra"):
            target = f"os.system: ({variant!r},)"
            self.assertFalse(
                policy._command_matches(policy._extract_command_raw(target), "git"), variant)
        # Fully quoted legacy target unwraps; quoted-with-args does not.
        self.assertEqual(policy._extract_command_raw('os.system: (\'"git"\',)'), "git")
        self.assertNotEqual(policy._extract_command_raw('os.system: (\'"git" evil\',)'), "git")

    def test_denied_interpreter_neighbours(self):
        for cmd in ("python", "python.exe", "Python.EXE", "python3", "python3.11",
                    "/usr/bin/python3.11", r"C:\Python311\python.exe", "pythonw.exe",
                    "powershell.exe", "PowerShell", "cmd.exe", "node.exe", "sh",
                    "/bin/bash", "python.exe.", "python.exe "):
            self.assertTrue(policy._is_denied_interpreter(cmd), cmd)
            self.assertFalse(policy._command_matches(cmd, cmd), cmd)
        for cmd in ("git", "git.exe", "curl", "pythonista", "node_exporter"):
            self.assertFalse(policy._is_denied_interpreter(cmd), cmd)
        ev = {"event": "process_create",
              "target": r"subprocess.Popen: ('C:\\Python311\\python.exe [REDACTED]',)"}
        self.assertEqual(policy.check(ev, {"processes": ["python.exe"]})[0], "process")

    def test_trust_projection_strict_types_and_paths_field(self):
        proj = evidence_model.project_trust_fields({
            "evidence_verified": True,
            "snapshot_integrity_verified": "false",
            "host_observed_network_paths_validated": False,
            "sqlite_blocked_attempt_observed": 1,
            "sqlite_confinement_verified": "true",
            "unmonitored_allowed_child": "yes",
            "sqlite_confinement": {"x": 1},
            "sqlite_local_mode": "ADVISORY SENTINEL",
            "host_observed_network_reconciliation": f"bad {self.SENTINEL}",
            "event_authenticity": "host_authenticated",
            "events_unforgeable": True,
        })
        self.assertIs(proj["snapshot_integrity_verified"], False)
        self.assertIs(proj["host_observed_network_paths_validated"], False)
        self.assertIs(proj["sqlite_blocked_attempt_observed"], False)
        self.assertIs(proj["sqlite_confinement_verified"], False)
        self.assertIs(proj["unmonitored_allowed_child"], False)
        self.assertEqual(proj["sqlite_confinement"], "unknown")
        self.assertEqual(proj["sqlite_local_mode"], "unknown")
        self.assertEqual(proj["host_observed_network_reconciliation"], "unknown")
        self.assertNotIn(self.SENTINEL, str(proj))
        # Real values pass through; access_audit consumer sees paths field.
        good = evidence_model.project_trust_fields({
            "host_observed_network_paths_validated": True,
            "sqlite_confinement": "os_container_isolated",
            "sqlite_local_mode": "advisory_allowed",
            "host_observed_network_reconciliation": "ok_host_port_only_paths_unverified",
        })
        self.assertIs(good["host_observed_network_paths_validated"], True)
        self.assertEqual(good["sqlite_confinement"], "os_container_isolated")
        report = access_audit.build_report(
            "tools/demo_tool", {"env": {}, "files": [], "network": []}, [],
            needed={"env": [], "files": [], "network": [], "source": "manifest"},
            run_result={"host_observed_network_paths_validated": False,
                        "host_observed_network_corroboration":
                        "matched_host_port_only_paths_unverified"})
        self.assertIs(report["host_observed_network_paths_validated"], False)

    def test_local_run_authenticity_invariant(self):
        claiming = {
            "evidence_verified": True, "events_unforgeable": True,
            "event_authenticity": "host_authenticated",
            "result": {}, "error": None, "events": [],
        }
        with patch.object(local_run, "run_tool", return_value=claiming):
            lr = local_run.run_local("tools/json_prettifier", 0,
                                     {"env": {}, "files": [], "network": []})
        self.assertFalse(lr["events_unforgeable"])
        self.assertFalse(lr["events_authenticated"])
        self.assertNotEqual(lr["event_authenticity"], "host_authenticated")
        self.assertIs(lr["host_observed_network_paths_validated"], False)

    def test_reconcile_reason_never_echoes_raw_target_or_path(self):
        ok, reason = sb._reconcile_mock_requests(
            [], [{"type": "net_connect", "target": f"{self.SENTINEL} bare secret"}])
        self.assertFalse(ok)
        self.assertNotIn(self.SENTINEL, reason)
        self.assertIn("count=1", reason)
        ok, reason = sb._reconcile_mock_requests(
            [{"path": f"/{self.SENTINEL}"}],
            [{"type": "net_connect", "target": "http://mock-server:9999/wrong"}])
        self.assertFalse(ok)
        self.assertNotIn(self.SENTINEL, reason)
        self.assertIn("mock_request_path_mismatch", reason)

    def test_container_formatter_matches_core(self):
        cases = [
            ("os.system", ('"prog SENTINELXYZ',)),
            ("os.system", ("git status",)),
            ("subprocess.Popen", (["git", "status"],)),
            ("subprocess.Popen", (None, ["git", "status"])),
            ("_winapi.CreateProcess", (None, '"C:\\Program Files\\git.exe" --version')),
            ("os.system", (b"git status",)),
            ("os.system", (123,)),
            # Dangerous-argument neighbours / argv0 mismatch must carry the
            # same mirage:args_denied marker in the container mirror.
            ("os.system", ("git -c core.sshCommand=evil clone x",)),
            ("subprocess.Popen", ("/bin/echo", ["git", "status"])),
            ("subprocess.Popen", ("git", ["git", "-c", "core.sshCommand=evil", "clone"])),
            ("os.spawn", (0, "/usr/bin/git", ["git", "status"])),
            ("os.system", ('"" arg',)),
        ]
        for event, args in cases:
            self.assertEqual(container_runner._format_process_event(event, args),
                             redact.format_process_event(event, args), (event, args))
        self.assertIn("mirage:args_denied:git_config",
                      container_runner._format_process_event(
                          "os.system", ("git -c core.sshCommand=evil clone x",)))


class UntrustedBoundaryEnforcementTests(unittest.TestCase):
    """Verify untrusted execution fails closed and weak Docker configs are rejected."""

    def test_validate_docker_cmd_rejects_weak_or_privileged_configs(self):
        good = [
            "docker", "run", "--pull", "never",
            "--name", "mirage-tool-0123456789",
            "--user", "10001:10001",
            "--init", "--read-only",
            "--tmpfs", "/tmp:rw,noexec,nosuid,size=64m",
            "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges",
            "--security-opt", "seccomp=/tmp/seccomp.json",
            "--memory", "256m", "--memory-swap", "256m",
            "--cpus", "1.0",
            "--pids-limit", "64",
            "--ulimit", "nofile=256:256",
            "--ulimit", "fsize=6291456:6291456",
            "--network", "none",
            "--env-file", "/tmp/mirage_env_ab12.env",
            "-v", "/tmp/tool:/tool:ro",
            "-v", "/tmp/home:/home/mirage:ro",
            "-v", "/tmp/out:/out:rw",
            sb.IMAGE_NAME, "/tool/tool.py", "/out/events.jsonl",
        ]
        _pin = dict(expected_seccomp="/tmp/seccomp.json", expected_network="none",
                    expected_mounts={"/tool": "/tmp/tool", "/home/mirage": "/tmp/home",
                                     "/out": "/tmp/out"},
                    expected_env_file="/tmp/mirage_env_ab12.env")
        sb._validate_docker_cmd(good, **_pin)
        # Disallowed single/equals/space flags, namespaces, mounts, caps, devices, gpus, unconfined opts.
        for bad_extra in (
            ["--privileged"],
            ["--privileged=true"],
            ["--pid=host"],
            ["--pid", "host"],
            ["--network=host"],
            ["--network", "host"],
            ["--net", "host"],
            ["--ipc=host"],
            ["--uts=host"],
            ["--cgroupns=host"],
            ["--cap-add", "SYS_ADMIN"],
            ["--cap-drop", "NET_RAW"],
            ["--device", "/dev/sda"],
            ["-v", "/:/host:rw"],
            ["--mount", "type=bind,src=/,dst=/host"],
            ["--security-opt", "seccomp=unconfined"],
            ["--security-opt", "apparmor=unconfined"],
            ["--security-opt", "no-new-privileges=false"],
            ["--security-opt", "seccomp="],
            ["--gpus", "all"],
            ["--user", "0"],
            ["--network", "host"],
        ):
            with self.assertRaises(PermissionError, msg=repr(bad_extra)):
                sb._validate_docker_cmd(good[:-3] + bad_extra + good[-3:], **_pin)
        # Bad uid/gid variants.
        for bad_user in ("0:0", "10001:0", ":0", "00", "0000:0000", "root"):
            u_cmd = list(good)
            u_cmd[u_cmd.index("10001:10001")] = bad_user
            with self.assertRaises(PermissionError, msg=bad_user):
                sb._validate_docker_cmd(u_cmd, **_pin)
        # Invalid resource limits.
        for flag, bad_val in (("--memory", "0"), ("--cpus", "0"), ("--pids-limit", "-1")):
            l_cmd = list(good)
            l_cmd[l_cmd.index(flag) + 1] = bad_val
            with self.assertRaises(PermissionError, msg=f"{flag}={bad_val}"):
                sb._validate_docker_cmd(l_cmd, **_pin)
        # Path containing 'docker.sock' as substring must NOT false-positive when pinned.
        sock_cmd = list(good)
        sock_cmd[sock_cmd.index("/tmp/tool:/tool:ro")] = "/tmp/my_docker.sock_test:/tool:ro"
        sb._validate_docker_cmd(sock_cmd, **{**_pin, "expected_mounts": {
            "/tool": "/tmp/my_docker.sock_test", "/home/mirage": "/tmp/home", "/out": "/tmp/out"}})
        # Missing --read-only rejected.
        with self.assertRaises(PermissionError):
            sb._validate_docker_cmd([x for x in good if x != "--read-only"], **_pin)
        # Compact and pypy interpreter names denied.
        for interp in ("python311", "python312", "python311.exe", "pypy3", "python3.11-config"):
            self.assertTrue(policy._is_denied_interpreter(interp), interp)

    def test_untrusted_local_refused_and_docker_unavailable_never_falls_back(self):
        env = {k: v for k, v in os.environ.items()
               if k not in ("MIRAGE_ALLOW_LOCAL_UNTRUSTED", "MIRAGE_ALLOW_LOCAL")}
        with patch.dict(os.environ, env, clear=True):
            with self.assertRaises(PermissionError):
                sb.run_tool("tools/json_prettifier", 0, {}, mode="local", allow_local=True, untrusted=True)
        with patch.object(sb, "_ensure_docker_ready", side_effect=sb.DockerUnavailableError("down")):
            with self.assertRaises(sb.DockerUnavailableError):
                sb.run_tool("tools/json_prettifier", 0, {}, mode="docker")


class A62090eFixRegressionTests(unittest.TestCase):
    """Mount/value validator neighbours, untrusted wiring, minor neighbours."""

    def _good_cmd(self):
        return [
            "docker", "run", "--pull", "never",
            "--name", "mirage-tool-0123456789",
            "--user", "10001:10001",
            "--init", "--read-only",
            "--tmpfs", "/tmp:rw,noexec,nosuid,size=64m",
            "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges",
            "--security-opt", "seccomp=/tmp/seccomp.json",
            "--memory", "256m", "--memory-swap", "256m",
            "--cpus", "1.0", "--pids-limit", "64",
            "--ulimit", "nofile=256:256",
            "--ulimit", "fsize=6291456:6291456",
            "--network", "none",
            "--env-file", "/tmp/mirage_env_ab12.env",
            "-v", "/tmp/tool:/tool:ro",
            "-v", "/tmp/home:/home/mirage:ro",
            "-v", "/tmp/out:/out:rw",
            sb.IMAGE_NAME, "/tool/tool.py", "/out/events.jsonl",
        ]

    def _validate(self, cmd):
        return sb._validate_docker_cmd(
            cmd,
            expected_seccomp="/tmp/seccomp.json",
            expected_network="none",
            expected_mounts={"/tool": "/tmp/tool", "/home/mirage": "/tmp/home", "/out": "/tmp/out"},
            expected_env_file="/tmp/mirage_env_ab12.env",
        )

    def test_generated_shape_passes_and_mount_sources_pinned(self):
        self._validate(self._good_cmd())
        for bad_source in ("/", "/etc", "/etc/passwd", "/var/run/docker.sock",
                           "/run/docker.sock", "/proc/1", "/sys/kernel", "/dev/sda",
                           "/root/.ssh", "/home/user/.aws", "/tmp/../etc",
                           "relative/path", "/tmp/out:rw"):
            cmd = self._good_cmd()
            cmd[cmd.index("/tmp/out:/out:rw")] = f"{bad_source}:/out:rw"
            with self.assertRaises(PermissionError, msg=bad_source):
                self._validate(cmd)
            # Even pinning the sensitive source cannot bless it.
            with self.assertRaises(PermissionError, msg=f"pinned {bad_source}"):
                sb._validate_docker_cmd(
                    cmd, expected_network="none",
                    expected_mounts={"/tool": "/tmp/tool", "/home/mirage": "/tmp/home",
                                     "/out": bad_source},
                    expected_env_file="/tmp/mirage_env_ab12.env")
        # Unpinned mounts / env-file / network are refused outright.
        with self.assertRaises(PermissionError):
            sb._validate_docker_cmd(self._good_cmd())
        cmd = self._good_cmd()
        cmd[cmd.index("none")] = "mirage-net-abcdef0123"
        with self.assertRaises(PermissionError):
            self._validate(cmd)
        # Duplicate mount destination and wrong mode rejected.
        cmd = self._good_cmd()
        cmd[cmd.index("/tmp/home:/home/mirage:ro")] = "/tmp/home:/tool:ro"
        with self.assertRaises(PermissionError):
            self._validate(cmd)
        cmd = self._good_cmd()
        cmd[cmd.index("/tmp/tool:/tool:ro")] = "/tmp/tool:/tool:rw"
        with self.assertRaises(PermissionError):
            self._validate(cmd)
        # A path merely containing docker.sock as substring stays allowed when pinned.
        cmd = self._good_cmd()
        cmd[cmd.index("/tmp/tool:/tool:ro")] = "/tmp/my_docker.sock_test:/tool:ro"
        sb._validate_docker_cmd(
            cmd, expected_seccomp="/tmp/seccomp.json", expected_network="none",
            expected_mounts={"/tool": "/tmp/my_docker.sock_test",
                             "/home/mirage": "/tmp/home", "/out": "/tmp/out"},
            expected_env_file="/tmp/mirage_env_ab12.env")

    def test_validator_value_neighbours_bounded(self):
        cases = [
            ("/tmp:rw,noexec,nosuid,size=64m", "/etc:rw,exec"),
            ("/tmp:rw,noexec,nosuid,size=64m", "/tmp:rw,exec,nosuid,size=64m"),
            ("/tmp:rw,noexec,nosuid,size=64m", "/tmp:rw,noexec,nosuid,size=9999m"),
            ("nofile=256:256", "nofile=999999:999999"),
            ("nofile=256:256", "nofile=256:999999"),
            ("fsize=6291456:6291456", "core=0:0"),
            ("/tmp/mirage_env_ab12.env", "/etc/passwd"),
            ("1.0", "inf"), ("1.0", "nan"), ("1.0", "999"), ("1.0", "1e2"),
            ("256m", "999999g"), ("256m", "1m"),
            ("mirage-tool-0123456789", "--privileged"),
            ("mirage-tool-0123456789", "evil"),
            ("64", "99999"),
            ("10001:10001", "010001:10001"),
            ("/tool/tool.py", "/etc/passwd"),
            (sb.IMAGE_NAME, "--privileged"),
        ]
        for old, new in cases:
            cmd = self._good_cmd()
            cmd[cmd.index(old)] = new
            with self.assertRaises(PermissionError, msg=f"{old} -> {new}"):
                self._validate(cmd)
        # memory-swap must equal memory (no swap escape).
        cmd = self._good_cmd()
        cmd[cmd.index("--memory-swap") + 1] = "512m"
        with self.assertRaises(PermissionError):
            self._validate(cmd)

    def test_untrusted_derivation_and_aligned_override(self):
        from core import runner
        self.assertFalse(runner.derive_untrusted("tools/calculator"))
        self.assertFalse(runner.derive_untrusted("malicious_tools/json_prettifier"))
        self.assertFalse(runner.derive_untrusted("tests/fixtures/env_probe"))
        for path in ("uploads/evil", "data/tool", "../outside", "/etc/tool", "tools"):
            self.assertTrue(runner.derive_untrusted(path), path)
        env = {k: v for k, v in os.environ.items()
               if k not in ("MIRAGE_ALLOW_LOCAL_UNTRUSTED", "MIRAGE_ALLOW_LOCAL",
                            "MIRAGE_REQUIRE_DOCKER", "MIRAGE_DEPLOYMENT_PROFILE")}
        with patch.dict(os.environ, env, clear=True):
            # Derived untrusted refused by default in runner and sandbox alike.
            with self.assertRaises(PermissionError):
                runner.enforce_local_allowed("uploads/evil")
            with self.assertRaises(PermissionError):
                sb.run_tool("tools/json_prettifier", 0, {}, mode="local",
                            allow_local=True, untrusted=True)
            # Explicit operator consent covers derived, never explicit untrusted.
            runner.enforce_local_allowed("uploads/evil", allow_local=True)
            with self.assertRaises(PermissionError):
                runner.enforce_local_allowed("uploads/evil", untrusted=True, allow_local=True)
            # Bundled tools still run locally (demo path).
            runner.enforce_local_allowed("malicious_tools/json_prettifier")
        # One aligned env override: canonical and legacy, malformed fails closed.
        for var, val, allowed in (
            ("MIRAGE_ALLOW_LOCAL_UNTRUSTED", "1", True),
            ("MIRAGE_ALLOW_LOCAL", "1", True),
            ("MIRAGE_ALLOW_LOCAL_UNTRUSTED", "maybe", False),
            ("MIRAGE_ALLOW_LOCAL_UNTRUSTED", "0", False),
        ):
            with patch.dict(os.environ, {**env, var: val}, clear=True):
                if allowed:
                    runner.enforce_local_allowed("uploads/evil", untrusted=True)
                else:
                    with self.assertRaises(PermissionError, msg=f"{var}={val}"):
                        runner.enforce_local_allowed("uploads/evil", untrusted=True)

    def test_access_audit_and_hunter_forward_untrusted(self):
        env = {k: v for k, v in os.environ.items()
               if k not in ("MIRAGE_ALLOW_LOCAL_UNTRUSTED", "MIRAGE_ALLOW_LOCAL",
                            "MIRAGE_REQUIRE_DOCKER", "MIRAGE_DEPLOYMENT_PROFILE")}
        with patch.dict(os.environ, env, clear=True):
            with self.assertRaises(PermissionError):
                access_audit.audit_tool("tools/json_prettifier", {}, mode="local",
                                        untrusted=True)
            with self.assertRaises(PermissionError):
                hunter.hunt("tools/json_prettifier", {}, untrusted=True)

    def test_interpreter_and_token_neighbours(self):
        for cmd in ("pypy3.11", "pypy311", "micropython", "micropython3",
                    "pythonw311", "pythonw3.11", "py311", "py312.exe", "py3.11",
                    "circuitpython", "jython", "ironpython2.7"):
            self.assertTrue(policy._is_denied_interpreter(cmd), cmd)
        for cmd in ("pythonista", "pyright", "pypytools", "micropythonista", "git"):
            self.assertFalse(policy._is_denied_interpreter(cmd), cmd)
        # Mixed-case tokens normalise; free text still fails closed.
        proj = evidence_model.project_trust_fields({
            "event_authenticity": "Host_Authenticated",
            "events_unforgeable": True,
            "evidence_completeness": "COMPLETE_SNAPSHOT_ONLY",
            "sqlite_confinement": "OS_CONTAINER_ISOLATED",
        })
        self.assertEqual(proj["event_authenticity"], "host_authenticated")
        self.assertTrue(proj["events_authenticated"])
        self.assertEqual(proj["evidence_completeness"], "complete_snapshot_only")
        self.assertEqual(proj["sqlite_confinement"], "os_container_isolated")
        bad = evidence_model.project_trust_fields({
            "event_authenticity": "Host Authenticated!!",
            "events_unforgeable": True,
        })
        self.assertEqual(bad["event_authenticity"], "unknown")
        self.assertFalse(bad["events_authenticated"])


if __name__ == "__main__":
    unittest.main()

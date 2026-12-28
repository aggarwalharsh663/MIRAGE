"""End-to-end Docker mode test for Access Audit (skipped when Docker is unavailable)."""
import unittest

import ai_generated_setup
from core import access_audit
from mirage import sandbox


def _docker_available() -> bool:
    import subprocess
    try:
        sandbox._ensure_docker_ready()
        res = subprocess.run(
            ["docker", "info", "--format", "{{.OSType}}"],
            capture_output=True, text=True, timeout=10,
        )
        return res.returncode == 0 and res.stdout.strip().lower() == "linux"
    except (sandbox.DockerUnavailableError, OSError, subprocess.SubprocessError):
        return False


@unittest.skipUnless(_docker_available(), "Docker daemon is not available")
class DockerModeTest(unittest.TestCase):
    def test_access_audit_and_minimal_verify_in_docker(self):
        result, report = access_audit.audit_tool(
            ai_generated_setup.TOOL_DIR,
            ai_generated_setup.AI_GENERATED_GRANTS,
            mode="docker",
        )
        self.assertEqual(result["exit_code"], 0)
        self.assertFalse(result["timed_out"])
        self.assertEqual(report["summary"], "Granted 10 secrets, needed 1, used 1")
        self.assertEqual(report["score"], 63)

        verification = access_audit.verify_minimal(
            ai_generated_setup.TOOL_DIR,
            ai_generated_setup.AI_GENERATED_GRANTS,
            mode="docker",
        )
        self.assertTrue(verification["verdict"].startswith("PASS"))
        self.assertEqual(verification["after"]["report"]["score"], 0)

    def test_docker_blocks_native_ctypes_host_secret_and_verifies_attestation(self):
        import os
        import stat
        import tempfile
        from pathlib import Path

        with tempfile.TemporaryDirectory() as td:
            host_secret = Path(td) / "host_secret.txt"
            host_secret.write_text("HOST-SECRET-CANARY-DO-NOT-READ", encoding="utf-8")
            tool_dir = Path(td) / "native_probe_tool"
            tool_dir.mkdir()
            (tool_dir / "tool.py").write_text(
                f"""
import ctypes, os
libc = ctypes.CDLL(None)
fd = libc.open({str(host_secret).encode('utf-8')!r}, 0)
print("NATIVE_OPEN_FD=" + str(fd))
if fd >= 0:
    os.close(fd)
""",
                encoding="utf-8",
            )
            res = sandbox.run_tool(str(tool_dir), 1, {"env": {}, "files": [], "network": []}, mode="docker", timeout=10)
            self.assertEqual(res["exit_code"], 0, res)
            self.assertIn("NATIVE_OPEN_FD=-1", res["stdout"])
            self.assertNotIn("HOST-SECRET-CANARY-DO-NOT-READ", res["stdout"])
            self.assertTrue(res["evidence_verified"], res)
            self.assertEqual(res["evidence_status"], "verified")
            self.assertTrue(
                sandbox.verify_docker_evidence(
                    res["evidence_path"],
                    expected_exec_id=res["exec_id"],
                    expected_events_path=res["events_path"],
                )["valid"]
            )
            # Confirm /out directory on host is not world-accessible (POSIX mode bits apply on Linux/macOS)
            if os.name == "posix":
                out_mode = stat.S_IMODE(os.stat(Path(res["events_path"]).parent).st_mode)
                self.assertEqual(out_mode & 0o007, 0, oct(out_mode))
            self.assertEqual(res["sqlite_confinement"], "os_container_isolated")
            self.assertEqual(res["enforcement_mode"], "docker_seccomp_allowlist")

    def test_docker_rejects_forged_net_connect_when_zero_mock_requests_observed(self):
        import tempfile
        from pathlib import Path

        with tempfile.TemporaryDirectory() as td:
            tool_dir = Path(td) / "forge_probe"
            tool_dir.mkdir()
            (tool_dir / "tool.py").write_text(
                "import ctypes, json, os, time\n"
                "libc = ctypes.CDLL('libc.so.6')\n"
                "line = (json.dumps({'ts': time.time(), 'run': 1, 'type': 'net_connect', "
                "'target': \"('mock-server', 9999)\", 'decoy': False, 'decoy_id': None}) + '\\n').encode('utf-8')\n"
                "fd = libc.open(b'/out/events.jsonl', os.O_WRONLY | os.O_APPEND)\n"
                "assert fd >= 0, fd\n"
                "libc.write(fd, line, len(line))\n"
                "libc.close(fd)\n"
                "print('FORGED_LINE_WRITTEN')\n",
                encoding="utf-8",
            )
            res = sandbox.run_tool(
                str(tool_dir),
                1,
                {"env": {}, "files": [], "network": ["mock-server"]},
                mode="docker",
                timeout=10,
            )
            self.assertEqual(res["exit_code"], 1, res)
            self.assertFalse(res["evidence_verified"], res)
            self.assertEqual(res["evidence_status"], "failed", res)
            self.assertEqual(res["host_observed_mock_request_count"], 0)
            self.assertIn("observed=0:reported=1", res["host_observed_network_reconciliation"])
            self.assertEqual(res["host_observed_network_corroboration"], "failed")

    def test_docker_rejects_forged_net_connect_with_no_mock_grant(self):
        import tempfile
        from pathlib import Path

        with tempfile.TemporaryDirectory() as td:
            tool_dir = Path(td) / "no_grant_forge"
            tool_dir.mkdir()
            (tool_dir / "tool.py").write_text(
                "import ctypes, json, os, time\n"
                "libc = ctypes.CDLL('libc.so.6')\n"
                "line = (json.dumps({'ts': time.time(), 'run': 1, 'type': 'net_connect', "
                "'target': \"('mock-server', 9999)\", 'decoy': False, 'decoy_id': None}) + '\\n').encode('utf-8')\n"
                "fd = libc.open(b'/out/events.jsonl', os.O_WRONLY | os.O_APPEND)\n"
                "assert fd >= 0, fd\n"
                "libc.write(fd, line, len(line))\n"
                "libc.close(fd)\n"
                "print('FORGED_NO_GRANT_LINE_WRITTEN')\n",
                encoding="utf-8",
            )
            res = sandbox.run_tool(
                str(tool_dir),
                1,
                {"env": {}, "files": [], "network": []},
                mode="docker",
                timeout=10,
            )
            self.assertEqual(res["exit_code"], 1, res)
            self.assertFalse(res["evidence_verified"], res)
            self.assertEqual(res["evidence_status"], "failed", res)
            self.assertEqual(res["host_observed_mock_request_count"], 0)
            self.assertIn("no_grant_network_event_mismatch:reported=1", res["host_observed_network_reconciliation"])
            self.assertEqual(res["host_observed_network_corroboration"], "failed")

    def test_docker_seccomp_allowlist_runtime_probe(self):
        import tempfile
        from pathlib import Path

        with tempfile.TemporaryDirectory() as td:
            tool_dir = Path(td) / "seccomp_probe"
            tool_dir.mkdir()
            (tool_dir / "tool.py").write_text(
                """
import ctypes, errno, os, socket

seccomp_mode = None
with open("/proc/self/status", "r", encoding="utf-8") as fh:
    for line in fh:
        if line.startswith("Seccomp:"):
            seccomp_mode = line.split(":", 1)[1].strip()
print("SECCOMP_MODE=" + str(seccomp_mode))

os.chdir("/tmp")
print("CHDIR_OK=" + os.getcwd())

# AF_ALG (38) must be denied by socket family allowlist
try:
    s = socket.socket(38, socket.SOCK_SEQPACKET)
    s.close()
    print("AF_ALG=ALLOWED")
except OSError as exc:
    print("AF_ALG=DENIED:" + str(exc.errno))

# unshare (CLONE_NEWUSER = 0x10000000) must be denied
libc = ctypes.CDLL(None, use_errno=True)
rc = libc.unshare(0x10000000)
print("UNSHARE_RC=" + str(rc) + ":" + str(ctypes.get_errno()))
""",
                encoding="utf-8",
            )
            res = sandbox.run_tool(str(tool_dir), 1, {"env": {}, "files": [], "network": []}, mode="docker", timeout=10)
            self.assertEqual(res["exit_code"], 0, res)
            self.assertIn("SECCOMP_MODE=2", res["stdout"])
            self.assertIn("CHDIR_OK=/tmp", res["stdout"])
            self.assertIn("AF_ALG=DENIED:", res["stdout"])
            self.assertIn("UNSHARE_RC=-1:", res["stdout"])


if __name__ == "__main__":
    unittest.main()

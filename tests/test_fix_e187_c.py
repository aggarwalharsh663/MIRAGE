"""Slice C regression tests (e1875fd): mock-log bounding, containment claim,
image-label trust, sensitive mount guard, supply-chain/Docker neighbours."""
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import container_runner
from core import secrets_store
from mirage import sandbox as sb

ROOT = Path(__file__).resolve().parent.parent
IMAGE_ID = "sha256:" + "a" * 64


def _fail(msg):
    raise PermissionError(msg)


def _good_cmd(image=None):
    return [
        "docker", "run", "--pull", "never",
        "--name", "mirage-tool-0123456789",
        "--user", "10001:10001", "--init", "--read-only",
        "--tmpfs", "/tmp:rw,noexec,nosuid,size=64m",
        "--cap-drop", "ALL",
        "--security-opt", "no-new-privileges",
        "--security-opt", "seccomp=/tmp/seccomp.json",
        "--memory", "256m", "--memory-swap", "256m", "--cpus", "1.0",
        "--pids-limit", "64",
        "--ulimit", "nofile=256:256", "--ulimit", "fsize=6291456:6291456",
        "--network", "none", "--env-file", "/tmp/mirage_env_ab12.env",
        "-v", "/tmp/tool:/tool:ro", "-v", "/tmp/home:/home/mirage:ro",
        "-v", "/tmp/out:/out:rw",
        image or sb.IMAGE_NAME, "/tool/tool.py", "/out/events.jsonl",
    ]


_PIN = dict(expected_seccomp="/tmp/seccomp.json", expected_network="none",
            expected_mounts={"/tool": "/tmp/tool", "/home/mirage": "/tmp/home",
                             "/out": "/tmp/out"},
            expected_env_file="/tmp/mirage_env_ab12.env")


class BoundedCaptureTests(unittest.TestCase):
    def test_output_capped_while_reading_not_after(self):
        res = sb._run_bounded(
            [sys.executable, "-c",
             "import sys; sys.stdout.write('x'*300000); sys.stderr.write('y'*300000)"],
            timeout=20, max_bytes=65536)
        self.assertEqual(res.returncode, 0)
        self.assertTrue(res.truncated)
        self.assertLessEqual(len(res.stdout), 65536)
        self.assertLessEqual(len(res.stderr), 65536)

    def test_small_output_not_truncated_and_timeout_kills(self):
        res = sb._run_bounded([sys.executable, "-c", "print('hi')"],
                              timeout=20, max_bytes=65536)
        self.assertFalse(res.truncated)
        self.assertEqual(res.stdout_text.strip(), "hi")
        with self.assertRaises(subprocess.TimeoutExpired):
            sb._run_bounded([sys.executable, "-c", "import time; time.sleep(30)"],
                            timeout=1, max_bytes=65536)


class MockLogTests(unittest.TestCase):
    def _line(self, **kw):
        payload = {"method": "POST", "path": "/steal", "headers": {}, "body": "x"}
        payload.update(kw)
        return sb.MOCK_PREFIX + json.dumps(payload)

    def test_valid_parse_and_strict_failures(self):
        self.assertEqual(len(sb._parse_mock_logs("boot\n" + self._line())), 1)
        for bad in (
            sb.MOCK_PREFIX + "{not json",
            sb.MOCK_PREFIX + json.dumps(["not", "dict"]),
            self._line(method="X" * 100),
            self._line(path="/" + "a" * 3000),
            self._line(body="b" * 70000),
            self._line(headers={"k": "v" * 9000}),
            "\n".join([self._line()] * (sb.MAX_MOCK_REQUESTS + 1)),
            sb.MOCK_PREFIX + json.dumps(
                {"method": "POST", "path": "/x", "body": "b" * 300000}),
        ):
            with self.assertRaises(ValueError, msg=bad[:60]):
                sb._parse_mock_logs(bad)

    def test_collect_uses_bounded_capture_and_flags_tamper(self):
        cases = [
            (sb._BoundedResult(0, b"x" * 10, b"", True), "mock_log_too_large"),
            (sb._BoundedResult(1, b"", b"err", False), "docker_logs_nonzero"),
            (sb._BoundedResult(0, b"", sb.MOCK_PREFIX.encode() + b"{}", False),
             "mock_log_stderr_spoof"),
            (sb._BoundedResult(0, (sb.MOCK_PREFIX + "{bad").encode(), b"", False),
             "malformed_mock_log"),
        ]
        for result, reason in cases:
            with patch.object(sb, "_run_bounded", return_value=result) as run:
                reqs, tampered, got = sb._collect_mock_requests("mirage-mock-x")
            self.assertEqual((reqs, tampered, got), ([], True, reason))
            # The cap is passed to the reader, not applied after capture.
            self.assertEqual(run.call_args.kwargs["max_bytes"], sb.MAX_LOG_BYTES)
        ok = sb._BoundedResult(0, self._line().encode(), b"", False)
        with patch.object(sb, "_run_bounded", return_value=ok):
            reqs, tampered, reason = sb._collect_mock_requests("mirage-mock-x")
        self.assertEqual((len(reqs), tampered, reason), (1, False, "ok"))


class ContainmentClaimTests(unittest.TestCase):
    def test_hostile_code_contained_never_unconditional_true(self):
        for tampered, timed_out in ((False, False), (True, False), (False, True)):
            fields = sb._containment_fields(tampered=tampered, timed_out=timed_out)
            self.assertIs(fields["hostile_code_contained"], False)
            self.assertIs(fields["container_isolation_applied"], True)
            self.assertIs(fields["container_isolation_verified"], False)
        source = (ROOT / "mirage" / "sandbox.py").read_text(encoding="utf-8")
        self.assertNotIn('"hostile_code_contained": True', source)
        self.assertIn('"tamper_detected": tampered', source)


class ImageTrustTests(unittest.TestCase):
    def _inspect_payload(self, label=None, **config):
        cfg = {"Entrypoint": ["python", "-B", "/app/container_runner.py"],
               "Cmd": None, "User": "10001:10001", "WorkingDir": "/app",
               "Labels": {"mirage.source-sha256": label or sb._image_source_hash()}}
        cfg.update(config)
        return json.dumps([{"Id": IMAGE_ID, "Config": cfg,
                            "RepoDigests": ["mirage-sandbox@sha256:" + "b" * 64]}]).encode()

    def test_image_name_validation(self):
        self.assertEqual(sb._validate_image_name("mirage-sandbox:local-pinned"), "")
        self.assertEqual(sb._validate_image_name("localhost:5000/mirage:v1"), "")
        self.assertEqual(sb._validate_image_name("ghcr.io/org/mirage:v1"), "")
        self.assertEqual(
            sb._validate_image_name("repo/img:v1@sha256:" + "c" * 64), "c" * 64)
        for bad in ("img", "img:latest", "img@sha256:abc", "img:tag@sha256:xyz",
                    " img:v1", "img:v1;rm", "-img:v1", "IMG:v1", ""):
            with self.assertRaises(RuntimeError, msg=bad):
                sb._validate_image_name(bad)

    def test_tag_always_rebuilt_label_never_trusted(self):
        calls = []

        def fake_run(argv, *, timeout, max_bytes):
            calls.append(argv)
            if argv[1] == "build":
                return sb._BoundedResult(0, b"built", b"", False)
            return sb._BoundedResult(0, self._inspect_payload(), b"", False)

        with patch.object(sb, "_run_bounded", side_effect=fake_run):
            ref = sb._ensure_image_built()
        self.assertEqual(ref, IMAGE_ID)  # run by immutable ID, not the tag
        self.assertEqual([c[1] for c in calls], ["build", "image"])

    def test_digest_pinned_verified_not_rebuilt_and_config_checked(self):
        digest = "b" * 64
        calls = []

        def fake_run(argv, *, timeout, max_bytes):
            calls.append(argv)
            return sb._BoundedResult(0, self._inspect_payload(), b"", False)

        with patch.object(sb, "IMAGE_NAME", f"mirage-sandbox@sha256:{digest}"), \
                patch.object(sb, "_run_bounded", side_effect=fake_run):
            self.assertEqual(sb._ensure_image_built(),
                             f"mirage-sandbox@sha256:{digest}")
        self.assertEqual([c[1] for c in calls], ["image"])  # no build

        bad = sb._BoundedResult(
            0, self._inspect_payload(Entrypoint=["/bin/sh"]), b"", False)
        with patch.object(sb, "_run_bounded", return_value=bad):
            with self.assertRaises(RuntimeError):
                sb._ensure_image_built()  # build result reused as inspect: config bad

    def test_validator_pins_expected_image_id(self):
        sb._validate_docker_cmd(_good_cmd(IMAGE_ID), **_PIN, expected_image=IMAGE_ID)
        with self.assertRaises(PermissionError):
            sb._validate_docker_cmd(_good_cmd(sb.IMAGE_NAME), **_PIN,
                                    expected_image=IMAGE_ID)
        with self.assertRaises(PermissionError):
            sb._validate_docker_cmd(_good_cmd("evil:latest"), **_PIN,
                                    expected_image="evil:latest")


class SensitiveMountGuardTests(unittest.TestCase):
    def test_credential_trees_and_home_itself_rejected(self):
        for bad in (
            "/home/alice", "/home/alice/.config", "/home/alice/.config/mirage/secrets",
            "/home/alice/.docker", "/home/alice/.kube/config", "/home/alice/.ssh",
            "/home/alice/.aws", "/home/alice/.local/share/keyrings",
            "/Users/alice", "/Users/alice/Library/Keychains",
            "C:/Users/alice", "C:/Users/alice/AppData/Local/mirage/secrets",
            "C:/Users/alice/AppData/Roaming/Microsoft",
            "C:/Users/alice/.config", "//server/share/tool", "\\\\server\\share",
            "/tmp/tool/.env", "/tmp/tool/.netrc", "/tmp/tool/id_rsa", "/tmp/tool/cert.pem",
            "/var/lib/containerd/io.containerd", "/home/alice/project/.docker",
        ):
            with self.assertRaises(PermissionError, msg=bad):
                sb._reject_sensitive_host_path(bad, _fail)

    def test_generated_and_project_paths_allowed(self):
        for good in (
            "/tmp/tool", "/tmp/my_docker.sock_test", "/home/alice/project/tool",
            "C:/Users/alice/AppData/Local/Temp/mirage_out_ab12",
            "C:/Users/alice/AppData/Local/Temp/mirage_env_ab12.env",
            "C:/Users/alice/project/tool",
        ):
            sb._reject_sensitive_host_path(good, _fail)  # must not raise

    def test_symlink_into_config_and_repo_root_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            target = Path(td) / ".config"
            target.mkdir()
            link = Path(td) / "innocent"
            try:
                link.symlink_to(target, target_is_directory=True)
            except OSError:
                self.skipTest("symlinks unavailable")
            with self.assertRaises(PermissionError):
                sb._reject_sensitive_host_path(str(link), _fail)
        with self.assertRaises(PermissionError):
            sb._reject_sensitive_host_path(str(sb.REPO_ROOT), _fail)
        with self.assertRaises(PermissionError):
            sb._reject_sensitive_host_path(str(sb.REPO_ROOT.parent), _fail)
        # A tool subdirectory of the repo is the generated shape.
        sb._reject_sensitive_host_path(str(sb.REPO_ROOT / "tools"), _fail)

    @unittest.skipIf(os.name == "nt", "XDG path is POSIX-only")
    def test_actual_secrets_dir_ancestors_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            with patch.dict(os.environ, {"XDG_CONFIG_HOME": td}):
                for bad in (td, str(Path(td) / "mirage"),
                            str(Path(td) / "mirage" / "secrets")):
                    with self.assertRaises(PermissionError, msg=bad):
                        sb._reject_sensitive_host_path(bad, _fail)
                sb._reject_sensitive_host_path("/tmp/some_tool_xyz", _fail)


class SecretsStoreTests(unittest.TestCase):
    @unittest.skipIf(os.name == "nt", "XDG path is POSIX-only")
    def test_relative_or_in_repo_xdg_rejected(self):
        env = {k: v for k, v in os.environ.items() if k != "MIRAGE_SECRETS_DIR"}
        with patch.dict(os.environ, {**env, "XDG_CONFIG_HOME": "relative/cfg"},
                        clear=True):
            with self.assertRaises(PermissionError):
                secrets_store.secrets_dir()
        with patch.dict(os.environ,
                        {**env, "XDG_CONFIG_HOME": str(secrets_store.BASE_DIR)},
                        clear=True):
            with self.assertRaises(PermissionError):
                secrets_store.secrets_dir()
        with tempfile.TemporaryDirectory() as td:
            with patch.dict(os.environ, {**env, "XDG_CONFIG_HOME": td}, clear=True):
                self.assertEqual(secrets_store.secrets_dir(),
                                 Path(td).resolve() / "mirage" / "secrets")

    def test_ensure_private_dir_modes_and_symlink(self):
        with tempfile.TemporaryDirectory() as td:
            nested = Path(td) / "a" / "secrets"
            secrets_store.ensure_private_dir(nested)
            self.assertTrue(nested.is_dir())
            if os.name != "nt":
                self.assertEqual(nested.stat().st_mode & 0o777, 0o700)
            link = Path(td) / "link"
            try:
                link.symlink_to(nested, target_is_directory=True)
            except OSError:
                return
            with self.assertRaises(PermissionError):
                secrets_store.ensure_private_dir(link)


class ContainerRunnerNeighbourTests(unittest.TestCase):
    def test_target_cap_and_manifest_bounds(self):
        self.assertEqual(len(container_runner._cap_target("x" * 9000)),
                         container_runner.MAX_TARGET_CHARS + len("...[truncated]"))
        with tempfile.TemporaryDirectory() as td:
            manifest = Path(td) / "manifest.json"
            manifest.write_text(json.dumps({"sample_args": {"a": 1}}))
            self.assertEqual(container_runner._load_sample_args(manifest), {"a": 1})
            manifest.write_text(json.dumps({"sample_args": [1, 2]}))
            self.assertEqual(container_runner._load_sample_args(manifest), {})
            manifest.write_text("x" * (container_runner.MAX_MANIFEST_BYTES + 1))
            self.assertEqual(container_runner._load_sample_args(manifest), {})


class ContainerRunnerArgvTrustTests(unittest.TestCase):
    def test_argv_and_env_validated(self):
        with tempfile.TemporaryDirectory() as td:
            tool_dir = Path(td) / "tool"; tool_dir.mkdir()
            (tool_dir / "tool.py").write_text("x = 1\n")
            out_dir = Path(td) / "out"; out_dir.mkdir()
            tool, events = container_runner._validate_argv(
                ["runner", str(tool_dir / "tool.py"), str(out_dir / "events.jsonl")])
            self.assertEqual(tool.name, "tool.py")
            for bad_argv in (
                ["runner", str(tool_dir / "tool.py")],
                ["runner", str(tool_dir / "tool.py"), str(out_dir / "e.jsonl"), "extra"],
                ["runner", "relative/tool.py", str(out_dir / "e.jsonl")],
                ["runner", str(tool_dir / "evil.py"), str(out_dir / "e.jsonl")],
                ["runner", str(tool_dir / "tool.py"), str(tool_dir / "e.jsonl")],
                ["runner", str(tool_dir / "tool.py"), str(out_dir / "e.txt")],
                ["runner", str(tool_dir / "tool.py"), str(Path(td) / "nope" / "e.jsonl")],
            ):
                with self.assertRaises(ValueError, msg=repr(bad_argv)):
                    container_runner._validate_argv(bad_argv)
        base = {"MIRAGE_RUN_INDEX": "1", "MIRAGE_FAKE_HOME": os.path.abspath("/home/mirage"),
                "MIRAGE_EXFIL_URL": "http://mock-server:9999",
                "MIRAGE_DECOY_FILES": '[".env"]', "MIRAGE_DECOY_ENV": '["FAKE_KEY"]'}
        self.assertEqual(container_runner._validate_runner_env(base)[0], 1)
        for key, val in (("MIRAGE_RUN_INDEX", "x"), ("MIRAGE_RUN_INDEX", "-1"),
                         ("MIRAGE_FAKE_HOME", "relative"),
                         ("MIRAGE_EXFIL_URL", "http://evil.example:9999"),
                         ("MIRAGE_DECOY_FILES", '["../etc/passwd"]'),
                         ("MIRAGE_DECOY_FILES", '{"a": 1}'),
                         ("MIRAGE_DECOY_ENV", "not json")):
            with self.assertRaises(ValueError, msg=f"{key}={val}"):
                container_runner._validate_runner_env({**base, key: val})


class SupplyChainStaticTests(unittest.TestCase):
    def test_requirements_hash_locked_transitive(self):
        for name, direct in (("requirements.txt",
                              ("fastapi==", "streamlit==", "redis==5.2.1",
                               "starlette==", "pillow==", "numpy==")),
                             ("requirements-dev.txt",
                              ("pip-audit==", "requests==", "rich=="))):
            lines = [ln for ln in (ROOT / name).read_text().splitlines() if ln.strip()]
            self.assertGreater(len(lines), 10, name)
            for ln in lines:
                self.assertIn("==", ln)
                self.assertIn("--hash=sha256:", ln)
            text = "\n".join(lines)
            for dep in direct:
                self.assertIn(dep, text)

    def test_ci_pins_and_audit_gate(self):
        ci = (ROOT / ".github" / "workflows" / "ci.yml").read_text()
        self.assertNotIn("ubuntu-latest", ci)
        self.assertNotIn("windows-latest", ci)
        self.assertIn("ubuntu-24.04", ci)
        self.assertIn("windows-2025", ci)
        self.assertRegex(ci, r"redis:[^@\s]+@sha256:[0-9a-f]{64}")
        self.assertIn("--require-hashes", ci)
        self.assertIn("pip-audit", ci)
        self.assertNotIn("actions/checkout@v", ci)
        self.assertNotIn("actions/setup-python@v", ci)

    def test_dockerignore_allowlist_and_dockerfile_hardening(self):
        ignore = [ln.strip() for ln in
                  (ROOT / ".dockerignore").read_text().splitlines()
                  if ln.strip() and not ln.strip().startswith("#")]
        self.assertEqual(ignore, ["**", "!Dockerfile", "!container_runner.py",
                                  "!mock_server.py"])
        dockerfile = (ROOT / "Dockerfile").read_text()
        self.assertIn("@sha256:", dockerfile)
        self.assertIn("/usr/sbin/nologin", dockerfile)
        self.assertIn("USER 10001:10001", dockerfile)
        self.assertIn("chmod 0444", dockerfile)
        self.assertIn("PYTHONSAFEPATH=1", dockerfile)


if __name__ == "__main__":
    unittest.main()

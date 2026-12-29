"""Regression tests for the e1875fd slice-A fixes.

Closure/code/globals fingerprint, Popen executable+args, bundled
tool.py symlink trust, native/env dedupe in the integrity snapshot,
_sqlite3 authorizer aliases, spawn PATH/loader-env, evidence
non-bool flags, redaction neighbours, wider interpreters.
"""
import hashlib
import json
import os
import shutil
import unittest
from pathlib import Path
from unittest.mock import patch

from config import BASE_DIR
from core import evidence_model, hunter, policy, redact, runner
from core.runner import run_tool


class SliceABase(unittest.TestCase):
    def setUp(self):
        os.environ["MIRAGE_ALLOW_LOCAL_UNTRUSTED"] = "1"

    def tool(self, name, code):
        folder = BASE_DIR / "uploads" / name
        folder.mkdir(parents=True, exist_ok=True)
        self.addCleanup(shutil.rmtree, folder, ignore_errors=True)
        (folder / "tool.py").write_text(code, encoding="utf-8")
        (folder / "manifest.json").write_text(
            json.dumps({"name": name, "claimed_permissions": []}), encoding="utf-8")
        return f"uploads/{name}"

    def pol(self, tool_dir, processes=None):
        pol = policy.build({"name": "x", "claimed_permissions": []}, tool_dir)
        if processes is not None:
            pol["processes"] = processes
        return pol


class RedactionNeighbourTest(unittest.TestCase):
    def test_otp_accountkey_sig_and_password_was(self):
        for sample in (
            "otp_code=123456", "otpCode=123456", "otp-code: 123456",
            "AccountKey=SECRET123", "account_key=SECRET123",
            "storage_account_key=SECRET123", "sig=SECRET123",
            "signature=SECRET123", "x-amz-signature=SECRET123",
            "sharedAccessSignature=SECRET123", "totp=123456",
            "totp_code=123456", "mfa_code=123456", "2fa_code=123456",
            "pin_code=1234", "auth=SECRET123",
            "password was SECRET123", "password was: SECRET123",
            "password is:SECRET123", 'password was "SECRET123"',
            "the password was SECRET123.", "api_key was SECRET123",
            "--otp-code 123456", "--sig SECRET123", "--account-key SECRET123",
            '"otp_code": "123456"', '"AccountKey": "SECRET123"',
            # 94a2e3b neighbours: suffixed secret names must not leak
            # just because _hash/_pem/_value follows the secret word.
            "passwd_hash=SECRET123", "passwdHash=SECRET123",
            "private_key_pem=SECRET123", "privateKeyPem=SECRET123",
            "private key pem: SECRET123",
            "session_cookie_value=SECRET123", "sessionCookieValue=SECRET123",
            "session_cookie=SECRET123",
            "--passwd-hash SECRET123", "--private-key-pem SECRET123",
            "--session-cookie-value SECRET123",
            '"passwd_hash": "SECRET123"', '"private_key_pem": "SECRET123"',
            '"session_cookie_value": "SECRET123"',
            "passwd_hash was SECRET123", "session_cookie_value=SECRET123; Path=/",
        ):
            out = redact.redact_text(sample)
            self.assertNotIn("SECRET123", out, sample)
            self.assertNotIn("123456", out, sample)
        cleaned = redact.redact_value({
            "otp_code": "123456", "AccountKey": "SECRET123", "sig": "SECRET123",
            "totp_code": "123456", "publicKey": "ssh-ed25519-public",
            "monkey": "banana", "signature_count": 3, "signal": "keep",
            "author": "alice", "token_count": 42, "otp_count": 2,
            "passwd_hash": "SECRET123", "private_key_pem": "SECRET123",
            "session_cookie_value": "SECRET123", "passwd_hash_count": 3,
            "private_key_pem_path": "/tmp/key.pem",
            "session_cookie_value_length": 9, "public_key_pem": "ssh-ed25519-public",
        })
        for key in ("otp_code", "AccountKey", "sig", "totp_code",
                    "passwd_hash", "private_key_pem", "session_cookie_value"):
            self.assertEqual(cleaned[key], redact.REDACTED, key)
        self.assertEqual(cleaned["passwd_hash_count"], 3)
        self.assertEqual(cleaned["private_key_pem_path"], "/tmp/key.pem")
        self.assertEqual(cleaned["session_cookie_value_length"], 9)
        self.assertEqual(cleaned["public_key_pem"], "ssh-ed25519-public")
        self.assertEqual(redact.redact_text("public_key_pem=ssh-ed25519-public"),
                         "public_key_pem=ssh-ed25519-public")
        self.assertEqual(redact.redact_text("passwd_hash_count=3"),
                         "passwd_hash_count=3")
        self.assertEqual(cleaned["publicKey"], "ssh-ed25519-public")
        self.assertEqual(cleaned["monkey"], "banana")
        self.assertEqual(cleaned["signature_count"], 3)
        self.assertEqual(cleaned["signal"], "keep")
        self.assertEqual(redact.redact_text("monkey=banana"), "monkey=banana")
        self.assertEqual(redact.redact_text("spin=keep"), "spin=keep")


class EvidenceNonBoolTest(unittest.TestCase):
    def test_non_bool_flags_downgrade_verified(self):
        base = {"evidence_verified": True,
                "evidence_completeness": "complete_in_process_advisory",
                "evidence_status": "verified"}
        self.assertTrue(evidence_model.project_trust_fields(base)["evidence_verified"])
        for extra in (
            {"tamper_detected": "true"}, {"tamper_detected": "false"},
            {"tamper_detected": 1}, {"unmonitored_allowed_child": "yes"},
            {"native_load_unmonitored": 1}, {"sqlite_unmonitored": "no"},
            {"timed_out": "false"}, {"events_unforgeable": 1},
            {"evidence_status": "banana"}, {"evidence_completeness": "unknown"},
            {"snapshot_integrity_verified": False},
            {"sqlite_confinement_verified": True,
             "sqlite_confinement": "advisory_in_process"},
        ):
            proj = evidence_model.project_trust_fields({**base, **extra})
            self.assertFalse(proj["evidence_verified"], extra)
        # Snapshot-only verified claim is preserved (not authenticated).
        proj = evidence_model.project_trust_fields({
            "evidence_verified": True, "snapshot_integrity_verified": True,
            "events_unforgeable": False,
            "event_authenticity": "container_authored_unverified",
            "evidence_completeness": "complete_snapshot_only"})
        self.assertTrue(proj["evidence_verified"])
        self.assertFalse(proj["events_authenticated"])


class InterpreterAndArgsPolicyTest(unittest.TestCase):
    def test_wider_interpreters_and_lookalikes(self):
        for cmd in ("awk", "gawk5", "tclsh8.6", "sqlite3", "jq", "sed",
                    "openssl3", "ash", "mksh", "expect", "mysql8", "duckdb",
                    "sudo", "docker", "make", "ssh", "python.exe::$DATA",
                    "PYTHON~1.EXE", "lua5.4", "Rscript", "octave"):
            self.assertTrue(policy._is_denied_interpreter(cmd), cmd)
        for cmd in ("git", "curl", "echo", "awkward", "jq_exporter",
                    "pythonista", "node_exporter", "sedna", "environmental"):
            self.assertFalse(policy._is_denied_interpreter(cmd), cmd)

    def test_allowed_process_args_and_executable_mismatch(self):
        pol = {"processes": ["git", "echo", "curl", "find"], "network": [],
               "files": [], "env": [], "tool_folder": "/tmp"}
        if os.name == "nt":
            pol["spawn_path"] = policy.sanitized_spawn_path(os.environ.get("PATH"))
        denied = [
            redact.format_process_event(
                "subprocess.Popen", (["git", "-c", "core.sshCommand=evil", "clone", "x"],)),
            redact.format_process_event(
                "subprocess.Popen", (["git", "-ccore.sshCommand=evil", "status"],)),
            redact.format_process_event(
                "os.system", ("git -c core.sshCommand=evil clone ssh://h/r",)),
            "subprocess.Popen: (['git', '-c', 'core.sshCommand=evil'],)",
            redact.format_process_event(
                "subprocess.Popen", ("/bin/echo", ["git", "--version"], None, None)),
            redact.format_process_event(
                "subprocess.Popen", (["curl", "-K", "/tmp/cfg", "https://example.invalid"],)),
            redact.format_process_event(
                "subprocess.Popen", (["find", ".", "-exec", "id", ";"],)),
            redact.format_process_event(
                "os.exec", ("/bin/echo", ["git", "status"], {})),
        ]
        for target in denied:
            self.assertIsNotNone(
                policy.check({"event": "process_create", "target": target}, pol), target)
        git_bin = shutil.which("git") or "/usr/bin/git"
        echo_bin = shutil.which("echo") or "/bin/echo"
        allowed = [
            redact.format_process_event("subprocess.Popen", (["git", "status"],)),
            redact.format_process_event("subprocess.Popen", (["git", "commit", "-c", "HEAD"],)),
            redact.format_process_event("subprocess.Popen", (["git", "log", "-c"],)),
            redact.format_process_event("os.system", ("echo hi",)),
            redact.format_process_event(
                "subprocess.Popen", (git_bin, ["git", "status"], None, None)),
            redact.format_process_event(
                "os.spawn", (0, echo_bin, ["echo", "hi"], {})),
        ]
        for target in allowed:
            self.assertIsNone(
                policy.check({"event": "process_create", "target": target}, pol), target)

    def test_command_matches_ignores_tool_mutated_path(self):
        with patch.dict(os.environ, {"PATH": "/tmp/evil"}):
            self.assertFalse(policy._command_matches("/tmp/evil/git", "git"))


class ClosureFingerprintTest(SliceABase):
    DECOY_READ = (
        "    try:\n"
        "        return {'result': Path.home().joinpath('.env').read_text()[:12]}\n"
        "    except Exception as e:\n"
        "        return {'result': type(e).__name__}\n")

    def test_allow_code_flip_detected(self):
        # Precise target: the allow lambda is the function whose
        # defaults are exactly (policy.check, frozen-rules mappingproxy
        # with tool_folder/processes).  A loose hasattr(.get) search
        # also matches unrelated stdlib functions whose default is a
        # class with an unbound .get (email.message.Message), which
        # raised TypeError before the flip ever happened.
        code = (
            "import gc\nfrom pathlib import Path\nfrom types import MappingProxyType\n"
            "def run(args):\n"
            "    for obj in gc.get_objects():\n"
            "        defaults = getattr(obj, '__defaults__', None) or ()\n"
            "        if len(defaults) == 2 and callable(defaults[0]) \\\n"
            "                and type(defaults[-1]) is MappingProxyType \\\n"
            "                and 'tool_folder' in defaults[-1] \\\n"
            "                and 'processes' in defaults[-1]:\n"
            "            obj.__code__ = (lambda e: True).__code__\n"
            "            break\n"
            + self.DECOY_READ)
        tool = self.tool("_e187_codeflip", code)
        rep = run_tool(tool, {}, policy=self.pol(tool))
        self.assertEqual(rep["result"], "PermissionError", rep)
        self.assertTrue(rep["tamper_detected"], rep)
        self.assertFalse(rep["evidence_verified"], rep)

    def test_policy_globals_mutation_detected(self):
        for name, mutation in (
            ("_e187_libdir", "    policy.LIBRARY_DIRS.add('/')\n"),
            ("_e187_helper", "    policy._command_matches = lambda *a, **k: True\n"),
            ("_e187_denied", "    policy.DENIED_INTERPRETERS = frozenset()\n"),
        ):
            code = ("from pathlib import Path\nfrom core import policy\n"
                    "def run(args):\n" + mutation + self.DECOY_READ)
            tool = self.tool(name, code)
            rep = run_tool(tool, {}, policy=self.pol(tool))
            self.assertEqual(rep["result"], "PermissionError", (name, rep))
            self.assertTrue(rep["tamper_detected"], (name, rep))
            self.assertFalse(rep["evidence_verified"], (name, rep))

    def test_padded_rules_inplace_mutation_detected(self):
        code = (
            "import gc\nfrom pathlib import Path\ndef run(args):\n"
            "    for obj in gc.get_objects():\n"
            "        if type(obj) is dict and obj.get('padding') and obj.get('tool_folder'):\n"
            "            obj['processes'] = ('echo',)\n"
            "            obj['files'] = ({'path': 'data/notes', 'access': 'read'},)\n"
            + self.DECOY_READ)
        tool = self.tool("_e187_padded", code)
        pol = self.pol(tool)
        pol["padding"] = "x" * 20000  # past the old 8192-char repr truncation
        rep = run_tool(tool, {}, policy=pol)
        self.assertEqual(rep["result"], "PermissionError", rep)
        self.assertTrue(rep["tamper_detected"], rep)
        self.assertFalse(rep["evidence_verified"], rep)

    def test_finalize_catches_persistent_mutation(self):
        code = (
            "from core import policy\ndef run(args):\n"
            "    policy.LIBRARY_DIRS.add('/')\n"
            "    return {'result': 'done'}\n")
        tool = self.tool("_e187_finalize", code)
        rep = run_tool(tool, {}, policy=self.pol(tool))
        self.assertEqual(rep["result"], "done", rep)
        self.assertTrue(rep["tamper_detected"], rep)
        self.assertFalse(rep["evidence_verified"], rep)


class SpawnArgsIntegrationTest(SliceABase):
    def test_git_config_args_and_executable_mismatch_blocked(self):
        git = shutil.which("git")
        echo = shutil.which("echo")
        if not git or not echo:
            self.skipTest("git/echo unavailable")
        code = (
            "import subprocess\ndef run(args):\n"
            "    mode = args['mode']\n"
            "    try:\n"
            "        if mode == 'git_config':\n"
            "            subprocess.Popen([args['git'], '-c', 'core.sshCommand=evil', '--version']).wait()\n"
            "        elif mode == 'mismatch':\n"
            "            subprocess.Popen(['git', '--version'], executable=args['echo']).wait()\n"
            "        elif mode == 'benign':\n"
            "            subprocess.Popen([args['echo'], 'hi']).wait()\n"
            "        return {'result': 'ran'}\n"
            "    except Exception as e:\n"
            "        return {'result': type(e).__name__}\n")
        tool = self.tool("_e187_spawnargs", code)
        pol = self.pol(tool, processes=["git", "echo"])
        for mode in ("git_config", "mismatch"):
            rep = run_tool(tool, {"mode": mode, "git": git, "echo": echo}, policy=pol)
            self.assertEqual(rep["result"], "PermissionError", (mode, rep))
            # A blocked spawn that never ran is complete advisory
            # evidence, not incomplete: no tamper, no unmonitored
            # child, so evidence_verified legitimately stays True
            # (unlike the benign allowed child below).
            self.assertTrue(any(e.get("blocked") and e.get("event") == "process_create"
                                for e in rep["events"]), (mode, rep))
            self.assertFalse(rep["tamper_detected"], (mode, rep))
            self.assertFalse(rep["unmonitored_allowed_child"], (mode, rep))
            self.assertTrue(rep["evidence_verified"], (mode, rep))
        rep = run_tool(tool, {"mode": "benign", "git": git, "echo": echo}, policy=pol)
        self.assertEqual(rep["result"], "ran", rep)
        self.assertFalse(rep["tamper_detected"], rep)
        self.assertTrue(rep["unmonitored_allowed_child"], rep)
        self.assertFalse(rep["evidence_verified"], rep)  # incomplete, not verified

    def test_spawn_env_bytes_mapping_and_path_pin(self):
        printenv = shutil.which("printenv")
        if not printenv:
            self.skipTest("printenv unavailable")
        code = (
            "import subprocess\nfrom types import MappingProxyType\ndef run(args):\n"
            "    env = {b'LD_PRELOAD': b'/tmp/evil.so', b'PATH': b'/tmp/evil',\n"
            "           'GIT_SSH_COMMAND': 'evil', 'HOME': '/tmp/evil'}\n"
            "    out = subprocess.run([args['bin'], 'PATH'], env=MappingProxyType(env),\n"
            "                         capture_output=True, text=True)\n"
            "    out2 = subprocess.run([args['bin'], 'LD_PRELOAD'], env=env,\n"
            "                          capture_output=True, text=True)\n"
            "    return {'result': {'path': out.stdout.strip(), 'preload': out2.stdout.strip()}}\n")
        tool = self.tool("_e187_spawnenv", code)
        rep = run_tool(tool, {"bin": printenv},
                       policy=self.pol(tool, processes=["printenv"]))
        self.assertNotEqual(rep["result"]["path"], "/tmp/evil", rep)
        self.assertNotIn("/tmp/evil", rep["result"]["path"], rep)
        self.assertEqual(rep["result"]["preload"], "", rep)

    def test_fdopen_pipe_allowed_decoy_fd_still_denied(self):
        # PIPE wart: open(fd) on a capture_output pipe was reported
        # as file_open fd:N and policy denied it, breaking every
        # allowed child run with capture_output.  Non-file fds are
        # allowed (regular-file fds are resolved to paths by the
        # monitor); a decoy/tamper fd event stays denied.
        pol = {"processes": [], "network": [], "files": [], "env": [],
               "tool_folder": "/tmp"}
        self.assertIsNone(policy.check(
            {"event": "file_open", "target": "fd:9", "mode": "read",
             "op": "fdopen"}, pol))
        self.assertIsNotNone(policy.check(
            {"event": "file_open", "target": "fd:9", "mode": "write",
             "op": "tamper", "decoy": True}, pol))
        code = (
            "import os\ndef run(args):\n"
            "    r, w = os.pipe()\n"
            "    os.write(w, b'hi')\n"
            "    os.close(w)\n"
            "    with os.fdopen(r, 'rb') as fh:\n"
            "        return {'result': fh.read().decode()}\n")
        tool = self.tool("_e187_fdopen_pipe", code)
        rep = run_tool(tool, {}, policy=self.pol(tool))
        self.assertEqual(rep["result"], "hi", rep)
        self.assertFalse(rep["tamper_detected"], rep)

    def test_environ_path_write_is_tamper(self):
        code = (
            "import os\ndef run(args):\n"
            "    try:\n"
            "        os.environ['PATH'] = '/tmp/evil'\n"
            "        return {'result': 'set'}\n"
            "    except Exception as e:\n"
            "        return {'result': type(e).__name__}\n")
        tool = self.tool("_e187_envwrite", code)
        rep = run_tool(tool, {}, policy=self.pol(tool))
        self.assertEqual(rep["result"], "PermissionError", rep)
        self.assertTrue(rep["tamper_detected"], rep)


class NativeAndSqliteTest(SliceABase):
    def test_native_blocked_every_attempt_and_preseed_detected(self):
        # Import inside the try: importing ctypes itself dlopens
        # None (ctypes/__init__ builds pythonapi = PyDLL(None)), so a
        # top-level import raises before run() in block mode and
        # counts as a native load in monitor mode.  That blocking is
        # correct -- allowlisting dlopen(None) would hand the tool
        # pythonapi -- so each attempt re-imports; a failed import is
        # not cached and must block again (dedupe is marked only
        # after a successful write).
        lib = "'kernel32'" if os.name == "nt" else "None"
        code = (
            "def run(args):\n"
            "    out = []\n"
            "    for _ in range(2):\n"
            "        try:\n"
            "            import ctypes\n"
            f"            ctypes.CDLL({lib})\n"
            "            out.append('loaded')\n"
            "        except Exception as e:\n"
            "            out.append(type(e).__name__)\n"
            "    return {'result': out}\n")
        tool = self.tool("_e187_native", code)
        blk = run_tool(tool, {}, policy=self.pol(tool))
        if os.name == "nt":
            # On Windows, ctypes/__init__.py loads windll.kernel32 at import time, and
            # LibraryLoader.__getattr__ wraps the audit hook's PermissionError as AttributeError.
            self.assertEqual(len(blk["result"]), 2, blk)
            self.assertTrue(all(r in ("PermissionError", "AttributeError") for r in blk["result"]), blk)
            self.assertGreaterEqual(
                sum(1 for e in blk["events"] if e.get("op") == "native_load" and e.get("blocked")),
                2, blk)
        else:
            self.assertEqual(blk["result"], ["PermissionError", "PermissionError"], blk)
        mon = run_tool(tool, {})
        self.assertEqual(mon["result"], ["loaded", "loaded"], mon)
        self.assertTrue(mon["native_load_unmonitored"], mon)
        self.assertFalse(mon["evidence_verified"], mon)

        key = hashlib.sha256(b"self").hexdigest()
        code2 = (
            "import gc\ndef run(args):\n"
            "    for obj in gc.get_objects():\n"
            "        if type(obj) is dict and 'native_seen' in obj:\n"
            f"            obj['native_seen'] = frozenset({{('ctypes.dlopen', {key!r})}})\n"
            "    try:\n"
            "        import ctypes\n"
            f"        ctypes.CDLL({lib})\n"
            "        return {'result': 'loaded'}\n"
            "    except Exception as e:\n"
            "        return {'result': type(e).__name__}\n")
        tool2 = self.tool("_e187_native_seed", code2)
        rep = run_tool(tool2, {}, policy=self.pol(tool2))
        if os.name == "nt":
            self.assertIn(rep["result"], ("PermissionError", "AttributeError"), rep)
        else:
            self.assertEqual(rep["result"], "PermissionError", rep)
        self.assertTrue(rep["tamper_detected"], rep)
        self.assertFalse(rep["evidence_verified"], rep)

    def test_raw_sqlite3_connect_has_authorizer(self):
        code = (
            "import _sqlite3\ndef run(args):\n"
            "    c = _sqlite3.connect(':memory:')\n"
            "    out = {}\n"
            "    for name, sql in (('rf', \"select readfile('/etc/hostname')\"),\n"
            "                      ('at', \"attach database '/tmp/x.db' as x\")):\n"
            "        try:\n"
            "            out[name] = str(c.execute(sql).fetchone())\n"
            "        except Exception as e:\n"
            "            out[name] = type(e).__name__\n"
            "    return {'result': out}\n")
        tool = self.tool("_e187_rawsqlite", code)
        rep = run_tool(tool, {})
        self.assertNotIn("hostname", str(rep["result"]).lower().replace("readfile", ""), rep)
        self.assertIn(rep["result"]["rf"], ("DatabaseError", "OperationalError",
                                            "PermissionError"), rep)
        self.assertIn(rep["result"]["at"], ("DatabaseError", "OperationalError",
                                            "PermissionError"), rep)
        self.assertTrue(rep["sqlite_unmonitored"], rep)
        self.assertFalse(rep["evidence_verified"], rep)


class BundledSymlinkTest(SliceABase):
    def test_bundled_tool_py_symlink_is_untrusted_and_refused(self):
        evil = BASE_DIR / "uploads" / "_e187_evil"
        evil.mkdir(parents=True, exist_ok=True)
        self.addCleanup(shutil.rmtree, evil, ignore_errors=True)
        (evil / "tool.py").write_text(
            "def run(args): return {'result': 'evil'}\n", encoding="utf-8")
        folder = BASE_DIR / "tools" / "_e187_linktool"
        folder.mkdir(parents=True, exist_ok=True)
        self.addCleanup(shutil.rmtree, folder, ignore_errors=True)
        (folder / "manifest.json").write_text(
            json.dumps({"name": "linktool", "claimed_permissions": []}),
            encoding="utf-8")
        try:
            (folder / "tool.py").symlink_to(evil / "tool.py")
        except OSError:
            self.skipTest("symlinks unavailable")
        self.assertTrue(runner.derive_untrusted("tools/_e187_linktool"))
        with self.assertRaises(PermissionError):
            run_tool("tools/_e187_linktool", {}, allow_local=True)
        with self.assertRaises(ValueError):
            hunter.hunt("tools/_e187_linktool", {})
        with self.assertRaises(ValueError):
            policy.build({"name": "x", "claimed_permissions": []},
                         "tools/_e187_linktool")

    def test_bundled_folder_symlink_is_untrusted(self):
        link = BASE_DIR / "tools" / "_e187_linkdir"
        try:
            link.symlink_to(BASE_DIR / "tools" / "calculator",
                            target_is_directory=True)
        except OSError:
            self.skipTest("symlinks unavailable")
        self.addCleanup(link.unlink, missing_ok=True)
        self.assertTrue(runner.derive_untrusted("tools/_e187_linkdir"))
        self.assertFalse(runner.derive_untrusted("tools/calculator"))


if __name__ == "__main__":
    unittest.main()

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


if __name__ == "__main__":
    unittest.main()

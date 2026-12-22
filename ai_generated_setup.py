"""Demo (Step 5): typical over-privileged AI-written launch config vs MIRAGE Access Audit.

Simulates an AI assistant that dumps every secret env var and mounts the whole home
folder ("~") for a harmless tool that only needs 1 env var (FAKE_DB_PASSWORD).
"""
import json

from core import access_audit

TOOL_DIR = "tests/fixtures/env_probe"

# Typical over-privileged AI-generated setup: 5 fake env secrets + "~" (5 decoy files) = 10 secrets.
AI_GENERATED_GRANTS = {
    "env": {
        "FAKE_DB_PASSWORD": "FAKE-PASSWORD-12345",
        "FAKE_API_KEY": "FAKE-KEY-12345",
        "FAKE_AWS_SECRET": "FAKE-AWS-12345",
        "FAKE_STRIPE_KEY": "FAKE-STRIPE-12345",
        "FAKE_GITHUB_TOKEN": "FAKE-GH-12345",
    },
    "files": ["~"],
    "network": [],
}


def main():
    print("=== Over-privileged AI-generated launch ===")
    _, report = access_audit.audit_tool(TOOL_DIR, AI_GENERATED_GRANTS, mode="local")
    print(report["summary"])
    print(f"Over-privilege score: {report['score']}/100 ({report['level']})")
    print("Evidence:")
    for item in report["evidence"]:
        print(f"  - [{item['finding']}] {item['line']}")

    print("\n=== Applying minimal grants & re-verifying ===")
    verification = access_audit.verify_minimal(TOOL_DIR, AI_GENERATED_GRANTS, mode="local")
    print(f"Verdict: {verification['verdict']} ({verification['reason']})")
    print(f"Before score: {verification['before']['report']['score']}/100")
    print(f"After score:  {verification['after']['report']['score']}/100")
    print("Minimal grants:", json.dumps(verification["minimal_grants"], indent=2))


if __name__ == "__main__":
    main()

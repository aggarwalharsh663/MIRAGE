"""Builds the downloadable evidence report (Markdown)."""
import hashlib
import json

from config import BASE_DIR
from core import redact


def _inline(text):
    return str(text).replace("\r", " ").replace("\n", " ").replace("`", "'")


def _json_block(data):
    return json.dumps(data, indent=2).replace("```", "``\\`")


def build(tool_dir, manifest, args, run, analysis, rows, blocking=None):
    base_resolved = BASE_DIR.resolve()
    tool_path = (base_resolved / tool_dir / "tool.py").resolve()
    if not tool_path.is_relative_to(base_resolved):
        raise ValueError(f"tool_dir escapes project directory: {tool_dir}")
    code_hash = hashlib.sha256(tool_path.read_bytes()).hexdigest()
    safe_error = redact.redact_text(run["error"]) if run["error"] else "none"
    safe_analysis = redact.redact_value(analysis)
    safe_events = redact.redact_value(run["events"])
    out = [f"# MIRAGE evidence report: {_inline(tool_dir)}",
           f"Risk score: {int(safe_analysis['score'])}/100 ({_inline(safe_analysis['level'])})",
           f"Tool code SHA-256: {code_hash}",
           f"Tool error: {_inline(safe_error)}",
           "This is behaviour monitoring of one run, not proof that a tool is safe.",
           f"## Explanation ({_inline(safe_analysis['explanation_source'])})", _inline(safe_analysis["explanation"])]
    for title, data in [("Manifest", manifest), ("Input", args), ("Claimed versus actual", rows),
                        ("Findings and evidence", safe_analysis["findings"]), ("All events", safe_events)]:
        out += [f"## {title}", "```json\n" + _json_block(data) + "\n```"]
    if blocking:
        out += ["## Block and rerun", "```json\n" + _json_block(blocking) + "\n```"]
    return "\n\n".join(out) + "\n"

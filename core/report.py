"""Builds the downloadable evidence report (Markdown)."""
import hashlib
import json

from config import BASE_DIR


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
    out = [f"# MIRAGE evidence report: {_inline(tool_dir)}",
           f"Risk score: {int(analysis['score'])}/100 ({_inline(analysis['level'])})",
           f"Tool code SHA-256: {code_hash}",
           f"Tool error: {_inline(run['error']) if run['error'] else 'none'}",
           "This is behaviour monitoring of one run, not proof that a tool is safe.",
           f"## Explanation ({_inline(analysis['explanation_source'])})", _inline(analysis["explanation"])]
    for title, data in [("Manifest", manifest), ("Input", args), ("Claimed versus actual", rows),
                        ("Findings and evidence", analysis["findings"]), ("All events", run["events"])]:
        out += [f"## {title}", "```json\n" + _json_block(data) + "\n```"]
    if blocking:
        out += ["## Block and rerun", "```json\n" + _json_block(blocking) + "\n```"]
    return "\n\n".join(out) + "\n"

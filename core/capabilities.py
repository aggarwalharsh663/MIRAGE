"""Single authoritative capability schema for MIRAGE manifests, policy, claims, and audit."""
from __future__ import annotations

import re
from typing import Any

ENV_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,127}$")
RESERVED_ENV_PREFIXES = ("PYTHON", "LD_", "DYLD_", "MIRAGE_")
RESERVED_ENV_NAMES = frozenset({"BASH_ENV", "ENV", "IFS", "PS4", "LLM_API_KEY", "*ALL*"})

CAPABILITY_SCHEMA: dict[str, dict[str, Any]] = {
    "file_read": {"scope": "relative_path", "default_authorized": False},
    "file_write": {"scope": "relative_path", "default_authorized": False},
    "network": {"scope": "host:port", "default_authorized": False},
    "process": {"scope": "executable_name", "default_authorized": False},
    "env_read": {"scope": "env_var_name", "default_authorized": False},
}

KNOWN_CAPABILITY_TYPES: frozenset[str] = frozenset(CAPABILITY_SCHEMA.keys())


class PolicyDeniedError(ValueError):
    """Raised when a syntactically valid, known capability is denied by trusted policy."""


def parse_capability(entry: str) -> tuple[str, str]:
    """Parse and validate the syntactic structure of a capability string (`kind:target`)."""
    if not isinstance(entry, str) or ":" not in entry:
        raise ValueError(f"malformed capability entry: {entry!r}")
    kind, _, target = entry.partition(":")
    if kind not in KNOWN_CAPABILITY_TYPES:
        raise ValueError(f"unknown capability type: {kind!r}")
    if not isinstance(target, str) or not target:
        raise ValueError(f"malformed capability target for {kind}: {entry!r}")
    if kind == "env_read":
        if target in RESERVED_ENV_NAMES or target.startswith(RESERVED_ENV_PREFIXES) or not ENV_NAME_RE.match(target):
            raise ValueError(f"malformed or restricted env_read capability: {target!r}")
    return kind, target

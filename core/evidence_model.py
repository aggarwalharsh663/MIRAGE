"""Centralized evidence-trust state and strict projection helpers.

Enforces MIRAGE's core trust invariants from a single source of truth:
- Missing, null, malformed, or non-boolean ``evidence_verified`` never becomes verified.
- Snapshot integrity never implies event authenticity or evidence completeness.
- Policy authorization never implies monitoring completeness or confinement.
- ``events_authenticated`` is True only when both ``event_authenticity == 'host_authenticated'``
  and ``events_unforgeable is True``.
"""
from __future__ import annotations

import re
from typing import Any

# Optional fields are projected with strict types: booleans must be real
# bools (a truthy "false" string must never ride through), and string fields
# must be short machine tokens, never arbitrary container-authored text.
OPTIONAL_BOOL_TRUST_FIELDS = (
    "snapshot_integrity_verified",
    "host_observed_network_paths_validated",
    "sqlite_blocked_attempt_observed",
    "sqlite_confinement_verified",
    "unmonitored_allowed_child",
    "native_load_unmonitored",
    "sqlite_unmonitored",
    "tamper_detected",
)
OPTIONAL_STR_TRUST_FIELDS = (
    "host_observed_network_reconciliation",
    "sqlite_confinement",
    "sqlite_local_mode",
)
OPTIONAL_TRUST_FIELDS = OPTIONAL_BOOL_TRUST_FIELDS + OPTIONAL_STR_TRUST_FIELDS

_TOKEN_RE = re.compile(r"^[a-z0-9][a-z0-9_.:=/-]{0,119}$")


def _strict_token(value: Any, default: str) -> str:
    """Project a machine token, normalising case instead of dropping it.

    Known tokens are lowercase; a mixed-case spelling of the same token
    (``Host_Authenticated``) normalises to its canonical lowercase form so
    downstream exact comparisons still work. Anything that is not a short
    machine token after lowercasing (spaces, punctuation, free text) fails
    closed to ``default`` -- normalisation never upgrades a value, it only
    canonicalises its case.
    """
    if not isinstance(value, str):
        return default
    lowered = value.lower()
    return lowered if _TOKEN_RE.fullmatch(lowered) else default


def evidence_bool_status(result: Any) -> str:
    """Strictly classify ``result['evidence_verified']`` as verified / unverified / unknown.

    Accepts only an exact Python ``bool`` ``True`` as ``'verified'``. Strings such as
    ``'true'`` or ``'verified'``, integers such as ``1``, ``None``, missing keys, and
    non-dict inputs fail closed as ``'unknown'``.
    """
    if not isinstance(result, dict) or "evidence_verified" not in result:
        return "unknown"
    val = result["evidence_verified"]
    if type(val) is bool:
        return "verified" if val else "unverified"
    return "unknown"


def project_trust_fields(
    source: Any,
    *,
    default_trust_class: str = "advisory_in_process",
) -> dict[str, Any]:
    """Project independent evidence-trust properties without upgrading missing fields."""
    if not isinstance(source, dict):
        return {
            "evidence_verified": False,
            "evidence_trust_class": _strict_token(default_trust_class, "advisory_in_process"),
            "events_unforgeable": False,
            "event_authenticity": "unknown",
            "events_authenticated": False,
            "evidence_completeness": "unknown",
            "host_observed_network_corroboration": "not_observed",
        }
    ev_ver = source.get("evidence_verified") is True
    ev_unforgeable = source.get("events_unforgeable") is True
    trust_class = _strict_token(source.get("evidence_trust_class"), _strict_token(default_trust_class, "advisory_in_process"))
    ev_auth = _strict_token(source.get("event_authenticity"), "unknown")
    ev_comp = _strict_token(source.get("evidence_completeness"), "unknown")
    ev_corr = _strict_token(source.get("host_observed_network_corroboration"), "not_observed")
    # Consistency: a self-claiming / legacy / container-authored result must
    # not project contradictory trust. Incomplete completeness, a failed /
    # incomplete / timeout status, tamper, or an unmonitored native / sqlite
    # / child subsystem downgrades verified -- projection never upgrades.
    status = _strict_token(source.get("evidence_status"), "")
    downgrade = (
        ev_comp.startswith("incomplete")
        or status in ("failed", "incomplete", "timeout", "invalid", "verification_error")
        or source.get("tamper_detected") is True
        or source.get("unmonitored_allowed_child") is True
        or source.get("native_load_unmonitored") is True
        or source.get("sqlite_unmonitored") is True
    )
    if downgrade:
        ev_ver = False
    # Note: completeness may legitimately be "complete_snapshot_only" while
    # verified is False (snapshot complete, events unauthenticated) -- that
    # is not a contradiction and is preserved.
    if _strict_token(source.get("evidence_trust_class"), "").startswith("advisory") and ev_auth == "host_authenticated":
        # Advisory in-process events are forgeable by same-process code;
        # they cannot also be host-authenticated.
        ev_auth = "advisory_in_process_unverified"
        ev_unforgeable = False
    out: dict[str, Any] = {
        "evidence_verified": ev_ver,
        "evidence_trust_class": trust_class,
        "events_unforgeable": ev_unforgeable,
        "event_authenticity": ev_auth,
        "events_authenticated": (ev_auth == "host_authenticated" and ev_unforgeable),
        "evidence_completeness": ev_comp,
        "host_observed_network_corroboration": ev_corr,
    }
    for key in OPTIONAL_BOOL_TRUST_FIELDS:
        if key in source:
            out[key] = source[key] is True
    for key in OPTIONAL_STR_TRUST_FIELDS:
        if key in source:
            out[key] = _strict_token(source[key], "unknown")
    if out.get("sqlite_confinement_verified") is True and out.get("sqlite_confinement") not in (
        "os_container_isolated", "host_isolated",
    ):
        # Advisory/unknown SQLite confinement is never "verified".
        out["sqlite_confinement_verified"] = False
    return out

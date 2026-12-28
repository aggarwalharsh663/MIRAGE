"""Centralized evidence-trust state and strict projection helpers.

Enforces MIRAGE's core trust invariants from a single source of truth:
- Missing, null, malformed, or non-boolean ``evidence_verified`` never becomes verified.
- Snapshot integrity never implies event authenticity or evidence completeness.
- Policy authorization never implies monitoring completeness or confinement.
- ``events_authenticated`` is True only when both ``event_authenticity == 'host_authenticated'``
  and ``events_unforgeable is True``.
"""
from __future__ import annotations

from typing import Any

OPTIONAL_TRUST_FIELDS = (
    "snapshot_integrity_verified",
    "host_observed_network_reconciliation",
    "sqlite_confinement",
    "sqlite_local_mode",
    "sqlite_blocked_attempt_observed",
    "sqlite_confinement_verified",
    "unmonitored_allowed_child",
)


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
            "evidence_trust_class": default_trust_class,
            "events_unforgeable": False,
            "event_authenticity": "unknown",
            "events_authenticated": False,
            "evidence_completeness": "unknown",
            "host_observed_network_corroboration": "not_observed",
        }
    ev_ver = source.get("evidence_verified") is True
    ev_unforgeable = source.get("events_unforgeable") is True
    raw_trust_class = source.get("evidence_trust_class")
    trust_class = raw_trust_class if (isinstance(raw_trust_class, str) and raw_trust_class) else default_trust_class
    raw_auth = source.get("event_authenticity")
    ev_auth = raw_auth if (isinstance(raw_auth, str) and raw_auth) else "unknown"
    raw_comp = source.get("evidence_completeness")
    ev_comp = raw_comp if (isinstance(raw_comp, str) and raw_comp) else "unknown"
    raw_corr = source.get("host_observed_network_corroboration")
    ev_corr = raw_corr if (isinstance(raw_corr, str) and raw_corr) else "not_observed"
    out: dict[str, Any] = {
        "evidence_verified": ev_ver,
        "evidence_trust_class": trust_class,
        "events_unforgeable": ev_unforgeable,
        "event_authenticity": ev_auth,
        "events_authenticated": (ev_auth == "host_authenticated" and ev_unforgeable),
        "evidence_completeness": ev_comp,
        "host_observed_network_corroboration": ev_corr,
    }
    for key in OPTIONAL_TRUST_FIELDS:
        if key in source:
            out[key] = source[key]
    return out

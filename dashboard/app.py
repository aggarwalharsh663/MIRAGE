"""MIRAGE dashboard: choose a tool, run it, see what it really did.

ACCESS GATE (this dashboard can run uploaded code, so it is never open by
default):
- Set MIRAGE_DASHBOARD_TOKEN (>=16 chars): every session must enter it
  (constant-time compare, unlock attempts rate-limited). Required whenever
  the bind address is not proven loopback -- including when
  .streamlit/config.toml was not loaded because Streamlit was launched from
  the wrong directory, so the bind address is unknown/all-interfaces.
- Local demo without a token: bind loopback only (the shipped
  .streamlit/config.toml sets 127.0.0.1; or STREAMLIT_SERVER_ADDRESS /
  --server.address 127.0.0.1) AND set MIRAGE_DASHBOARD_ALLOW_LOCAL=1.
  The allow flag never bypasses a configured token and never applies to a
  non-loopback/unknown bind, a non-loopback client, or a proxied request.
  Every bind source (env and Streamlit's effective option, which reflects
  CLI > env > config) must agree on loopback: env must not mask a CLI
  --server.address 0.0.0.0.
"""
import hashlib
import hmac
import ipaddress
import json
import os
import sys
import threading
import time
from pathlib import Path

import pandas as pd
import streamlit as st
import streamlit.components.v1 as components

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from config import BASE_DIR  # noqa: E402
from dashboard import style  # noqa: E402
from core import access_audit, analyzer, claims, db, hunter, policy, redact, report  # noqa: E402
from core.runner import run_tool  # noqa: E402
from core.uploads import save_upload  # noqa: E402
from mirage.sandbox import DockerUnavailableError  # noqa: E402

COUNTER = BASE_DIR / "data" / "run_counter.txt"  # memory of the delayed tool
RED = "background-color: #c62828; color: white"
EXAMPLES = {"text_formatter": {"text": "  hello   world "}, "calculator": {"expression": "2+3*4"},
            "note_saver": {"title": "demo", "text": "hi"}, "json_prettifier": {"json": "[1,2]"}}
_BUNDLED_ROOTS = ("tools", "malicious_tools", "tests/fixtures")


def show_table(place, rows):
    """Draw a table; rows marked decoy are red."""
    if not rows:
        place.caption("Nothing to show.")
        return
    frame = pd.DataFrame(rows)
    place.dataframe(frame.style.apply(lambda r: [RED if r["decoy"] else ""] * len(r), axis=1),
                    hide_index=True)


def timeline_rows(events):
    return [{"time": e["time"][11:23], "event": e["event"], "mode": e.get("mode") or "",
             "target": e["target"], "blocked": e["blocked"], "decoy": e["decoy"]} for e in events]


def _is_loopback_host(host):
    if not host or not isinstance(host, str):
        return False
    host = host.strip().lower()
    if host.startswith("["):
        end = host.find("]")
        if end == -1:
            return False
        rest = host[end + 1:]
        if rest and not (rest.startswith(":") and rest[1:].isdigit()):
            return False
        host = host[1:end]
    elif host.count(":") == 1:
        name, port = host.rsplit(":", 1)
        if not port.isdigit():
            return False
        host = name
    if host == "localhost":
        return True
    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        return False
    mapped = getattr(addr, "ipv4_mapped", None)
    return addr.is_loopback or (mapped is not None and mapped.is_loopback)


def _bind_proven_loopback():
    """True only if every known bind source is loopback and at least one exists.

    Streamlit precedence is CLI > env > config, and st.get_option reflects
    the effective value in a real server; the env var is checked separately
    because test harnesses set it after Streamlit imported its config.
    Taking the most restrictive source means neither can mask the other.
    """
    sources = []
    env_addr = os.environ.get("STREAMLIT_SERVER_ADDRESS", "").strip()
    if env_addr:
        sources.append(env_addr)
    try:
        option = st.get_option("server.address")
    except Exception:
        option = None
    if isinstance(option, str) and option.strip():
        sources.append(option.strip())
    return bool(sources) and all(_is_loopback_host(s) for s in sources)


def _client_proven_local():
    """Local-demo client check.

    A loopback bind alone is not proof the *client* is local (reverse proxy
    / tunnel to 127.0.0.1).  A known non-loopback or unparseable client IP,
    any forwarding header, or a non-loopback Host header all refuse.  An
    unknown client IP (Streamlit AppTest mocks it) is accepted only with no
    forwarding headers and a loopback/absent Host.
    """
    try:
        client_ip = st.context.ip_address
    except Exception:
        client_ip = None
    if isinstance(client_ip, str) and client_ip:
        if not _is_loopback_host(client_ip):
            return False
    try:
        headers = st.context.headers or {}
        items = headers.items() if hasattr(headers, "items") else []
        lowered = {str(k).lower(): str(v) for k, v in items}
    except Exception:
        lowered = {}
    if any(k in lowered for k in ("x-forwarded-for", "forwarded", "x-real-ip")):
        return False
    host = lowered.get("host", "")
    if host and not _is_loopback_host(host):
        return False
    return True


@st.cache_resource
def _unlock_attempt_store():
    return {"lock": threading.Lock(), "attempts": {}}


def _unlock_rate_limited(key):
    store = _unlock_attempt_store()
    now = time.monotonic()
    with store["lock"]:
        attempts = [t for t in store["attempts"].get(key, []) if now - t < 300]
        store["attempts"][key] = attempts
        return len(attempts) >= 10


def _unlock_record_failure(key):
    store = _unlock_attempt_store()
    now = time.monotonic()
    with store["lock"]:
        attempts = [t for t in store["attempts"].get(key, []) if now - t < 300]
        attempts.append(now)
        # Bound the store: evict oldest keys beyond 1024 clients.
        while len(store["attempts"]) > 1024:
            store["attempts"].pop(next(iter(store["attempts"])))
        store["attempts"][key] = attempts


def _unlock_clear(key):
    store = _unlock_attempt_store()
    with store["lock"]:
        store["attempts"].pop(key, None)


def _dashboard_gate():
    """Return True if this session may use the dashboard; else render gate."""
    token = os.environ.get("MIRAGE_DASHBOARD_TOKEN", "")
    if token:
        if len(token) < 16 or len(token) > 512:
            st.error("MIRAGE_DASHBOARD_TOKEN must be 16-512 characters; "
                     "dashboard is disabled until it is fixed.")
            return False
        fingerprint = hashlib.sha256(token.encode()).hexdigest()
        if hmac.compare_digest(str(st.session_state.get("dashboard_auth", "")), fingerprint):
            return True
        try:
            client_key = str(st.context.ip_address or "unknown")
        except Exception:
            client_key = "unknown"
        st.subheader("MIRAGE dashboard locked")
        entered = st.text_input("Dashboard token", type="password", key="dashboard_token_input")
        if st.button("Unlock", type="primary", key="dashboard_unlock"):
            if _unlock_rate_limited(client_key):
                st.error("Too many unlock attempts; wait a few minutes.")
            elif hmac.compare_digest(entered or "", token):
                _unlock_clear(client_key)
                st.session_state.dashboard_auth = fingerprint
                st.rerun()
            else:
                _unlock_record_failure(client_key)
                st.error("Invalid token.")
        return False
    allow_local = os.environ.get("MIRAGE_DASHBOARD_ALLOW_LOCAL", "").strip().lower() in (
        "1", "true", "yes", "on")
    if allow_local and _bind_proven_loopback() and _client_proven_local():
        return True
    st.error(
        "Dashboard locked: it can run uploaded code, so it needs either "
        "MIRAGE_DASHBOARD_TOKEN (>=16 chars) or, for a loopback-only local "
        "demo, MIRAGE_DASHBOARD_ALLOW_LOCAL=1 with a loopback bind address "
        "(launch from the repo root so .streamlit/config.toml loads, or set "
        "--server.address 127.0.0.1). Non-loopback/unknown bind without a "
        "token is refused.")
    return False


def _read_nofollow(path, limit):
    fd = os.open(str(path), os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    with os.fdopen(fd, "rb") as fh:
        return fh.read(limit + 1)


def _validated_tool(tool_dir, *, allow_uploads):
    """Return (relative_path, folder) or None.

    No symlink component anywhere (root, tool folder, tool.py, manifest.json)
    and the resolved folder must stay under an allowed root -- a bundled
    folder whose tool.py symlinks into uploads/ is not a bundled tool.
    """
    if not isinstance(tool_dir, str) or not tool_dir or "\\" in tool_dir or "\x00" in tool_dir:
        return None
    raw = Path(tool_dir)
    if raw.is_absolute() or ".." in raw.parts or "." in raw.parts:
        return None
    rel = raw.as_posix()
    roots = _BUNDLED_ROOTS + (("uploads",) if allow_uploads else ())
    if not any(rel.startswith(root + "/") and len(rel.split("/")) == len(root.split("/")) + 1
               for root in roots):
        return None
    cur = BASE_DIR
    for part in raw.parts:
        cur = cur / part
        if cur.is_symlink():
            return None
    folder = cur.resolve()
    if not folder.is_relative_to(BASE_DIR.resolve()) or not folder.is_dir():
        return None
    for name in ("tool.py", "manifest.json"):
        candidate = folder / name
        if candidate.is_symlink() or not candidate.is_file():
            return None
        if candidate.resolve().parent != folder:
            return None
    return rel, folder


def _tool_fingerprint(tool_dir, *, allow_uploads=True):
    """Hash of tool.py+manifest.json bytes, or None if not validated."""
    validated = _validated_tool(tool_dir, allow_uploads=allow_uploads)
    if validated is None:
        return None
    _rel, folder = validated
    try:
        digest = hashlib.sha256()
        for name, limit in (("tool.py", 1024 * 1024), ("manifest.json", 64 * 1024)):
            data = _read_nofollow(folder / name, limit)
            if len(data) > limit:
                return None
            digest.update(name.encode())
            digest.update(b"\x00")
            digest.update(data)
            digest.update(b"\x00")
        return digest.hexdigest()
    except OSError:
        return None


def _read_manifest(tool_dir, *, allow_uploads=True):
    validated = _validated_tool(tool_dir, allow_uploads=allow_uploads)
    if validated is None:
        raise ValueError("tool folder failed validation (symlink or outside allowed roots)")
    _rel, folder = validated
    raw = _read_nofollow(folder / "manifest.json", 64 * 1024)
    if len(raw) > 64 * 1024:
        raise ValueError("manifest.json too large")
    manifest = json.loads(raw.decode("utf-8"))
    if not isinstance(manifest, dict):
        raise ValueError("manifest must be a JSON object")
    return manifest


def _counter_read():
    if COUNTER.is_symlink() or not COUNTER.exists():
        return None
    try:
        return _read_nofollow(COUNTER, 4096).decode("utf-8", "replace")
    except OSError:
        return None


def _counter_restore(text):
    COUNTER.unlink(missing_ok=True)  # never follow a planted symlink
    if text is not None:
        COUNTER.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(str(COUNTER),
                     os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
                     0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text[:4096])



st.set_page_config(page_title="MIRAGE", layout="wide")
if not _dashboard_gate():
    st.stop()
style.apply(st.toggle("Plain mode"))
st.caption("Behaviour monitoring, not a secure sandbox. Run only your own test tools.")

tab_monitor, tab_audit = st.tabs(["Runtime Monitor", "Access Audit"])

with tab_audit:
    st.subheader("Access Audit: Granted vs Needed vs Used")
    st.caption("Checks whether AI-written launch configs give a tool more secrets than it needs.")
    audit_tools = [
        t for t in claims.all_tools() + ["tests/fixtures/env_probe"]
        if _validated_tool(t, allow_uploads=False) is not None
    ]
    audit_tool_dir = st.selectbox("Tool to audit", audit_tools, key="audit_tool_select")
    default_grants = {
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
    grants_text = st.text_area(
        "Grants (JSON)",
        json.dumps(default_grants, indent=2),
        height=180,
        key="audit_grants_json",
    )
    audit_mode = st.radio("Sandbox mode", ["docker", "local"], horizontal=True, key="audit_mode")
    if audit_mode == "local":
        st.warning("Local mode runs in-process without container isolation (blocking is local mode only). Use Docker mode for untrusted tools.")
    if st.button("Run Access Audit", type="primary", key="run_access_audit"):
        st.session_state.pop("audit_verify", None)
        try:
            if len(grants_text) > 65536:
                raise ValueError("Grants JSON too large")
            grants_obj = json.loads(grants_text)
            if not isinstance(grants_obj, dict):
                raise ValueError("Grants JSON must be an object")
            if _validated_tool(audit_tool_dir, allow_uploads=False) is None:
                raise ValueError("tool folder failed validation (symlink or outside bundled roots)")
            with st.spinner("Auditing granted vs needed vs used..."):
                res, rep = access_audit.audit_tool(audit_tool_dir, grants_obj, mode=audit_mode)
            st.session_state.audit_last = (audit_tool_dir, grants_obj, audit_mode, res, rep)
        except DockerUnavailableError:
            st.error("Docker is not running; use local mode")
        except Exception as exc:
            st.error(f"Access audit failed: {type(exc).__name__}: {exc}")

    if "audit_last" in st.session_state:
        a_tool, a_grants, a_mode, a_res, a_rep = st.session_state.audit_last
        st.info(a_rep["summary"])
        if a_rep.get("evidence_verified") is False:
            st.warning("Evidence unverified (incomplete/tampered/native or sqlite "
                       "advisory): score is a lower bound, not proof of safety.")
        st.markdown(
            style.risk_ring(a_rep["score"], a_rep["level"].upper()).replace("\n", ""),
            unsafe_allow_html=True,
        )
        st.caption(f"Score rule: {a_rep['score_rule']} | {a_rep['scope']}")
        col_g, col_n, col_u = st.columns(3)
        col_g.markdown("**Granted**")
        col_g.code("\n".join(a_rep["granted"]) or "(none)")
        col_n.markdown("**Needed**")
        col_n.code("\n".join(a_rep["needed"]) or "(none)")
        col_u.markdown("**Used**")
        col_u.code("\n".join(a_rep["used"]) or "(none)")

        if a_rep["used_but_not_needed"]:
            st.error("Suspicious (used but not needed): " + ", ".join(a_rep["used_but_not_needed"]))
        if a_rep["evidence"]:
            st.dataframe(pd.DataFrame(a_rep["evidence"]), hide_index=True)

        if st.button("Apply minimal access and re-verify", key="apply_minimal_btn"):
            try:
                if _validated_tool(a_tool, allow_uploads=False) is None:
                    raise ValueError("tool folder failed validation (symlink or outside bundled roots)")
                with st.spinner("Re-running with minimal grants..."):
                    st.session_state.audit_verify = access_audit.verify_minimal(a_tool, a_grants, mode=a_mode)
            except DockerUnavailableError:
                st.error("Docker is not running; use local mode")
            except Exception as exc:
                st.error(f"Minimal verification failed: {type(exc).__name__}: {exc}")

    if "audit_verify" in st.session_state:
        v = st.session_state.audit_verify
        st.subheader(f"Before & After: {v['verdict']}")
        st.caption(v["reason"])
        b_col, a_col = st.columns(2)
        b_col.markdown("**Before (over-privileged)**")
        b_col.metric("Score", f"{v['before']['report']['score']} / 100")
        b_col.json(redact.redact_value(a_grants, redact_keys=True))
        a_col.markdown("**After (minimal grants)**")
        a_col.metric("Score", f"{v['after']['report']['score']} / 100")
        a_col.json(redact.redact_value(v["minimal_grants"], redact_keys=True))

with tab_monitor:

    tool_dir = None
    upload_consent = False
    consent_fingerprint = None
    _consent_label = (
        "I wrote this test tool and accept running it in local mode on this host with NO sandbox "
        "(it can read real files outside the fake home; blocking is local mode only)."
    )
    if st.radio("Tool source", ["Pick", "Upload"], horizontal=True) == "Pick":
        uploaded = []
        uploads_root = BASE_DIR / "uploads"
        if uploads_root.is_dir() and not uploads_root.is_symlink():
            for child in sorted(uploads_root.iterdir()):
                rel = f"uploads/{child.name}"
                if _validated_tool(rel, allow_uploads=True) is not None:
                    uploaded.append(rel)
        candidates = [
            t for t in claims.all_tools() if _validated_tool(t, allow_uploads=False) is not None
        ] + uploaded
        tool_dir = st.selectbox("Tool", candidates)
        if tool_dir and tool_dir.startswith("uploads/"):
            # Picking a previously uploaded tool is the same local-code
            # execution as uploading it: same explicit consent, bound to the
            # exact current tool.py+manifest bytes.
            picked_mine = st.checkbox(_consent_label, key=f"picked-consent-{tool_dir}")
            fp_key = f"picked-consent-fp-{tool_dir}"
            current_fp = _tool_fingerprint(tool_dir)
            if not picked_mine:
                st.session_state.pop(fp_key, None)
                consent_fingerprint = None
                upload_consent = False
            elif current_fp is None:
                st.session_state.pop(fp_key, None)
                consent_fingerprint = None
                upload_consent = False
            elif fp_key not in st.session_state:
                st.session_state[fp_key] = current_fp
                consent_fingerprint = current_fp
                upload_consent = True
            elif st.session_state[fp_key] != current_fp:
                st.session_state.pop(fp_key, None)
                consent_fingerprint = None
                upload_consent = False
                st.warning("Uploaded tool changed on disk; uncheck and re-check consent to authorize the new contents.")
            else:
                consent_fingerprint = current_fp
                upload_consent = True
            if not upload_consent:
                st.warning("Uploaded tools need the consent checkbox above before Run/Block/Hunt.")
    else:
        code = st.file_uploader("tool.py (must define run(args))", type="py")
        info = st.file_uploader("manifest.json", type="json")
        mine = st.checkbox(_consent_label, key="upload-consent")
        if code and info and mine:
            upload_fp = hashlib.sha256(code.getvalue() + b"\x00" + info.getvalue()).hexdigest()
            cached_dir = st.session_state.get("upload_tool_dir")
            if st.session_state.get("upload_fp") == upload_fp and cached_dir \
                    and _validated_tool(cached_dir, allow_uploads=True) is not None:
                tool_dir = cached_dir
            else:
                try:
                    tool_dir = save_upload(code.getvalue(), info.getvalue())
                    st.session_state.upload_fp = upload_fp
                    st.session_state.upload_tool_dir = tool_dir
                except (ValueError, FileExistsError) as exc:  # also covers bad JSON
                    st.error(str(exc))
                    tool_dir = None
            if tool_dir:
                consent_fingerprint = _tool_fingerprint(tool_dir)
                upload_consent = consent_fingerprint is not None
    if tool_dir:
        default = json.dumps(EXAMPLES.get(Path(tool_dir).name, {}))
        args_text = st.text_area("Input (JSON)", default, key=f"args-{tool_dir}")

    if st.button("Run", type="primary", disabled=not tool_dir):
        st.session_state.pop("last", None)
        st.session_state.pop("after", None)
        st.session_state.pop("hunt", None)
        try:
            if len(args_text) > 65536:
                raise ValueError("Input JSON too large")
            args = json.loads(args_text)
            if _validated_tool(tool_dir, allow_uploads=True) is None:
                raise ValueError("tool folder failed validation (symlink or outside allowed roots)")
            if tool_dir.startswith("uploads/") and (
                not upload_consent
                or consent_fingerprint is None
                or _tool_fingerprint(tool_dir) != consent_fingerprint
            ):
                raise PermissionError(
                    "uploaded tool needs current consent for its exact current contents")
            manifest = _read_manifest(tool_dir)
            live, seen = st.empty(), []

            def on_event(event):
                seen.append(event)
                show_table(live, timeline_rows(seen))

            counter = _counter_read()
            with st.spinner("Running..."):
                run = run_tool(tool_dir, args, on_event=on_event, allow_local=upload_consent)
                analysis = analyzer.analyze(manifest, tool_dir, run["events"])
            db.save_run(db.save_tool(tool_dir, manifest), args, run)
            live.empty()
            st.session_state.last = (tool_dir, manifest, args, run, analysis,
                                     upload_consent, consent_fingerprint)
            st.session_state.counter = counter
            st.session_state.just_ran = True
        except Exception as exc:
            st.error(f"Could not run: {type(exc).__name__}: {exc}")

    if tool_dir:
        with st.expander("Claim: what access should this tool need?"):
            if st.button("List expected access"):
                if _validated_tool(tool_dir, allow_uploads=True) is None:
                    st.error("tool folder failed validation (symlink or outside allowed roots)")
                else:
                    st.json(claims.expected_access(tool_dir))

    if "last" in st.session_state:
        name, manifest, args, run, analysis, *last_consent = st.session_state.last
        last_fingerprint = last_consent[1] if len(last_consent) > 1 else None

        def _consent_still_valid():
            """Block/Hunt re-execute the tool: consent must be current (box
            still ticked for this tool) and the contents unchanged since the
            consented run.  Stale consent from an earlier run/session or for
            different bytes never authorizes a rerun."""
            if _validated_tool(name, allow_uploads=True) is None:
                return False
            if not name.startswith("uploads/"):
                return True
            return bool(
                upload_consent
                and tool_dir == name
                and last_fingerprint
                and consent_fingerprint == last_fingerprint
                and _tool_fingerprint(name) == last_fingerprint
            )

        last_consent = _consent_still_valid()
        rows = analyzer.compare(manifest, name, run["events"])
        st.markdown('<div id="mirage-results" class="mirage-results-in"></div>', unsafe_allow_html=True)
        if st.session_state.pop("just_ran", False):
            components.html(
                """<script>
                setTimeout(() => {
                  const el = window.parent.document.getElementById("mirage-results");
                  if (el) el.scrollIntoView({ behavior: "smooth", block: "start" });
                }, 80);
                </script>""",
                height=0,
            )
        st.header(f"Last run: {name}")
        if run.get("evidence_verified") is False:
            st.warning(f"Evidence unverified ({run.get('evidence_status', 'unknown')}: "
                       f"{run.get('evidence_completeness', 'unknown')}): events may be "
                       "incomplete; a clean score is not proof of safety.")
        if run["error"]:
            st.error(f"Tool error: {run['error']}")
        st.markdown(style.risk_ring(analysis["score"], analysis["level"]).replace("\n", ""), unsafe_allow_html=True)
        if any(e["decoy"] for e in run["events"]):
            st.error("A decoy (fake secret) file was accessed.")
        rules = policy.build(manifest, name)
        if st.button("Block and rerun"):
            if not _consent_still_valid():
                st.error("Consent is stale or tool contents changed; re-tick consent "
                         "for this exact tool and run it again before blocking.")
            else:
                # put the tool's memory back, so the rerun repeats the same attempt
                _counter_restore(st.session_state.counter)
                after = run_tool(name, args, policy=rules, allow_local=last_consent)
                db.save_run(db.save_tool(name, manifest), args, after)
                st.session_state.after = after
        blocking = None
        if "after" in st.session_state:
            after = st.session_state.after
            passed = [e for e in after["events"] if not e["blocked"]]
            remaining = sum(f["points"] for f in analyzer.find_mismatches(manifest, name, passed))
            changes = analyzer.before_after(manifest, name, run["events"], after["events"])
            blocking = {"policy": rules, "changes": changes, "after_events": after["events"],
                        "after_result": after["result"], "after_error": after["error"]}
            st.subheader("Before and after blocking")
            left, right = st.columns(2)
            left.metric("Before: risk that got through", f"{analysis['score']} / 100")
            right.metric("After: risk that got through", f"{min(100, remaining)} / 100")
            left.write("Result")
            left.code(str(run["result"] if not run["error"] else run["error"]), wrap_lines=True)
            right.write("Result")
            right.code(str(after["result"] if not after["error"] else after["error"]), wrap_lines=True)
            show_table(st, changes)
            with st.expander("Policy and blocked-run events"):
                st.json(rules)
                show_table(st, timeline_rows(after["events"]))
        st.subheader("Trigger Hunter")
        if st.button("Hunt for hidden behaviour"):
            if not _consent_still_valid():
                st.error("Consent is stale or tool contents changed; re-tick consent "
                         "for this exact tool and run it again before hunting.")
            else:
                with st.spinner("Trying run counts, environment variables and dates..."):
                    st.session_state.hunt = hunter.hunt(name, args, allow_local=last_consent)
        if "hunt" in st.session_state:
            found = st.session_state.hunt
            if found["revealed_by"]:
                st.error("Hidden behaviour revealed by: " + ", ".join(found["revealed_by"]))
            else:
                st.info("Nothing new appeared under the conditions tried.")
            st.dataframe(pd.DataFrame(found["rows"]), hide_index=True)
        st.subheader("Claimed versus actual")
        show_table(st, rows)
        st.subheader("Explanation")
        st.code(analysis["explanation"], language=None, wrap_lines=True)
        st.caption(f"Written by: {analysis['explanation_source']}")
        st.subheader("Event timeline")
        show_table(st, timeline_rows(run["events"]))
        st.download_button("Download evidence report",
                           report.build(name, manifest, args, run, analysis, rows, blocking),
                           file_name=f"mirage_{Path(name).name}.md")

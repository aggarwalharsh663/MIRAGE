"""MIRAGE dashboard: choose a tool, run it, see what it really did.

ACCESS GATE (this dashboard can run uploaded code, so it is never open by
default):
- Set MIRAGE_DASHBOARD_TOKEN (>=16 chars): every session must enter it
  (constant-time compare). Required whenever the bind address is not
  loopback -- including when .streamlit/config.toml was not loaded because
  Streamlit was launched from the wrong directory, so the bind address is
  unknown/all-interfaces.
- Local demo without a token: bind loopback only (the shipped
  .streamlit/config.toml sets 127.0.0.1; or STREAMLIT_SERVER_ADDRESS /
  --server.address 127.0.0.1) AND set MIRAGE_DASHBOARD_ALLOW_LOCAL=1.
  The allow flag never bypasses a configured token and never applies to a
  non-loopback bind or a non-loopback client.
"""
import hashlib
import hmac
import ipaddress
import json
import os
import sys
from pathlib import Path

import pandas as pd
import streamlit as st
import streamlit.components.v1 as components

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from config import BASE_DIR  # noqa: E402
from dashboard import style  # noqa: E402
from core import access_audit, analyzer, claims, db, hunter, policy, report  # noqa: E402
from core.runner import run_tool  # noqa: E402
from core.uploads import save_upload  # noqa: E402
from mirage.sandbox import DockerUnavailableError  # noqa: E402

COUNTER = BASE_DIR / "data" / "run_counter.txt"  # memory of the delayed tool
RED = "background-color: #c62828; color: white"
EXAMPLES = {"text_formatter": {"text": "  hello   world "}, "calculator": {"expression": "2+3*4"},
            "note_saver": {"title": "demo", "text": "hi"}, "json_prettifier": {"json": "[1,2]"}}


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
    host = host.strip().strip("[]").lower()
    if host in ("localhost",):
        return True
    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        return False
    mapped = getattr(addr, "ipv4_mapped", None)
    return addr.is_loopback or (mapped is not None and mapped.is_loopback)


def _dashboard_bind_address():
    env_addr = os.environ.get("STREAMLIT_SERVER_ADDRESS", "").strip()
    if env_addr:
        return env_addr
    try:
        return st.get_option("server.address") or ""
    except Exception:
        return ""


def _dashboard_gate():
    """Return True if this session may use the dashboard; else render gate."""
    token = os.environ.get("MIRAGE_DASHBOARD_TOKEN", "")
    if token:
        if len(token) < 16:
            st.error("MIRAGE_DASHBOARD_TOKEN is too short (need >= 16 characters); "
                     "dashboard is disabled until it is fixed.")
            return False
        fingerprint = hashlib.sha256(token.encode()).hexdigest()
        if hmac.compare_digest(str(st.session_state.get("dashboard_auth", "")), fingerprint):
            return True
        st.subheader("MIRAGE dashboard locked")
        entered = st.text_input("Dashboard token", type="password", key="dashboard_token_input")
        if st.button("Unlock", type="primary", key="dashboard_unlock"):
            if hmac.compare_digest(entered or "", token):
                st.session_state.dashboard_auth = fingerprint
                st.rerun()
            else:
                st.error("Invalid token.")
        return False
    allow_local = os.environ.get("MIRAGE_DASHBOARD_ALLOW_LOCAL", "").strip().lower() in (
        "1", "true", "yes", "on")
    try:
        client_ip = st.context.ip_address
    except Exception:
        client_ip = None
    # Only a real string IP counts as a client address (AppTest mocks it);
    # an unparseable string client is not loopback-proven.
    client_nonloopback = isinstance(client_ip, str) and bool(client_ip) \
        and not _is_loopback_host(client_ip)
    if (allow_local and _is_loopback_host(_dashboard_bind_address())
            and not client_nonloopback):
        return True
    st.error(
        "Dashboard locked: it can run uploaded code, so it needs either "
        "MIRAGE_DASHBOARD_TOKEN (>=16 chars) or, for a loopback-only local "
        "demo, MIRAGE_DASHBOARD_ALLOW_LOCAL=1 with a loopback bind address "
        "(launch from the repo root so .streamlit/config.toml loads, or set "
        "--server.address 127.0.0.1). Non-loopback/unknown bind without a "
        "token is refused.")
    return False


def _counter_read():
    if COUNTER.is_symlink() or not COUNTER.exists():
        return None
    return COUNTER.read_text()


def _counter_restore(text):
    COUNTER.unlink(missing_ok=True)  # never follow a planted symlink
    if text is not None:
        COUNTER.write_text(text)


st.set_page_config(page_title="MIRAGE", layout="wide")
if not _dashboard_gate():
    st.stop()
style.apply(st.toggle("Plain mode"))
st.caption("Behaviour monitoring, not a secure sandbox. Run only your own test tools.")

tab_monitor, tab_audit = st.tabs(["Runtime Monitor", "Access Audit"])

with tab_audit:
    st.subheader("Access Audit: Granted vs Needed vs Used")
    st.caption("Checks whether AI-written launch configs give a tool more secrets than it needs.")
    audit_tools = claims.all_tools() + ["tests/fixtures/env_probe"]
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
        b_col.json(a_grants)
        a_col.markdown("**After (minimal grants)**")
        a_col.metric("Score", f"{v['after']['report']['score']} / 100")
        a_col.json(v["minimal_grants"])

with tab_monitor:

    tool_dir = None
    upload_consent = False
    if st.radio("Tool source", ["Pick", "Upload"], horizontal=True) == "Pick":
        uploaded = [p.parent.relative_to(BASE_DIR).as_posix() for p in BASE_DIR.glob("uploads/*/manifest.json")]
        tool_dir = st.selectbox("Tool", claims.all_tools() + sorted(uploaded))
    else:
        code = st.file_uploader("tool.py (must define run(args))", type="py")
        info = st.file_uploader("manifest.json", type="json")
        mine = st.checkbox(
            "I wrote this test tool and accept running it in local mode on this host with NO sandbox "
            "(it can read real files outside the fake home; blocking is local mode only)."
        )
        if code and info and mine:
            upload_consent = True
            try:
                tool_dir = save_upload(code.getvalue(), info.getvalue())
            except ValueError as exc:  # also covers bad JSON
                st.error(str(exc))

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
            manifest = json.loads((BASE_DIR / tool_dir / "manifest.json").read_text(encoding="utf-8"))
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
            st.session_state.last = (tool_dir, manifest, args, run, analysis, upload_consent)
            st.session_state.counter = counter
            st.session_state.just_ran = True
        except Exception as exc:
            st.error(f"Could not run: {type(exc).__name__}: {exc}")

    if tool_dir:
        with st.expander("Claim: what access should this tool need?"):
            if st.button("List expected access"):
                st.json(claims.expected_access(tool_dir))

    if "last" in st.session_state:
        name, manifest, args, run, analysis, *last_consent = st.session_state.last
        last_consent = bool(last_consent and last_consent[0])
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

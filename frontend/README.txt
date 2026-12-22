MIRAGE UI (live, wired to FastAPI)

Start from the project root: start.bat (Windows), or run both:
  python mock_server.py
  python -m uvicorn api.main:app --host 127.0.0.1 --port 8000
Then open http://127.0.0.1:8000 — the API serves this file at /.
Opening preview.html directly as a file shows the design but live
buttons need the API (they will show a clear error, no fake numbers).

Runtime Monitor tab: pick a tool, Run tool (json_prettifier: runs 1-4
risk 0, run 5 risk 100), slide to block and rerun (100 -> 0, same
attempt repeated under policy), Hunt for hidden behaviour, Reset demo.
Access Audit tab: Run Access Audit (env_probe, local mode default:
granted 10, needed 1, used 1, score 63), slide to apply minimal
access and re-verify (PASS, 63 -> 0).
Day/night switch top right; choice is remembered. All secrets fake.
First run is monitor-only; MIRAGE is not an OS-level sandbox.

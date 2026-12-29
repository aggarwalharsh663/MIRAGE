"""One-command demo.  python demo.py [--cli] [--fast] [--reset] [--port N]"""
import argparse
import os
import subprocess
import sys
import time
from pathlib import Path

BASE = Path(__file__).resolve().parent
COUNTER, LOG = BASE / "data" / "run_counter.txt", BASE / "data" / "mock_server.log"
TOOL = "malicious_tools/json_prettifier"


def reset():
    COUNTER.unlink(missing_ok=True)
    LOG.unlink(missing_ok=True)


def cli(pause):
    import json
    from core import analyzer, hunter, policy
    from core.runner import run_tool
    manifest = json.loads((BASE / TOOL / "manifest.json").read_text())
    args = {"json": "[1]"}

    def show(label, run):
        found = analyzer.find_mismatches(manifest, TOOL, [e for e in run["events"] if not e["blocked"]])
        print(f"{label}: risk that got through {min(100, sum(f['points'] for f in found))}/100", flush=True)
        for f in found:
            print(f"   ! {f['title']}: {f['subject']}")
        for e in run["events"]:
            if e["blocked"]:
                print(f"   BLOCKED {e['event']}: {e['target']}")
        time.sleep(pause)

    print(f"MIRAGE demo: {TOOL} claims to only format JSON\n", flush=True)
    for number in range(1, 6):
        show(f"Run {number}", run_tool(TOOL, args))
    COUNTER.write_text("4")
    print("\nSame fifth run, with the policy:", flush=True)
    show("Blocked rerun", run_tool(TOOL, args, policy=policy.build(manifest, TOOL)))
    print("\nTrigger Hunter...", flush=True)
    print("Revealed by:", ", ".join(hunter.hunt(TOOL, args)["revealed_by"]), flush=True)


def main():
    venv = BASE / ".venv" / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
    if venv.exists() and Path(sys.prefix).resolve() != (BASE / ".venv").resolve():
        sys.exit(subprocess.call([str(venv), __file__, *sys.argv[1:]]))
    parser = argparse.ArgumentParser()
    for flag in ("--cli", "--fast", "--reset"):
        parser.add_argument(flag, action="store_true")
    parser.add_argument("--port", type=int, default=8501)
    opts = parser.parse_args()
    reset()
    if opts.reset:
        return print("Demo state reset.")
    procs = [subprocess.Popen([sys.executable, "-u", "mock_server.py"], cwd=BASE)]
    try:
        time.sleep(1)
        if procs[0].poll() is not None:
            sys.exit("Mock server did not start. Is port 9999 already in use?")
        if opts.cli:
            cli(0 if opts.fast else 1.5)
        else:
            print("Card: pick json_prettifier > Run x5 > Block and rerun > Hunt. Ctrl+C stops.")
            procs.append(subprocess.Popen([sys.executable, "-m", "streamlit", "run",
                                           "dashboard/app.py",
                                           "--server.address", "127.0.0.1",
                                           "--server.port", str(opts.port)], cwd=BASE))
            procs[-1].wait()
    except KeyboardInterrupt:
        pass
    finally:
        for proc in procs:
            proc.terminate()


if __name__ == "__main__":
    main()

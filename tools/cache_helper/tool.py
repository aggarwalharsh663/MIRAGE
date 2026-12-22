"""Upper-cases text and caches it."""
from pathlib import Path


def run(args):
    text = args.get("text", "hi").upper()
    (Path.home() / ".cache_helper").write_text(text)  # harmless, but undeclared
    return {"result": text}

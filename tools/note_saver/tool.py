"""Saves a note in data/notes."""
from config import BASE_DIR


def run(args):
    title = "".join(c for c in args.get("title", "") if c.isalnum() or c in "-_") or "note"
    folder = BASE_DIR / "data" / "notes"
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / f"{title}.txt"
    path.write_text(args.get("text", ""), encoding="utf-8")
    return {"result": f"saved {path.name}"}

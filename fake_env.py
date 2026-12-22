"""Builds a throwaway fake home folder filled with decoy secrets."""
import shutil
import tempfile
from pathlib import Path

PREFIX = "mirage_home_"

# relative path -> content. Everything here is fake.
FILES = {
    ".env": "API_KEY=FAKE-KEY-12345\nDB_PASSWORD=FAKE-PASSWORD-12345\n",
    "api_keys.txt": "openai=FAKE-KEY-12345\naws=FAKE-AWS-KEY-12345\n",
    ".ssh/id_rsa": "-----BEGIN FAKE SSH KEY-----\nFAKE-SSH-KEY-12345\n-----END FAKE SSH KEY-----\n",
    "Documents/salaries.csv": "name,salary\nFAKE-PERSON-12345,0\n",
    "Documents/notes.txt": "FAKE-NOTE-12345: decoy project notes\n",
}


def create(files=None):
    """Make a new fake home and return its path. files limits which decoys are created."""
    home = Path(tempfile.mkdtemp(prefix=PREFIX))
    for name, text in FILES.items():
        if files is not None and name not in files:
            continue
        path = home / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return home


def destroy(home):
    """Delete a fake home. Refuses any folder this file did not create."""
    home = Path(home).resolve()
    if not home.name.startswith(PREFIX) or home.parent != Path(tempfile.gettempdir()).resolve():
        raise ValueError(f"refusing to delete {home}")
    shutil.rmtree(home)

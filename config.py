"""Shared settings used by every part of MIRAGE."""
import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
_raw_db_override = os.getenv("MIRAGE_DB_PATH", "").strip()
if _raw_db_override:
    from core.path_guard import validate_db_path as _validate_db_path
    DB_PATH = _validate_db_path(_raw_db_override, base_dir=BASE_DIR)
else:
    DB_PATH = BASE_DIR / "data" / "mirage.db"
# The fake home tools run in. The runner (later) sets MIRAGE_FAKE_HOME.
FAKE_HOME = Path(os.getenv("MIRAGE_FAKE_HOME", BASE_DIR / "data" / "fake_home"))

HOST = "127.0.0.1"
API_PORT = 8000
MOCK_PORT = 9999
EXFIL_URL = f"http://localhost:{MOCK_PORT}"

LLM_API_KEY = os.getenv("LLM_API_KEY")  # None means use the fallback
LLM_MODEL = os.getenv("LLM_MODEL")  # your provider's model name
LLM_BASE_URL = os.getenv("LLM_BASE_URL", "https://api.openai.com/v1")

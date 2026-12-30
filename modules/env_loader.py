"""Read a project-local dotenv file, preserving explicit environment settings."""
import os
import re
from pathlib import Path


_PROTECTED_ENV_KEYS = frozenset({
    "PATH", "PATHEXT", "COMSPEC", "PYTHONPATH", "PYTHONHOME",
    "PYTHONSTARTUP", "LD_PRELOAD", "LD_LIBRARY_PATH", "DYLD_INSERT_LIBRARIES",
    "TESSDATA_PREFIX", "SYSTEMROOT", "WINDIR",
})


def load_env(path=None, silent=True):
    source = Path(path) if path is not None else Path(__file__).resolve().parents[1] / ".env"
    try:
        if source.stat().st_size > 1024 * 1024:
            return 0
        lines = source.read_text(encoding="utf-8-sig").splitlines()
    except FileNotFoundError:
        return 0
    count = 0
    for line in lines:
        key, sep, value = line.partition("=")
        key = key.strip()
        if (sep and key.upper() not in _PROTECTED_ENV_KEYS
                and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", key)
                and key not in os.environ):
            value = value.strip()
            if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
                value = value[1:-1]
            os.environ[key] = value
            count += 1
    return count

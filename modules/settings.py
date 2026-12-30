"""Read, validate and persist JARVIS settings without replacing damaged files."""
import hashlib
import json
import os
from pathlib import Path
import tempfile
import threading
import time
from contextlib import contextmanager


class SettingsError(ValueError):
    """A setup error safe to display without printing the user's config."""


_LOCK = threading.RLock()
_SECTIONS = ("ai_engine web_search telephony execution ocr browser live_navigation "
             "whatsapp task_runner autonomy app_prefs calibration").split()
_FLAGS = {
    "autonomy": ("require_approval", "kill_switch_enabled", "audit_log_enabled", "file_op_sandbox"),
    "execution": ("auto_elevate", "remember_recoveries"),
    "ocr": ("use_cloud",),
    "browser": ("use_playwright",),
    "live_navigation": ("enabled", "auto_route", "voice"),
    "whatsapp": ("auto_support_mode", "preferred_for_calls", "search_number_first"),
    "task_runner": ("enabled",),
    "telephony": ("enabled",),
}


def validate(data):
    if not isinstance(data, dict):
        raise SettingsError("config.json must contain a JSON object.")
    for key in _SECTIONS:
        if not isinstance(data.get(key, {}), dict):
            raise SettingsError(f"Expected an object for {key} in config.json.")
    for section, keys in _FLAGS.items():
        for key in keys:
            if type(data.get(section, {}).get(key, True)) is not bool:
                raise SettingsError(f"Use true or false for {section}.{key} in config.json.")
    controls = data.get("autonomy", {})
    for key in ("kill_switch_file", "pause_switch_file", "audit_log_path", "kill_switch_hotkey"):
        if key in controls:
            value = controls[key]
            if not isinstance(value, str) or not value.strip() or "\0" in value:
                raise SettingsError(f"Invalid autonomy.{key} in config.json.")
    if "allowed_file_roots" in controls:
        roots = controls["allowed_file_roots"]
        if (not isinstance(roots, list) or len(roots) > 50
                or any(not isinstance(item, str) or not item.strip() or "\0" in item
                       for item in roots)):
            raise SettingsError("Invalid autonomy.allowed_file_roots in config.json.")
    for key in ("audit_log_max_bytes", "audit_log_backups"):
        if key in controls:
            value = controls[key]
            limit = 100 if key == "audit_log_backups" else 1
            if (type(value) is not int or value < (1 if key == "audit_log_max_bytes" else 0)
                    or (key == "audit_log_backups" and value > limit)):
                raise SettingsError(f"Invalid autonomy.{key} in config.json.")
    return data


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise SettingsError("Duplicate JSON property. Check your settings.")
        result[key] = value
    return result


def _invalid_number(_):
    raise SettingsError("Invalid number in the settings file.")


def read_settings(path):
    try:
        raw = Path(path).read_bytes()
        data = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=_unique,
                          parse_constant=_invalid_number)
    except (OSError, UnicodeError, json.JSONDecodeError, RecursionError) as exc:
        raise SettingsError(
            f"Cannot read {Path(path).name}. Check the file and permissions. "
            "Use config.example.json for a fresh setup.") from exc
    return validate(data), hashlib.sha256(raw).digest()


@contextmanager
def _interprocess_lock(lock_path):
    """Serialize read-compare-replace across JARVIS processes."""
    lock_path = Path(lock_path)
    if os.path.islink(lock_path):
        raise SettingsError("Settings lock path must not be a symlink.")
    flags = os.O_RDWR | os.O_CREAT
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(lock_path, flags, 0o600)
    try:
        os.chmod(lock_path, 0o600)
    except OSError:
        pass
    with os.fdopen(fd, "a+b") as lock:
        if os.name == "nt":
            import msvcrt
            deadline = time.monotonic() + 10
            while True:
                lock.seek(0)
                try:
                    msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
                    break
                except OSError:
                    if time.monotonic() >= deadline:
                        raise SettingsError("Could not lock config.json for saving.")
                    time.sleep(0.05)
            try:
                yield
            finally:
                lock.seek(0)
                msvcrt.locking(lock.fileno(), msvcrt.LK_UNLCK, 1)
        else:
            import fcntl
            fcntl.flock(lock, fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(lock, fcntl.LOCK_UN)


def save_settings(path, data, revision=None, *, create=False):
    """Stage on the same volume under a cross-process lock (atomic CAS)."""
    path = Path(path)
    raw = (json.dumps(validate(data), indent=2, ensure_ascii=False, allow_nan=False)
           + "\n").encode("utf-8")
    with _LOCK:
        temp = None
        try:
            lock_key = hashlib.sha256(str(path.resolve()).encode("utf-8")).hexdigest()
            lock_path = Path(tempfile.gettempdir()) / f"jarvis-settings-{lock_key}.lock"
            with _interprocess_lock(lock_path):
                with tempfile.NamedTemporaryFile(dir=path.parent, prefix=".config-",
                                                 suffix=".part", delete=False) as stream:
                    temp = Path(stream.name)
                    stream.write(raw)
                    stream.flush()
                    os.fsync(stream.fileno())
                if create:
                    # Hard link is exclusive, including when a dangling symlink exists.
                    if os.name == "nt":
                        os.rename(temp, path)  # Windows refuses an existing destination
                    else:
                        os.link(temp, path)
                else:
                    if read_settings(path)[1] != revision:
                        raise SettingsError("config.json changed outside JARVIS. Restart to reload it.")
                    os.replace(temp, path)
                return hashlib.sha256(raw).digest()
        except SettingsError:
            raise
        except OSError as exc:
            raise SettingsError("Cannot save config.json. Check folder permissions and free space.") from exc
        finally:
            if temp is not None:
                temp.unlink(missing_ok=True)


def prepare_settings(directory, bundle):
    path = Path(directory) / "config.json"
    if not os.path.lexists(path):
        template, _ = read_settings(Path(bundle) / "config.example.json")
        save_settings(path, template, create=True)
    return read_settings(path)[0]

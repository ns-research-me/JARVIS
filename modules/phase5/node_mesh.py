"""Paired memory peers using an encrypted outbox on a shared directory."""
import json
import logging
import os
import re
import stat
import tempfile
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from uuid import uuid4

from cryptography.exceptions import InvalidTag
from .security import LIMIT, seal, unseal

TYPES = frozenset({"MEMORY_SYNC_DELTA", "MEMORY_SYNC_REQ", "MEMORY_SYNC_RESP",
                   "MEMORY_QUERY_REQ", "MEMORY_QUERY_RESP"})
LOG = logging.getLogger(__name__)
_COPY_GRACE = 5.0
_MAX_PENDING_FILES = 1000
_MAX_PENDING_BYTES = 64 * 1024 * 1024
_MAX_SEEN = 10000


def _revision(info):
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns


@dataclass(frozen=True)
class Peer:
    peer_id: str


class MeshNode:
    def __init__(self, node_id, directory, peers, state_dir=None):
        ids = [node_id, *peers]
        if any(not isinstance(x, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,48}", x) for x in ids):
            raise ValueError("invalid device ID")
        if len({x.casefold() for x in ids}) != len(ids):
            raise ValueError("device IDs must be distinct")
        if any(not isinstance(key, bytes) or len(key) != 32 for key in peers.values()):
            raise ValueError("pairing keys must be 32 bytes")
        if len(set(peers.values())) != len(peers):
            raise ValueError("each pair needs a distinct key")
        self.node_id = node_id
        self.directory = Path(directory)
        if self.directory.is_symlink():
            raise ValueError("exchange directory must not be a symlink")
        self.directory.mkdir(parents=True, exist_ok=True)
        self._keys = dict(peers)
        self._handlers = {}
        self._lock = threading.Lock()
        self._inbox_lock = threading.Lock()
        self._incomplete = {}
        self._stop = threading.Event()
        self._worker = None
        self._state_dir = (
            Path(state_dir) if state_dir is not None
            else Path(tempfile.gettempdir()) / "jarvis_phase5_mesh_state"
        )
        self._seen_path = self._state_dir / f"seen-{node_id}.json"
        self._seen = []
        self._seen_set = set()
        self._load_seen()

    def _load_seen(self):
        try:
            if self._seen_path.is_symlink() or not self._seen_path.is_file():
                return
            if self._seen_path.stat().st_size > 2 * 1024 * 1024:
                return
            data = json.loads(self._seen_path.read_text(encoding="utf-8"))
            if isinstance(data, list):
                for route in data[-_MAX_SEEN:]:
                    if isinstance(route, str) and route not in self._seen_set:
                        self._seen.append(route)
                        self._seen_set.add(route)
        except Exception:
            self._seen = []
            self._seen_set = set()

    def _save_seen(self):
        try:
            self._state_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
            payload = json.dumps(self._seen[-_MAX_SEEN:]).encode("utf-8")
            with tempfile.NamedTemporaryFile(
                dir=self._state_dir, prefix="seen-", suffix=".tmp", delete=False
            ) as out:
                temp = Path(out.name)
                out.write(payload)
                out.flush()
                os.fsync(out.fileno())
            try:
                os.chmod(temp, 0o600)
            except OSError:
                pass
            os.replace(temp, self._seen_path)
        except Exception:
            LOG.warning("Unable to persist mesh replay cache")

    def _remember_seen(self, route):
        if route in self._seen_set:
            return
        self._seen.append(route)
        self._seen_set.add(route)
        while len(self._seen) > _MAX_SEEN:
            old = self._seen.pop(0)
            self._seen_set.discard(old)
        self._save_seen()

    def get_peers(self):
        return [Peer(peer_id) for peer_id in self._keys]

    def on_message(self, kind, handler):
        if kind not in TYPES:
            raise ValueError("unknown memory message")
        with self._lock:
            self._handlers[kind] = handler

    def off_message(self, kind, handler):
        with self._lock:
            if self._handlers.get(kind) == handler:
                del self._handlers[kind]

    def _inbox_usage(self):
        count = 0
        total = 0
        try:
            for entry in self.directory.iterdir():
                if entry.name.endswith(".jmsg"):
                    count += 1
                    try:
                        info = entry.lstat()
                        if stat.S_ISREG(info.st_mode):
                            total += info.st_size
                    except OSError:
                        pass
                    if count > _MAX_PENDING_FILES or total > _MAX_PENDING_BYTES:
                        break
        except OSError:
            return _MAX_PENDING_FILES, _MAX_PENDING_BYTES
        return count, total

    def send(self, peer_id, message):
        if (not isinstance(message, dict) or peer_id not in self._keys
                or message.get("type") not in TYPES or self._stop.is_set()):
            return False
        route = f"{peer_id}.{self.node_id}.{uuid4().hex}.jmsg"
        data = seal(self._keys[peer_id], message, route)
        count, total = self._inbox_usage()
        if count >= _MAX_PENDING_FILES or total + len(data) > _MAX_PENDING_BYTES:
            LOG.warning("Shared memory folder quota reached; refusing to send")
            return False
        with tempfile.NamedTemporaryFile(dir=self.directory, suffix=".part", delete=False) as out:
            temp = Path(out.name)
            try:
                out.write(data)
                out.flush()
                os.fsync(out.fileno())
            except BaseException:
                out.close()
                temp.unlink(missing_ok=True)
                raise
        try:
            try:
                os.chmod(temp, 0o600)
            except OSError:
                pass
            temp.replace(self.directory / route)
        finally:
            temp.unlink(missing_ok=True)
        return True

    def broadcast(self, message):
        return sum(self.send(peer, message) for peer in self._keys)

    def poll(self):
        if not self._inbox_lock.acquire(blocking=False):
            return
        try:
            self._poll_inbox()
        finally:
            self._inbox_lock.release()

    def _safe_unlink_if_same(self, path, revision):
        try:
            current = path.lstat()
            if stat.S_ISLNK(current.st_mode) or _revision(current) != revision:
                return
            path.unlink(missing_ok=True)
        except FileNotFoundError:
            pass

    def _poll_inbox(self):
        paths = sorted(self.directory.glob(f"{self.node_id}.*.jmsg"))
        count, total = self._inbox_usage()
        if count > _MAX_PENDING_FILES or total > _MAX_PENDING_BYTES:
            LOG.warning("Shared memory folder quota exceeded; skipping poll")
            return
        for missing in self._incomplete.keys() - set(paths):
            del self._incomplete[missing]
        for path in paths[:_MAX_PENDING_FILES]:
            parts = path.name.split(".")
            if len(parts) != 4 or parts[1] not in self._keys or not re.fullmatch("[a-f0-9]{32}", parts[2]):
                continue
            sender = parts[1]
            revision = None
            try:
                lst = path.lstat()
                if stat.S_ISLNK(lst.st_mode) or not stat.S_ISREG(lst.st_mode):
                    continue
                revision = _revision(lst)
                pending = self._incomplete.get(path)
                if pending and pending[0] == revision and time.monotonic() < pending[1]:
                    continue
                flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
                fd = os.open(path, flags)
                try:
                    fst = os.fstat(fd)
                    if not stat.S_ISREG(fst.st_mode):
                        continue
                    revision = _revision(fst)
                    with os.fdopen(fd, "rb") as f:
                        fd = -1
                        data = f.read(LIMIT + 29)
                finally:
                    if fd >= 0:
                        os.close(fd)
                after = path.lstat()
                if stat.S_ISLNK(after.st_mode) or _revision(after) != revision:
                    continue
                if path.name in self._seen_set:
                    self._safe_unlink_if_same(path, revision)
                    continue
                try:
                    message = unseal(self._keys[sender], data, path.name)
                except (InvalidTag, ValueError):
                    # A provider may expose the destination name before the
                    # copy finishes. Never deliver unfinished or invalid data.
                    if not pending or pending[0] != revision:
                        self._incomplete[path] = (revision, time.monotonic() + _COPY_GRACE)
                        continue
                    raise
                self._incomplete.pop(path, None)
                if not isinstance(message, dict) or message.get("type") not in TYPES:
                    raise ValueError("unexpected memory message")
                with self._lock:
                    handler = self._handlers.get(message["type"])
                if handler is None:
                    continue
                handler(sender, message)
                self._remember_seen(path.name)
                self._safe_unlink_if_same(path, revision)
            except FileNotFoundError:
                continue
            except (InvalidTag, ValueError, TypeError, KeyError, OverflowError, RecursionError):
                try:
                    current = path.lstat()
                    if stat.S_ISLNK(current.st_mode) or _revision(current) != revision:
                        continue
                    path.replace(path.with_suffix(".rejected"))
                    self._incomplete.pop(path, None)
                    LOG.warning("Rejected invalid memory envelope from %s", sender)
                except FileNotFoundError:
                    continue
                except OSError:
                    LOG.warning("Unable to set aside a message from %s. Retrying.", sender)
            except OSError:
                LOG.warning("Temporary inbox error for %s. Retrying.", sender)

    def start(self):
        with self._lock:
            if self._worker and self._worker.is_alive():
                return
            if self._stop.is_set():
                raise RuntimeError("node is closed")
            self._worker = threading.Thread(target=self._run, daemon=True)
            self._worker.start()

    def _run(self):
        while not self._stop.is_set():
            try:
                self.poll()
            except Exception:
                LOG.exception("Memory inbox read failed; retrying")
            self._stop.wait(0.2)

    def close(self):
        self._stop.set()
        if self._worker and self._worker != threading.current_thread():
            self._worker.join()

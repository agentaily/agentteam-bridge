"""Zero-PII atomic CLI session persistence store and anti-injection validators."""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
import errno, json, os, re, secrets, stat, threading, time
from pathlib import Path
from typing import Any, Callable, Iterator, Protocol, runtime_checkable

try:
    import fcntl
except ImportError:  # pragma: no cover - Windows fallback
    fcntl = None  # type: ignore[assignment]

SESSION_ID_RE: re.Pattern[str] = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
CONVERSATION_ID_RE: re.Pattern[str] = re.compile(r"^[A-Za-z0-9][A-Za-z0-9:._-]{0,127}$")
ADAPTER_PRESET_RE: re.Pattern[str] = re.compile(r"^[a-z0-9][a-z0-9._-]{0,31}$")
MAX_STORED_SESSIONS: int = 256
MAX_SESSION_FILE_BYTES: int = 1 * 1024 * 1024  # 1 MiB
_NOFOLLOW: int = getattr(os, "O_NOFOLLOW", 0)
_SYMLINK_ERRNOS: tuple[int, ...] = (errno.ELOOP, getattr(errno, "EMLINK", -1))


def _has_forbidden_chars(val: str) -> bool:
    return (
        not val or ".." in val or "/" in val or "\\" in val
        or any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in val)
    )


def validate_session_id(raw: Any) -> str | None:
    """Validate CLI session/thread identifier against strict anti-injection whitelist."""
    if not isinstance(raw, str):
        return None
    val = raw.strip()
    if _has_forbidden_chars(val) or val.startswith("-") or SESSION_ID_RE.fullmatch(val) is None:
        return None
    return val


def validate_conversation_id(raw: Any) -> str:
    """Validate conversation identifier, raising ValueError on invalid input."""
    if not isinstance(raw, str):
        raise ValueError("Invalid conversation_id")
    val = raw.strip()
    if _has_forbidden_chars(val) or CONVERSATION_ID_RE.fullmatch(val) is None:
        raise ValueError("Invalid conversation_id")
    return val


def _try_conv_id(raw: Any) -> str | None:
    try:
        return validate_conversation_id(raw)
    except ValueError:
        return None


def _validate_preset(raw: Any) -> str:
    val = str(raw or "custom").strip().lower()
    if not val or ADAPTER_PRESET_RE.fullmatch(val) is None:
        raise ValueError("Invalid adapter_preset")
    return val


def _make_record(conv_id: str, session_id: str, adapter_preset: str, clock: Callable[[], float]) -> CliSessionRecord:
    cid, sid = validate_conversation_id(conv_id), validate_session_id(session_id)
    if sid is None:
        raise ValueError("Invalid session_id")
    return CliSessionRecord(cid, _validate_preset(adapter_preset), sid, float(clock()))


def _evict_oldest(records: dict[str, CliSessionRecord], max_sessions: int) -> None:
    if len(records) > max_sessions:
        for key, _ in sorted(records.items(), key=lambda kv: (kv[1].updated_at, kv[0]))[: len(records) - max_sessions]:
            records.pop(key, None)


def _open_nofollow(path: Path, flags: int, mode: int = 0o600) -> int:
    try:
        return os.open(path, flags | _NOFOLLOW, mode)
    except OSError as exc:
        if exc.errno in _SYMLINK_ERRNOS:
            raise PermissionError("symlink_forbidden") from exc
        raise


def _parse_sessions_json(raw: bytes) -> dict[str, CliSessionRecord]:
    try:
        doc = json.loads(raw.decode("utf-8")) if raw.strip() else {}
    except (UnicodeDecodeError, json.JSONDecodeError):
        return {}
    if not isinstance(doc, dict) or not isinstance(doc.get("sessions"), dict):
        return {}
    records: dict[str, CliSessionRecord] = {}
    for raw_cid, entry in doc["sessions"].items():
        if not isinstance(entry, dict):
            continue
        cid, sid = _try_conv_id(raw_cid), validate_session_id(entry.get("sessionId"))
        if cid is None or sid is None:
            continue
        try:
            preset = _validate_preset(entry.get("adapterPreset", "custom"))
        except ValueError:
            continue
        ts = entry.get("updatedAt", 0.0)
        records[cid] = CliSessionRecord(cid, preset, sid, float(ts) if isinstance(ts, (int, float)) else 0.0)
    return records


@dataclass(frozen=True)
class CliSessionRecord:
    conversation_id: str
    adapter_preset: str
    session_id: str
    updated_at: float


@runtime_checkable
class CliSessionStore(Protocol):
    def get(self, conversation_id: str) -> CliSessionRecord | None: ...
    def set(self, conversation_id: str, session_id: str, *, adapter_preset: str = "custom") -> CliSessionRecord: ...
    def delete(self, conversation_id: str) -> bool: ...
    def clear(self) -> int: ...
    def list_all(self) -> list[CliSessionRecord]: ...


class InMemoryCliSessionStore:
    """Thread-safe in-memory CLI session store with bounded LRU eviction."""

    def __init__(self, *, clock: Callable[[], float] = time.time, max_sessions: int = MAX_STORED_SESSIONS) -> None:
        self._clock, self._max_sessions = clock, max(1, int(max_sessions))
        self._lock = threading.RLock()
        self._sessions: dict[str, CliSessionRecord] = {}

    def get(self, conversation_id: str) -> CliSessionRecord | None:
        cid = _try_conv_id(conversation_id)
        with self._lock:
            return self._sessions.get(cid) if cid is not None else None

    def set(self, conversation_id: str, session_id: str, *, adapter_preset: str = "custom") -> CliSessionRecord:
        rec = _make_record(conversation_id, session_id, adapter_preset, self._clock)
        with self._lock:
            self._sessions[rec.conversation_id] = rec
            _evict_oldest(self._sessions, self._max_sessions)
        return rec

    def delete(self, conversation_id: str) -> bool:
        cid = _try_conv_id(conversation_id)
        with self._lock:
            return cid is not None and self._sessions.pop(cid, None) is not None

    def clear(self) -> int:
        with self._lock:
            count = len(self._sessions)
            self._sessions.clear()
            return count

    def list_all(self) -> list[CliSessionRecord]:
        with self._lock:
            return sorted(self._sessions.values(), key=lambda r: (r.updated_at, r.conversation_id))


class FileCliSessionStore:
    """Atomic, 0600, O_NOFOLLOW, flock-hardened JSON CLI session store (0-PII)."""

    def __init__(
        self, path: str | Path, *, clock: Callable[[], float] = time.time, max_sessions: int = MAX_STORED_SESSIONS
    ) -> None:
        self._path = Path(path)
        self._lock_path = self._path.with_name(f"{self._path.name}.lock")
        self._clock, self._max_sessions = clock, max(1, int(max_sessions))
        self._lock = threading.RLock()

    def _reject_symlinks(self) -> None:
        if self._path.is_symlink() or self._path.parent.is_symlink() or self._lock_path.is_symlink():
            raise PermissionError("symlink_forbidden")

    def _ensure_parent_dir(self) -> None:
        self._reject_symlinks()
        os.makedirs(self._path.parent, mode=0o700, exist_ok=True)
        if self._path.parent.is_symlink():
            raise PermissionError("symlink_forbidden")
        if os.name == "posix":
            os.chmod(self._path.parent, 0o700)

    @contextmanager
    def _locked(self, *, create_dir: bool) -> Iterator[None]:
        with self._lock:
            self._reject_symlinks()
            if create_dir:
                self._ensure_parent_dir()
            if fcntl is None or not self._path.parent.exists():
                yield
                return
            lock_fd = _open_nofollow(self._lock_path, os.O_CREAT | os.O_RDWR, 0o600)
            try:
                if os.name == "posix":
                    os.fchmod(lock_fd, 0o600)
                fcntl.flock(lock_fd, fcntl.LOCK_EX)
                try:
                    yield
                finally:
                    fcntl.flock(lock_fd, fcntl.LOCK_UN)
            finally:
                os.close(lock_fd)

    def _read_unlocked(self) -> dict[str, CliSessionRecord]:
        self._reject_symlinks()
        try:
            fd = _open_nofollow(self._path, os.O_RDONLY)
        except FileNotFoundError:
            return {}
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise PermissionError("non_regular_file")
            if st.st_size > MAX_SESSION_FILE_BYTES:
                raise ValueError("Session store file exceeds maximum size")
            chunks = []
            while chunk := os.read(fd, 65536):
                chunks.append(chunk)
        finally:
            os.close(fd)
        return _parse_sessions_json(b"".join(chunks))

    def _write_unlocked(self, records: dict[str, CliSessionRecord]) -> None:
        self._ensure_parent_dir()
        payload = {"schemaVersion": 1, "sessions": {
            cid: {"adapterPreset": r.adapter_preset, "sessionId": r.session_id, "updatedAt": r.updated_at}
            for cid, r in sorted(records.items())
        }}
        encoded = (json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode("utf-8")
        tmp_path = self._path.parent / f".{self._path.name}.{os.getpid()}.{secrets.token_hex(6)}.tmp"
        fd = _open_nofollow(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            view, written = memoryview(encoded), 0
            while written < len(encoded):
                written += os.write(fd, view[written:])
            os.fsync(fd)
            os.close(fd)
            fd = -1
            self._reject_symlinks()
            os.replace(tmp_path, self._path)
            if os.name == "posix":
                os.chmod(self._path, 0o600)
        except Exception:
            if fd >= 0:
                os.close(fd)
            tmp_path.unlink(missing_ok=True)
            raise

    def get(self, conversation_id: str) -> CliSessionRecord | None:
        cid = _try_conv_id(conversation_id)
        with self._locked(create_dir=False):
            return self._read_unlocked().get(cid) if cid is not None else None

    def set(self, conversation_id: str, session_id: str, *, adapter_preset: str = "custom") -> CliSessionRecord:
        rec = _make_record(conversation_id, session_id, adapter_preset, self._clock)
        with self._locked(create_dir=True):
            records = self._read_unlocked()
            records[rec.conversation_id] = rec
            _evict_oldest(records, self._max_sessions)
            self._write_unlocked(records)
        return rec

    def delete(self, conversation_id: str) -> bool:
        cid = _try_conv_id(conversation_id)
        if cid is None:
            return False
        with self._locked(create_dir=False):
            records = self._read_unlocked()
            if cid not in records:
                return False
            records.pop(cid, None)
            self._write_unlocked(records)
            return True

    def clear(self) -> int:
        with self._locked(create_dir=False):
            if not self._path.exists():
                return 0
            count = len(self._read_unlocked())
            self._write_unlocked({})
            return count

    def list_all(self) -> list[CliSessionRecord]:
        with self._locked(create_dir=False):
            return sorted(self._read_unlocked().values(), key=lambda r: (r.updated_at, r.conversation_id))


__all__ = [
    "ADAPTER_PRESET_RE", "CONVERSATION_ID_RE", "MAX_SESSION_FILE_BYTES", "MAX_STORED_SESSIONS",
    "SESSION_ID_RE", "CliSessionRecord", "CliSessionStore", "FileCliSessionStore",
    "InMemoryCliSessionStore", "validate_conversation_id", "validate_session_id",
]

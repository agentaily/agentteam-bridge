"""Fail-closed single-session ownership guard (flock + O_NOFOLLOW + external ps probe)."""
from __future__ import annotations

from dataclasses import dataclass
import errno
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import threading
import time
from typing import Any, Callable, Literal, Sequence

from .session_store import validate_conversation_id, validate_session_id

try:
    import fcntl
except ImportError:  # pragma: no cover - Windows fallback
    fcntl = None  # type: ignore[assignment]

_NOFOLLOW: int = getattr(os, "O_NOFOLLOW", 0)
_SYMLINK_ERRNOS: tuple[int, ...] = (errno.ELOOP, getattr(errno, "EMLINK", -1))
_EXE_SUFFIXES: tuple[str, ...] = (".exe", ".cmd", ".bat")

ProcessScannerFn = Callable[[], Sequence[tuple[int, str]]]


@dataclass(frozen=True)
class SessionLockOwner:
    conversation_id: str
    cli_session_id: str
    owner_pid: int
    owner_kind: Literal["companion_persistent", "companion_oneshot", "external_terminal"]
    acquired_at_ms: int


@dataclass(frozen=True)
class SessionConflictInfo:
    conflict_kind: Literal["lock_held", "external_process_active", "handoff_active"]
    conflicting_pid: int | None
    cli_session_id: str
    detail: str


class SessionConflictError(RuntimeError):
    """Raised fail-closed when another owner or external CLI holds the same session."""

    code: str = "session_lock_conflict"

    def __init__(self, info: SessionConflictInfo) -> None:
        super().__init__(info.detail)
        self.info = info


def default_process_scanner() -> list[tuple[int, str]]:
    """Return running (pid, args) entries via shell=False ps probe."""
    try:
        proc = subprocess.run(
            ["ps", "-eo", "pid=,args="],
            shell=False,
            capture_output=True,
            text=True,
            timeout=2.0,
            check=False,
        )
    except Exception:
        return []
    if proc.returncode != 0 or not proc.stdout:
        return []
    out: list[tuple[int, str]] = []
    for raw_line in proc.stdout.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        parts = line.split(None, 1)
        if len(parts) < 2:
            continue
        try:
            pid = int(parts[0])
        except ValueError:
            continue
        out.append((pid, parts[1]))
    return out


def _normalize_binary_name(raw: str) -> str:
    base = os.path.basename(str(raw or "").strip()).lower()
    for suffix in _EXE_SUFFIXES:
        if base.endswith(suffix):
            return base[: -len(suffix)]
    return base


def _args_match_session(args_str: str, *, binary_name: str, cli_session_id: str) -> bool:
    if not cli_session_id:
        return False
    tokens = str(args_str or "").split()
    if not tokens:
        return False
    if _normalize_binary_name(tokens[0]) != _normalize_binary_name(binary_name):
        return False
    eq_flags = (
        f"--conversation={cli_session_id}",
        f"--resume={cli_session_id}",
        f"--session={cli_session_id}",
    )
    for idx, tok in enumerate(tokens[1:], start=1):
        if tok in eq_flags:
            return True
        if tok in ("--conversation", "--resume", "--session") and idx + 1 < len(tokens) and tokens[idx + 1] == cli_session_id:
            return True
        if tok == "resume":
            j = idx + 1
            while j < len(tokens) and tokens[j].startswith("-"):
                j += 1
            if j < len(tokens) and tokens[j] == cli_session_id:
                return True
    return False


def _open_nofollow(path: Path, flags: int, mode: int = 0o600) -> int:
    try:
        return os.open(str(path), flags | _NOFOLLOW, mode)
    except OSError as exc:
        if exc.errno in _SYMLINK_ERRNOS:
            raise PermissionError("symlink_forbidden") from exc
        raise


def _parse_owner_bytes(raw: bytes) -> SessionLockOwner | None:
    if not raw or not raw.strip():
        return None
    try:
        doc = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None
    if not isinstance(doc, dict):
        return None
    conv_id = str(doc.get("conversationId") or "").strip()
    kind = str(doc.get("ownerKind") or "").strip()
    if not conv_id or kind not in ("companion_persistent", "companion_oneshot", "external_terminal"):
        return None
    try:
        pid = int(doc.get("ownerPid", 0))
        acquired = int(doc.get("acquiredAtMs", 0))
    except (TypeError, ValueError):
        return None
    return SessionLockOwner(
        conversation_id=conv_id,
        cli_session_id=str(doc.get("cliSessionId") or ""),
        owner_pid=pid,
        owner_kind=kind,  # type: ignore[arg-type]
        acquired_at_ms=acquired,
    )


def _write_owner_to_fd(fd: int, owner: SessionLockOwner) -> None:
    payload = {
        "conversationId": owner.conversation_id,
        "cliSessionId": owner.cli_session_id,
        "ownerPid": int(owner.owner_pid),
        "ownerKind": owner.owner_kind,
        "acquiredAtMs": int(owner.acquired_at_ms),
    }
    encoded = (json.dumps(payload, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
    os.lseek(fd, 0, os.SEEK_SET)
    os.ftruncate(fd, 0)
    view = memoryview(encoded)
    written = 0
    while written < len(encoded):
        written += os.write(fd, view[written:])
    os.fsync(fd)


class SessionLockLease:
    """Active exclusive lease for a single conversation session lock file."""

    def __init__(self, *, fd: int, path: Path, owner: SessionLockOwner) -> None:
        self._fd: int | None = fd
        self._path = path
        self._owner = owner
        self._lock = threading.Lock()

    @property
    def owner(self) -> SessionLockOwner:
        with self._lock:
            return self._owner

    @property
    def path(self) -> Path:
        return self._path

    def update_session_id(self, cli_session_id: str) -> None:
        clean_sid = validate_session_id(cli_session_id) or ""
        with self._lock:
            if self._fd is None:
                return
            self._owner = SessionLockOwner(
                conversation_id=self._owner.conversation_id,
                cli_session_id=clean_sid,
                owner_pid=self._owner.owner_pid,
                owner_kind=self._owner.owner_kind,
                acquired_at_ms=self._owner.acquired_at_ms,
            )
            try:
                _write_owner_to_fd(self._fd, self._owner)
            except OSError:
                pass

    def release(self) -> None:
        with self._lock:
            fd = self._fd
            self._fd = None
        if fd is None:
            return
        try:
            if fcntl is not None:
                try:
                    fcntl.flock(fd, fcntl.LOCK_UN)
                except OSError:
                    pass
        finally:
            try:
                os.close(fd)
            except OSError:
                pass

    def __enter__(self) -> SessionLockLease:
        return self

    def __exit__(self, *_exc: Any) -> None:
        self.release()


class SessionOwnershipGuard:
    """Dual anti-split-brain guard: O_NOFOLLOW 0600 flock + external ps conflict probe."""

    def __init__(
        self,
        lock_dir: str | Path,
        *,
        process_scanner: ProcessScannerFn | None = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._lock_dir = Path(lock_dir).expanduser()
        self._process_scanner = process_scanner if process_scanner is not None else default_process_scanner
        self._clock = clock

    def _lock_path_for(self, conversation_id: str) -> Path:
        cid = validate_conversation_id(conversation_id)
        digest = hashlib.sha256(cid.encode("utf-8")).hexdigest()[:16]
        return self._lock_dir / f"session-{digest}.lock"

    def _ensure_lock_dir(self) -> None:
        if self._lock_dir.is_symlink():
            raise PermissionError("symlink_forbidden")
        os.makedirs(self._lock_dir, mode=0o700, exist_ok=True)
        if self._lock_dir.is_symlink():
            raise PermissionError("symlink_forbidden")
        if os.name == "posix":
            os.chmod(self._lock_dir, 0o700)

    def check_external_conflict(
        self,
        *,
        binary_name: str,
        cli_session_id: str,
        managed_pids: frozenset[int] = frozenset(),
    ) -> SessionConflictInfo | None:
        clean_bin = _normalize_binary_name(binary_name)
        clean_sid = validate_session_id(cli_session_id)
        if not clean_bin or not clean_sid:
            return None
        self_pid = os.getpid()
        for raw_pid, raw_args in self._process_scanner():
            try:
                pid = int(raw_pid)
            except (TypeError, ValueError):
                continue
            if pid == self_pid or pid in managed_pids:
                continue
            if _args_match_session(raw_args, binary_name=clean_bin, cli_session_id=clean_sid):
                return SessionConflictInfo(
                    conflict_kind="external_process_active",
                    conflicting_pid=pid,
                    cli_session_id=clean_sid,
                    detail=f"external_process_active:{clean_bin}",
                )
        return None

    def inspect_owner(self, conversation_id: str) -> SessionLockOwner | None:
        lock_path = self._lock_path_for(conversation_id)
        if self._lock_dir.is_symlink() or lock_path.is_symlink():
            raise PermissionError("symlink_forbidden")
        try:
            fd = _open_nofollow(lock_path, os.O_RDONLY)
        except FileNotFoundError:
            return None
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise PermissionError("non_regular_file")
            data = os.read(fd, 8192)
        finally:
            os.close(fd)
        return _parse_owner_bytes(data)

    def acquire(
        self,
        conversation_id: str,
        *,
        owner_kind: Literal["companion_persistent", "companion_oneshot"],
        cli_session_id: str = "",
        binary_name: str = "",
        managed_pids: frozenset[int] = frozenset(),
    ) -> SessionLockLease:
        cid = validate_conversation_id(conversation_id)
        clean_sid = validate_session_id(cli_session_id) or ""
        if clean_sid and binary_name:
            conflict = self.check_external_conflict(
                binary_name=binary_name,
                cli_session_id=clean_sid,
                managed_pids=managed_pids,
            )
            if conflict is not None:
                raise SessionConflictError(conflict)

        self._ensure_lock_dir()
        lock_path = self._lock_path_for(cid)
        if lock_path.is_symlink():
            raise PermissionError("symlink_forbidden")

        fd = _open_nofollow(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise PermissionError("non_regular_file")
            if os.name == "posix":
                os.fchmod(fd, 0o600)
            if fcntl is not None:
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError as exc:
                    existing_owner = _parse_owner_bytes(os.read(fd, 8192))
                    info = SessionConflictInfo(
                        conflict_kind="lock_held",
                        conflicting_pid=existing_owner.owner_pid if existing_owner else None,
                        cli_session_id=(existing_owner.cli_session_id if existing_owner else clean_sid),
                        detail=f"lock_held:{existing_owner.owner_kind if existing_owner else 'unknown'}",
                    )
                    raise SessionConflictError(info) from exc

            owner = SessionLockOwner(
                conversation_id=cid,
                cli_session_id=clean_sid,
                owner_pid=os.getpid(),
                owner_kind=owner_kind,
                acquired_at_ms=max(1, int(self._clock() * 1000)),
            )
            _write_owner_to_fd(fd, owner)
            return SessionLockLease(fd=fd, path=lock_path, owner=owner)
        except Exception:
            try:
                os.close(fd)
            except OSError:
                pass
            raise


__all__ = [
    "ProcessScannerFn",
    "SessionConflictError",
    "SessionConflictInfo",
    "SessionLockLease",
    "SessionLockOwner",
    "SessionOwnershipGuard",
    "default_process_scanner",
]

"""Atomic flock + O_NOFOLLOW Canonical JSON persistence helpers for machine and workspace tiers."""
from __future__ import annotations

from contextlib import contextmanager
import errno
import json
import os
from pathlib import Path
import secrets
import stat
import threading
from typing import Any, Callable, Iterator, Mapping

try:
    import fcntl
except ImportError:  # pragma: no cover
    fcntl = None  # type: ignore[assignment]

from ._workspace_paths import assert_contained_nofollow
from .config import CompanionForbiddenError, ensure_dir_0700

_O_NOFOLLOW: int = getattr(os, "O_NOFOLLOW", 0)
_THREAD_LOCKS_GUARD = threading.Lock()
_THREAD_LOCKS: dict[str, threading.RLock] = {}
_THREAD_HELD = threading.local()


def _get_thread_lock(lock_path: Path) -> tuple[str, threading.RLock]:
    key = os.path.normpath(os.path.abspath(str(lock_path)))
    with _THREAD_LOCKS_GUARD:
        lk = _THREAD_LOCKS.get(key)
        if lk is None:
            lk = threading.RLock()
            _THREAD_LOCKS[key] = lk
        return key, lk


@contextmanager
def canonical_file_lock(lock_path: Path, *, root: Path | None = None) -> Iterator[None]:
    """Acquire re-entrant process-local RLock + cross-process fcntl.flock(LOCK_EX) with O_NOFOLLOW."""
    if root is not None:
        lock_path = assert_contained_nofollow(lock_path, root=root, resource_kind="lock")
    key, tlock = _get_thread_lock(lock_path)
    with tlock:
        held: dict[str, int] = getattr(_THREAD_HELD, "counts", None)  # type: ignore[assignment]
        if held is None:
            held = {}
            _THREAD_HELD.counts = held
        depth = held.get(key, 0)
        if depth > 0:
            held[key] = depth + 1
            try:
                yield
            finally:
                held[key] = depth
            return
        ensure_dir_0700(lock_path.parent)
        if os.path.lexists(lock_path) and stat.S_ISLNK(os.lstat(lock_path).st_mode):
            raise CompanionForbiddenError("Symlink lock file is forbidden", code="symlink_forbidden")
        fd: int | None = None
        try:
            if fcntl is not None:
                fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR | _O_NOFOLLOW, 0o600)
                if os.name == "posix":
                    os.fchmod(fd, 0o600)
                fcntl.flock(fd, fcntl.LOCK_EX)
            held[key] = 1
            yield
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise CompanionForbiddenError("Symlink lock file is forbidden", code="symlink_forbidden") from exc
            raise
        finally:
            held.pop(key, None)
            if fd is not None:
                try:
                    if fcntl is not None:
                        fcntl.flock(fd, fcntl.LOCK_UN)
                finally:
                    os.close(fd)


def read_json_nofollow(
    path: Path,
    *,
    root: Path | None = None,
    max_bytes: int = 16 * 1024 * 1024,
    telemetry: Any = None,
) -> dict[str, Any] | None:
    if root is not None:
        path = assert_contained_nofollow(path, root=root, telemetry=telemetry, resource_kind="canonical_json")
    try:
        fd = os.open(str(path), os.O_RDONLY | _O_NOFOLLOW)
    except OSError as exc:
        if exc.errno == errno.ENOENT:
            return None
        if exc.errno == errno.ELOOP:
            raise CompanionForbiddenError("Symlink canonical JSON is forbidden", code="symlink_forbidden") from exc
        raise
    with os.fdopen(fd, "rb") as fh:
        if not stat.S_ISREG(os.fstat(fh.fileno()).st_mode):
            raise CompanionForbiddenError("Canonical JSON must be a regular file", code="symlink_forbidden")
        raw = fh.read(max_bytes + 1)
    if not raw.strip():
        return None
    parsed = json.loads(raw.decode("utf-8"))
    return dict(parsed) if isinstance(parsed, Mapping) else None


def atomic_write_bytes_nofollow(
    target: Path,
    payload: bytes,
    *,
    mode: int = 0o600,
    root: Path | None = None,
    telemetry: Any = None,
) -> None:
    if root is not None:
        target = assert_contained_nofollow(target, root=root, telemetry=telemetry, resource_kind="canonical_file")
    if mode == 0o600:
        ensure_dir_0700(target.parent)
    else:
        target.parent.mkdir(parents=True, exist_ok=True)
    if os.path.lexists(target) and stat.S_ISLNK(os.lstat(target).st_mode):
        raise CompanionForbiddenError("Symlink canonical target is forbidden", code="symlink_forbidden")
    tmp = target.parent / f".{target.name}.{secrets.token_hex(6)}.tmp"
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_NOFOLLOW, mode)
    try:
        if os.name == "posix":
            os.fchmod(fd, mode)
        with os.fdopen(fd, "wb") as fh:
            fh.write(payload)
            fh.flush()
            os.fsync(fh.fileno())
        if os.path.lexists(target) and stat.S_ISLNK(os.lstat(target).st_mode):
            raise CompanionForbiddenError("Symlink canonical target is forbidden", code="symlink_forbidden")
        os.replace(str(tmp), str(target))
        if os.name == "posix":
            os.chmod(target, mode)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise


def atomic_write_json(
    target: Path,
    doc: Mapping[str, Any],
    *,
    mode: int = 0o600,
    root: Path | None = None,
    telemetry: Any = None,
) -> None:
    encoded = (json.dumps(dict(doc), ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode("utf-8")
    atomic_write_bytes_nofollow(target, encoded, mode=mode, root=root, telemetry=telemetry)


def binding_row_to_canonical(row: Mapping[str, Any]) -> dict[str, Any]:
    raw_meta = row.get("terminal_meta_json")
    if isinstance(raw_meta, str):
        try:
            meta_obj = json.loads(raw_meta) if raw_meta else {}
        except Exception:
            meta_obj = {}
    elif isinstance(raw_meta, Mapping):
        meta_obj = dict(raw_meta)
    else:
        meta_obj = {}
    return {
        "conversationId": str(row["conversation_id"]),
        "title": str(row.get("title") or ""),
        "adapterKind": str(row.get("adapter_kind") or ""),
        "adapterPreset": str(row.get("adapter_preset") or ""),
        "cliSessionId": str(row.get("cli_session_id") or ""),
        "workspaceRoot": str(row.get("workspace_root") or ""),
        "dataDirOverride": str(row.get("data_dir_override") or ""),
        "localCwd": str(row.get("local_cwd") or ""),
        "cwdLabel": str(row.get("cwd_label") or ""),
        "terminalMeta": meta_obj if isinstance(meta_obj, dict) else {},
        "status": str(row.get("status") or "active"),
        "createdAtMs": int(row.get("created_at_ms") or 0),
        "updatedAtMs": int(row.get("updated_at_ms") or 0),
        "lastActiveAtMs": int(row.get("last_active_at_ms") or 0),
    }


def load_machine_bindings(machine_dir: Path) -> dict[str, dict[str, Any]]:
    doc = read_json_nofollow(machine_dir / "session-bindings.json")
    raw = (doc or {}).get("bindings")
    if not isinstance(raw, Mapping):
        return {}
    return {str(k): dict(v) for k, v in raw.items() if isinstance(v, Mapping)}


def save_machine_bindings(machine_dir: Path, bindings: Mapping[str, Mapping[str, Any]]) -> None:
    with canonical_file_lock(machine_dir / "locks" / "machine_bindings.lock"):
        atomic_write_json(
            machine_dir / "session-bindings.json",
            {"schemaVersion": 1, "bindings": {str(k): dict(v) for k, v in bindings.items()}},
            mode=0o600,
        )


def mutate_machine_bindings(
    machine_dir: Path, mutator: Callable[[dict[str, dict[str, Any]]], Any]
) -> Any:
    with canonical_file_lock(machine_dir / "locks" / "machine_bindings.lock"):
        current = load_machine_bindings(machine_dir)
        res = mutator(current)
        atomic_write_json(
            machine_dir / "session-bindings.json",
            {"schemaVersion": 1, "bindings": current},
            mode=0o600,
        )
        return res


def load_machine_devices(machine_dir: Path) -> dict[str, dict[str, Any]]:
    doc = read_json_nofollow(machine_dir / "paired-devices.json")
    raw = (doc or {}).get("devices")
    if not isinstance(raw, Mapping):
        return {}
    return {str(k): dict(v) for k, v in raw.items() if isinstance(v, Mapping)}


def save_machine_devices(machine_dir: Path, devices: Mapping[str, Mapping[str, Any]]) -> None:
    with canonical_file_lock(machine_dir / "locks" / "machine_devices.lock"):
        atomic_write_json(
            machine_dir / "paired-devices.json",
            {"schemaVersion": 1, "devices": {str(k): dict(v) for k, v in devices.items()}},
            mode=0o600,
        )


def load_machine_skills(machine_dir: Path) -> dict[str, dict[str, Any]]:
    doc = read_json_nofollow(machine_dir / "skills.json")
    raw = (doc or {}).get("skills")
    if not isinstance(raw, Mapping):
        return {}
    return {str(k): dict(v) for k, v in raw.items() if isinstance(v, Mapping)}


def save_machine_skills(machine_dir: Path, skills: Mapping[str, Mapping[str, Any]]) -> None:
    with canonical_file_lock(machine_dir / "locks" / "machine_devices.lock"):
        atomic_write_json(
            machine_dir / "skills.json",
            {"schemaVersion": 1, "skills": {str(k): dict(v) for k, v in skills.items()}},
            mode=0o600,
        )


def load_workspace_favorites(ws_data_dir: Path, *, telemetry: Any = None) -> list[dict[str, Any]]:
    doc = read_json_nofollow(ws_data_dir / "ledger" / "favorites.json", root=ws_data_dir, telemetry=telemetry)
    items = (doc or {}).get("items")
    return [dict(it) for it in items if isinstance(it, Mapping)] if isinstance(items, list) else []


def save_workspace_favorites(ws_data_dir: Path, items: list[dict[str, Any]], *, telemetry: Any = None) -> None:
    atomic_write_json(
        ws_data_dir / "ledger" / "favorites.json",
        {"schemaVersion": 1, "items": items},
        mode=0o600,
        root=ws_data_dir,
        telemetry=telemetry,
    )


def load_workspace_quick_phrases(ws_data_dir: Path, *, telemetry: Any = None) -> list[dict[str, Any]]:
    doc = read_json_nofollow(ws_data_dir / "quick-phrases.json", root=ws_data_dir, telemetry=telemetry)
    items = (doc or {}).get("items")
    return [dict(it) for it in items if isinstance(it, Mapping)] if isinstance(items, list) else []


def save_workspace_quick_phrases(
    ws_data_dir: Path, items: list[dict[str, Any]], *, is_fallback: bool, telemetry: Any = None
) -> None:
    atomic_write_json(
        ws_data_dir / "quick-phrases.json",
        {"schemaVersion": 1, "items": items},
        mode=0o600 if is_fallback else 0o644,
        root=ws_data_dir,
        telemetry=telemetry,
    )


def load_workspace_media_index(ws_data_dir: Path, *, telemetry: Any = None) -> dict[str, dict[str, Any]]:
    doc = read_json_nofollow(ws_data_dir / "media" / "index.json", root=ws_data_dir, telemetry=telemetry)
    objs = (doc or {}).get("objects")
    if not isinstance(objs, Mapping):
        return {}
    return {str(k): dict(v) for k, v in objs.items() if isinstance(v, Mapping)}


def save_workspace_media_index(
    ws_data_dir: Path, objects: Mapping[str, Mapping[str, Any]], *, telemetry: Any = None
) -> None:
    atomic_write_json(
        ws_data_dir / "media" / "index.json",
        {"schemaVersion": 1, "objects": {str(k): dict(v) for k, v in objects.items()}},
        mode=0o600,
        root=ws_data_dir,
        telemetry=telemetry,
    )


__all__ = [
    "atomic_write_bytes_nofollow",
    "atomic_write_json",
    "binding_row_to_canonical",
    "canonical_file_lock",
    "load_machine_bindings",
    "load_machine_devices",
    "load_machine_skills",
    "load_workspace_favorites",
    "load_workspace_media_index",
    "load_workspace_quick_phrases",
    "mutate_machine_bindings",
    "read_json_nofollow",
    "save_machine_bindings",
    "save_machine_devices",
    "save_machine_skills",
    "save_workspace_favorites",
    "save_workspace_media_index",
    "save_workspace_quick_phrases",
]

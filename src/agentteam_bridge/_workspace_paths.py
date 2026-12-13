"""Two-tier Local-First workspace path resolution, security guards, and managed .gitignore (TD-485)."""
from __future__ import annotations

from dataclasses import dataclass
import errno
import hashlib
import os
from pathlib import Path
import secrets
import stat
import tempfile
from typing import Any, Literal

from ._store_bindings import validate_dm_conversation_id
from .config import CompanionForbiddenError, CompanionValidationError

INDEX_SCHEMA_VERSION: int = 2
WORKSPACE_DIR_NAME: str = ".agentteam"
FALLBACK_DIR_NAME: str = "fallback"
FALLBACK_WORKSPACE_KEY: str = "ws_fallback"
MANAGED_GITIGNORE_BEGIN: str = "# >>> agentteam-bridge managed (do not edit between markers) >>>"
MANAGED_GITIGNORE_END: str = "# <<< agentteam-bridge managed <<<"

_O_NOFOLLOW: int = getattr(os, "O_NOFOLLOW", 0)
_SENSITIVE_HOME_SUBDIRS: tuple[str, ...] = (".ssh", ".gnupg", ".aws", ".kube")
_SENSITIVE_POSIX_EXACT: frozenset[str] = frozenset({"/", "/private", "/var", "/private/var"})
_SENSITIVE_POSIX_PREFIXES: tuple[str, ...] = (
    "/etc",
    "/private/etc",
    "/System",
    "/usr",
    "/bin",
    "/sbin",
    "/Library",
    "/var/db",
    "/var/log",
    "/var/root",
    "/var/run",
    "/private/var/db",
    "/private/var/log",
    "/private/var/root",
    "/private/var/run",
)

_MANAGED_GITIGNORE_BLOCK: str = "\n".join(
    (
        MANAGED_GITIGNORE_BEGIN,
        "# Private chat ledgers, media blobs, document snapshots, locks, and caches are local-only.",
        "# Declarative workspace manifests (miniapps.json, quick-phrases.json) remain Git-trackable.",
        "ledger/",
        "media/",
        "documents/",
        ".locks/",
        "*.lock",
        "*.tmp",
        ".*.tmp",
        "*.db",
        "*.db-wal",
        "*.db-shm",
        MANAGED_GITIGNORE_END,
    )
)


@dataclass(frozen=True)
class ResolvedWorkspace:
    workspace_key: str
    storage_tier: Literal["workspace", "override", "fallback"]
    workspace_root: Path | None
    data_dir: Path
    status: Literal["ready", "missing"]
    is_fallback: bool


def _emit_guard(telemetry: Any, *, guard_layer: str, resource_kind: str, outcome: str = "blocked") -> None:
    if telemetry is not None:
        emit_fn = getattr(telemetry, "emit", None)
        if callable(emit_fn):
            emit_fn(
                "at_workspace_isolation_guard",
                {"guardLayer": guard_layer, "resourceKind": resource_kind, "outcome": outcome},
            )


def _has_forbidden_path_chars(raw: str) -> bool:
    for ch in raw:
        cp = ord(ch)
        if cp < 0x20 or cp == 0x7F or 0x202A <= cp <= 0x202E or 0x2066 <= cp <= 0x2069:
            return True
    return False


def _validate_raw_path_text(raw_path: Any) -> str:
    if not isinstance(raw_path, str) or not raw_path.strip() or _has_forbidden_path_chars(raw_path):
        raise CompanionValidationError("Invalid workspace path", code="invalid_workspace_path")
    return raw_path.strip()


def _is_sensitive_system_root(real_path: Path) -> bool:
    if real_path.parent == real_path:
        return True
    home_real = Path(os.path.realpath(str(Path.home())))
    for sub in _SENSITIVE_HOME_SUBDIRS:
        cand = Path(os.path.realpath(str(home_real / sub)))
        if real_path == cand or real_path.is_relative_to(cand):
            return True
    if os.name == "nt":
        norm = str(real_path).lower().rstrip("\\/")
        win_dir = os.environ.get("WINDIR", "C:\\Windows").lower().rstrip("\\/")
        return norm == win_dir or norm.startswith(win_dir + "\\")
    posix_str = real_path.as_posix().rstrip("/") or "/"
    if posix_str in _SENSITIVE_POSIX_EXACT:
        return True
    temp_roots = (
        Path(os.path.realpath("/tmp")),
        Path(os.path.realpath("/var/folders")),
        Path(os.path.realpath(tempfile.gettempdir())),
    )
    for tmp_root in temp_roots:
        if real_path != tmp_root and real_path.is_relative_to(tmp_root):
            return False
    for prefix in _SENSITIVE_POSIX_PREFIXES:
        prefix_real = Path(os.path.realpath(prefix))
        if real_path == prefix_real or real_path.is_relative_to(prefix_real):
            return True
    return False


def conv_id_to_ledger_filename(conversation_id: str) -> str:
    clean = validate_dm_conversation_id(conversation_id)
    seg = clean[3:]
    if not seg or any(tok in seg for tok in (":", "/", "\\", "..")):
        raise CompanionForbiddenError("Invalid conversation ID segment", code="forbidden_conversation_prefix")
    return f"dm__{seg}.jsonl"


def ledger_filename_to_conv_id(filename: str) -> str | None:
    if not isinstance(filename, str) or not filename.startswith("dm__") or not filename.endswith(".jsonl"):
        return None
    seg = filename[4:-6]
    if not seg or any(tok in seg for tok in (":", "/", "\\", "..")):
        return None
    candidate = f"dm:{seg}"
    try:
        return validate_dm_conversation_id(candidate)
    except Exception:
        return None


def derive_workspace_key(data_dir: Path, *, is_fallback: bool = False) -> str:
    if is_fallback:
        return FALLBACK_WORKSPACE_KEY
    digest = hashlib.sha256(str(data_dir).encode("utf-8")).hexdigest()[:16]
    return f"ws_{digest}"


def _check_common_root_guards(real_path: Path, *, machine_dir: Path, telemetry: Any, resource_kind: str) -> None:
    home_real = Path(os.path.realpath(str(Path.home())))
    if real_path == home_real:
        _emit_guard(telemetry, guard_layer="home_collision", resource_kind=resource_kind)
        raise CompanionForbiddenError("Workspace root cannot be the user home directory", code="home_collision")
    machine_real = Path(os.path.realpath(str(Path(machine_dir).expanduser())))
    if real_path == machine_real or real_path.is_relative_to(machine_real):
        _emit_guard(telemetry, guard_layer="sensitive_root", resource_kind=resource_kind)
        raise CompanionForbiddenError(
            "Workspace path must not overlap machine directory", code="workspace_path_forbidden"
        )
    if _is_sensitive_system_root(real_path):
        _emit_guard(telemetry, guard_layer="sensitive_root", resource_kind=resource_kind)
        raise CompanionForbiddenError(
            "Workspace path points to a forbidden sensitive directory", code="workspace_path_forbidden"
        )


def validate_workspace_root(
    raw_path: str,
    *,
    machine_dir: Path,
    must_exist: bool = True,
    telemetry: Any = None,
) -> Path:
    cleaned = _validate_raw_path_text(raw_path)
    expanded = os.path.expanduser(cleaned)
    real_path = Path(os.path.realpath(expanded))
    _check_common_root_guards(real_path, machine_dir=machine_dir, telemetry=telemetry, resource_kind="workspace")
    if must_exist and not real_path.is_dir():
        raise CompanionValidationError("Workspace directory does not exist", code="invalid_workspace_path")
    return real_path


def validate_workspace_data_dir_override(
    raw_path: str,
    *,
    machine_dir: Path,
    telemetry: Any = None,
) -> Path:
    cleaned = _validate_raw_path_text(raw_path)
    expanded = os.path.expanduser(cleaned)
    probe = Path(expanded)
    if os.path.lexists(probe):
        st = os.lstat(probe)
        if stat.S_ISLNK(st.st_mode):
            _emit_guard(telemetry, guard_layer="symlink_nofollow", resource_kind="workspace")
            raise CompanionForbiddenError("Symlink dataDirOverride is forbidden", code="symlink_forbidden")
        if not stat.S_ISDIR(st.st_mode):
            _emit_guard(telemetry, guard_layer="sensitive_root", resource_kind="workspace")
            raise CompanionForbiddenError("dataDirOverride must be a directory", code="workspace_path_forbidden")
    real_path = Path(os.path.realpath(str(probe)))
    _check_common_root_guards(real_path, machine_dir=machine_dir, telemetry=telemetry, resource_kind="workspace")
    return real_path


def assert_contained_nofollow(
    target: Path,
    *,
    root: Path,
    telemetry: Any = None,
    resource_kind: str = "file",
) -> Path:
    if os.path.lexists(root) and stat.S_ISLNK(os.lstat(root).st_mode):
        _emit_guard(telemetry, guard_layer="symlink_nofollow", resource_kind=resource_kind)
        raise CompanionForbiddenError("Symlink workspace storage root is forbidden", code="symlink_forbidden")
    root_norm = Path(os.path.normpath(os.path.abspath(str(root))))
    root_real = Path(os.path.realpath(str(root)))
    target_norm = Path(os.path.normpath(os.path.abspath(str(target))))
    rel: Path | None = None
    for base in (root_norm, root_real):
        try:
            rel = target_norm.relative_to(base)
            break
        except ValueError:
            continue
    if rel is None:
        _emit_guard(telemetry, guard_layer="realpath_containment", resource_kind=resource_kind)
        raise CompanionForbiddenError("Path escapes workspace storage root", code="workspace_path_traversal")
    cur = root_real
    for part in rel.parts:
        cur = cur / part
        if os.path.lexists(cur) and stat.S_ISLNK(os.lstat(cur).st_mode):
            _emit_guard(telemetry, guard_layer="symlink_nofollow", resource_kind=resource_kind)
            raise CompanionForbiddenError("Symlink is forbidden inside workspace storage", code="symlink_forbidden")
    resolved = Path(os.path.realpath(str(cur)))
    if not resolved.is_relative_to(root_real):
        _emit_guard(telemetry, guard_layer="realpath_containment", resource_kind=resource_kind)
        raise CompanionForbiddenError("Path escapes workspace storage root", code="workspace_path_traversal")
    return cur


def resolve_workspace_storage(
    *,
    machine_dir: Path,
    workspace_root: str = "",
    data_dir_override: str = "",
    telemetry: Any = None,
) -> ResolvedWorkspace:
    machine_real = Path(os.path.realpath(str(Path(machine_dir).expanduser())))
    ov_raw = str(data_dir_override or "").strip()
    ws_raw = str(workspace_root or "").strip()
    if ov_raw:
        ov_dir = validate_workspace_data_dir_override(ov_raw, machine_dir=machine_real, telemetry=telemetry)
        ws_root_p = (
            validate_workspace_root(ws_raw, machine_dir=machine_real, must_exist=False, telemetry=telemetry)
            if ws_raw
            else None
        )
        status: Literal["ready", "missing"] = "ready" if ov_dir.is_dir() else "missing"
        return ResolvedWorkspace(
            workspace_key=derive_workspace_key(ov_dir, is_fallback=False),
            storage_tier="override",
            workspace_root=ws_root_p,
            data_dir=ov_dir,
            status=status,
            is_fallback=False,
        )
    if ws_raw:
        root_real = validate_workspace_root(ws_raw, machine_dir=machine_real, must_exist=False, telemetry=telemetry)
        ws_data = root_real / WORKSPACE_DIR_NAME
        if not root_real.is_dir():
            return ResolvedWorkspace(
                workspace_key=derive_workspace_key(ws_data, is_fallback=False),
                storage_tier="workspace",
                workspace_root=root_real,
                data_dir=ws_data,
                status="missing",
                is_fallback=False,
            )
        if os.path.lexists(ws_data):
            st = os.lstat(ws_data)
            if stat.S_ISLNK(st.st_mode):
                _emit_guard(telemetry, guard_layer="symlink_nofollow", resource_kind="workspace")
                raise CompanionForbiddenError("Symlink .agentteam directory is forbidden", code="symlink_forbidden")
            if not stat.S_ISDIR(st.st_mode):
                raise CompanionForbiddenError(".agentteam must be a directory", code="workspace_path_forbidden")
        ws_real = Path(os.path.realpath(str(ws_data)))
        if not ws_real.is_relative_to(root_real):
            _emit_guard(telemetry, guard_layer="realpath_containment", resource_kind="workspace")
            raise CompanionForbiddenError("Workspace storage escapes root", code="workspace_path_traversal")
        return ResolvedWorkspace(
            workspace_key=derive_workspace_key(ws_real, is_fallback=False),
            storage_tier="workspace",
            workspace_root=root_real,
            data_dir=ws_real,
            status="ready",
            is_fallback=False,
        )
    fb_dir = machine_real / FALLBACK_DIR_NAME
    if os.path.lexists(fb_dir) and stat.S_ISLNK(os.lstat(fb_dir).st_mode):
        _emit_guard(telemetry, guard_layer="symlink_nofollow", resource_kind="workspace")
        raise CompanionForbiddenError("Symlink fallback directory is forbidden", code="symlink_forbidden")
    return ResolvedWorkspace(
        workspace_key=FALLBACK_WORKSPACE_KEY,
        storage_tier="fallback",
        workspace_root=None,
        data_dir=fb_dir.resolve(),
        status="ready",
        is_fallback=True,
    )


def ensure_managed_gitignore(ws_data_dir: Path, *, telemetry: Any = None) -> bool:
    if os.path.lexists(ws_data_dir) and stat.S_ISLNK(os.lstat(ws_data_dir).st_mode):
        _emit_guard(telemetry, guard_layer="symlink_nofollow", resource_kind="gitignore")
        raise CompanionForbiddenError("Symlink workspace directory is forbidden", code="symlink_forbidden")
    ws_data_dir.mkdir(parents=True, exist_ok=True)
    gi_path = assert_contained_nofollow(
        ws_data_dir / ".gitignore", root=ws_data_dir, telemetry=telemetry, resource_kind="gitignore"
    )
    existing = ""
    try:
        fd = os.open(str(gi_path), os.O_RDONLY | _O_NOFOLLOW)
    except OSError as exc:
        if exc.errno != errno.ENOENT:
            _emit_guard(telemetry, guard_layer="symlink_nofollow", resource_kind="gitignore")
            raise CompanionForbiddenError("Symlink .gitignore is forbidden", code="symlink_forbidden") from exc
    else:
        with os.fdopen(fd, "rb") as fh:
            if not stat.S_ISREG(os.fstat(fh.fileno()).st_mode):
                raise CompanionForbiddenError(".gitignore must be a regular file", code="symlink_forbidden")
            existing = fh.read(256 * 1024).decode("utf-8", errors="replace")
    b_idx = existing.find(MANAGED_GITIGNORE_BEGIN)
    e_idx = existing.find(MANAGED_GITIGNORE_END, b_idx) if b_idx != -1 else -1
    if b_idx != -1 and e_idx != -1:
        desired = existing[:b_idx] + _MANAGED_GITIGNORE_BLOCK + existing[e_idx + len(MANAGED_GITIGNORE_END) :]
        if not desired.endswith("\n"):
            desired += "\n"
    elif existing:
        sep = "" if existing.endswith("\n") else "\n"
        desired = f"{existing}{sep}{_MANAGED_GITIGNORE_BLOCK}\n"
    else:
        desired = f"{_MANAGED_GITIGNORE_BLOCK}\n"
    if existing == desired and gi_path.is_file():
        return False
    tmp = gi_path.parent / f".gitignore.{secrets.token_hex(6)}.tmp"
    wfd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_NOFOLLOW, 0o644)
    try:
        if os.name == "posix":
            os.fchmod(wfd, 0o644)
        with os.fdopen(wfd, "wb") as fh:
            fh.write(desired.encode("utf-8"))
            fh.flush()
            os.fsync(fh.fileno())
        if os.path.lexists(gi_path) and stat.S_ISLNK(os.lstat(gi_path).st_mode):
            raise CompanionForbiddenError("Symlink .gitignore is forbidden", code="symlink_forbidden")
        os.replace(str(tmp), str(gi_path))
        if os.name == "posix":
            os.chmod(gi_path, 0o644)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise
    return True


__all__ = [
    "FALLBACK_DIR_NAME",
    "FALLBACK_WORKSPACE_KEY",
    "INDEX_SCHEMA_VERSION",
    "MANAGED_GITIGNORE_BEGIN",
    "MANAGED_GITIGNORE_END",
    "WORKSPACE_DIR_NAME",
    "ResolvedWorkspace",
    "assert_contained_nofollow",
    "conv_id_to_ledger_filename",
    "derive_workspace_key",
    "ensure_managed_gitignore",
    "ledger_filename_to_conv_id",
    "resolve_workspace_storage",
    "validate_workspace_data_dir_override",
    "validate_workspace_root",
]

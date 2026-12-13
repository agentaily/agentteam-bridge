"""Zero-coupling `agentteam skill` CLI subcommands loaded via importlib.resources."""
from __future__ import annotations

import argparse
from importlib import resources
import json
import os
from pathlib import Path
import re
import secrets
import sys
from typing import Any

from ._cli_devices import emit_cli_error

_BUNDLED_PKG: str = "agentteam_bridge._bundled_skill"
_REF_NAME_RE: re.Pattern[str] = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}\.md\Z")
_O_NOFOLLOW: int = getattr(os, "O_NOFOLLOW", 0)
_DARWIN_ROOT_ALIASES: frozenset[str] = frozenset({"var", "tmp", "etc"})
_FORBIDDEN_EXPORT_SEGMENTS: frozenset[str] = frozenset({
    ".ssh", ".gnupg", ".aws", ".kube", "keychains",
})
_FORBIDDEN_EXPORT_SYS_PREFIXES: tuple[str, ...] = (
    "/etc", "/private/etc", "/system", "/proc", "/sys", "/dev",
    "/var/db", "/private/var/db", "/library/keychains",
)


def _is_forbidden_export_dir(raw_path: str) -> bool:
    low = str(raw_path or "").replace("\\", "/").strip().lower()
    if not low:
        return False
    if (
        "/.config/gcloud/" in low
        or low.endswith("/.config/gcloud")
        or any(low == pref or low.startswith(pref + "/") for pref in _FORBIDDEN_EXPORT_SYS_PREFIXES)
    ):
        return True
    parts = [seg for seg in low.split("/") if seg and seg != "."]
    return any(seg in _FORBIDDEN_EXPORT_SEGMENTS for seg in parts)


def _get_skill_root() -> Any:
    return resources.files(_BUNDLED_PKG)


def _list_bundled_references(skill_root: Any) -> list[str]:
    refs_dir = skill_root.joinpath("references")
    names: list[str] = []
    if refs_dir.is_dir():
        for entry in refs_dir.iterdir():
            name = entry.name
            if entry.is_file() and _REF_NAME_RE.fullmatch(name) is not None:
                names.append(name)
    return sorted(names)


def _validate_reference_name(raw: str, allowed: list[str]) -> str | None:
    if not isinstance(raw, str) or not raw:
        return None
    if any(ch in raw for ch in ("/", "\\", ":", "..")) or any(ord(ch) < 32 or ord(ch) == 127 for ch in raw):
        return None
    if _REF_NAME_RE.fullmatch(raw) is None:
        return None
    return raw if raw in allowed else None


def _normalize_darwin_root_alias(abs_path: Path) -> Path:
    if sys.platform == "darwin" and len(abs_path.parts) >= 2 and abs_path.parts[1] in _DARWIN_ROOT_ALIASES:
        alias = Path("/") / abs_path.parts[1]
        if alias.is_symlink() and os.readlink(alias).lstrip("/") == f"private/{abs_path.parts[1]}":
            return Path("/private").joinpath(*abs_path.parts[1:])
    return abs_path


def _has_symlink_ancestor(abs_path: Path) -> bool:
    cur = Path(abs_path.anchor)
    for part in abs_path.parts[1:]:
        cur = cur / part
        if cur.is_symlink():
            return True
    return False


def _atomic_write_file_nofollow(dest: Path, data: bytes) -> None:
    tmp_path = dest.parent / f".{dest.name}.tmp.{secrets.token_hex(6)}"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_NOFOLLOW
    fd = os.open(str(tmp_path), flags, 0o644)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        if dest.is_symlink():
            raise PermissionError("symlink_forbidden")
        os.replace(tmp_path, dest)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _cmd_skill_print(args: argparse.Namespace) -> int:
    skill_root = _get_skill_root()
    raw_ref = getattr(args, "reference", None)
    if raw_ref is None:
        text = skill_root.joinpath("SKILL.md").read_text(encoding="utf-8")
        sys.stdout.write(text)
        return 0
    allowed = _list_bundled_references(skill_root)
    valid_ref = _validate_reference_name(raw_ref, allowed)
    if valid_ref is None:
        return emit_cli_error(
            "invalid_reference",
            "Requested skill reference is invalid or not in bundled references.",
            hint=f"Available references: {', '.join(allowed)}" if allowed else "",
            exit_code=2,
        )
    text = skill_root.joinpath("references").joinpath(valid_ref).read_text(encoding="utf-8")
    sys.stdout.write(text)
    return 0


def _cmd_skill_install(args: argparse.Namespace) -> int:
    raw_dir = str(getattr(args, "dest", "") or "")
    if not raw_dir.strip() or any(ord(ch) < 32 or ord(ch) == 127 for ch in raw_dir):
        return emit_cli_error("invalid_target_dir", "Destination directory path is empty or contains control characters.", exit_code=2)

    expanded = os.path.expanduser(raw_dir)
    abs_path = _normalize_darwin_root_alias(Path(os.path.abspath(expanded)))
    if abs_path == abs_path.parent:
        return emit_cli_error("invalid_target_dir", "Refusing to install skill into filesystem root.", exit_code=2)
    if _is_forbidden_export_dir(raw_dir) or _is_forbidden_export_dir(expanded) or _is_forbidden_export_dir(str(abs_path)):
        return emit_cli_error("invalid_target_dir", "Refusing to install skill into a sensitive directory.", exit_code=2)

    if _has_symlink_ancestor(abs_path):
        return emit_cli_error("symlink_forbidden", "Destination directory or parent path segment is a symlink.", exit_code=2)
    if _is_forbidden_export_dir(os.path.realpath(str(abs_path))):
        return emit_cli_error("invalid_target_dir", "Refusing to install skill into a sensitive directory.", exit_code=2)
    if abs_path.exists() and not abs_path.is_dir():
        return emit_cli_error("invalid_target_dir", "Destination path exists and is not a directory.", exit_code=2)

    refs_target = abs_path / "references"
    if refs_target.is_symlink():
        return emit_cli_error("symlink_forbidden", "Destination references directory is a symlink.", exit_code=2)
    if refs_target.exists() and not refs_target.is_dir():
        return emit_cli_error("invalid_target_dir", "Destination references path exists and is not a directory.", exit_code=2)

    skill_root = _get_skill_root()
    refs = _list_bundled_references(skill_root)
    plan: list[tuple[str, Path, bytes]] = [
        ("SKILL.md", abs_path / "SKILL.md", skill_root.joinpath("SKILL.md").read_bytes()),
    ]
    for ref_name in refs:
        plan.append(
            (
                f"references/{ref_name}",
                refs_target / ref_name,
                skill_root.joinpath("references").joinpath(ref_name).read_bytes(),
            )
        )

    existing: list[str] = []
    for rel_posix, dest_path, _ in plan:
        if dest_path.is_symlink():
            return emit_cli_error("symlink_forbidden", f"Destination file is a symlink: {rel_posix}", exit_code=2)
        if dest_path.exists():
            if dest_path.is_dir():
                return emit_cli_error("invalid_target_dir", f"Destination file path is a directory: {rel_posix}", exit_code=2)
            existing.append(rel_posix)

    force = bool(getattr(args, "force", False))
    if existing and not force:
        return emit_cli_error(
            "file_exists",
            "Refusing to overwrite existing skill files without --force.",
            hint="Re-run with --force to overwrite.",
            exit_code=2,
            extra={"existingFiles": existing},
        )

    abs_path.mkdir(parents=True, exist_ok=True)
    refs_target.mkdir(parents=True, exist_ok=True)
    if abs_path.is_symlink() or refs_target.is_symlink():
        return emit_cli_error("symlink_forbidden", "Destination directory became a symlink during install.", exit_code=2)

    for _, dest_path, data in plan:
        try:
            _atomic_write_file_nofollow(dest_path, data)
        except PermissionError:
            return emit_cli_error("symlink_forbidden", "Refused to write through symlink.", exit_code=2)

    print(
        json.dumps(
            {
                "ok": True,
                "targetDir": str(abs_path.resolve()),
                "files": [rel for rel, _, _ in plan],
                "overwritten": bool(existing),
            },
            ensure_ascii=False,
            indent=2,
        )
    )
    return 0


def cmd_skill(args: argparse.Namespace) -> int:
    action = getattr(args, "skill_action", None)
    if action == "print":
        return _cmd_skill_print(args)
    if action == "install":
        return _cmd_skill_install(args)
    return 2


__all__ = ["cmd_skill"]

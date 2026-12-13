"""Fail-closed local asset path boundary, non-blocking regular reads, and magic-byte verification (TD-384/TD-465)."""
from __future__ import annotations

from dataclasses import dataclass
import errno, hashlib, os, stat
from pathlib import Path
from typing import Literal
from urllib.parse import unquote, urlsplit

from ._store_schema import MAX_MEDIA_BYTES
from .config import CompanionError

MAX_MARKDOWN_EMBEDDED_ASSETS: int = 64
MAX_MARKDOWN_TOTAL_ASSET_BYTES: int = 100 * 1024 * 1024
AssetKind = Literal["image", "video", "audio", "file"]

_O_NONBLOCK: int = getattr(os, "O_NONBLOCK", 0)
ATTACHMENT_EXT_MAP: dict[str, tuple[AssetKind, str]] = {
    ".png": ("image", "image/png"), ".jpg": ("image", "image/jpeg"), ".jpeg": ("image", "image/jpeg"),
    ".webp": ("image", "image/webp"), ".gif": ("image", "image/gif"),
    ".mp4": ("video", "video/mp4"), ".m4v": ("video", "video/mp4"),
    ".mov": ("video", "video/quicktime"), ".webm": ("video", "video/webm"),
    ".mp3": ("audio", "audio/mpeg"), ".m4a": ("audio", "audio/mp4"), ".wav": ("audio", "audio/wav"),
    ".ogg": ("audio", "audio/ogg"), ".oga": ("audio", "audio/ogg"), ".aac": ("audio", "audio/aac"),
    ".pdf": ("file", "application/pdf"), ".csv": ("file", "text/csv"), ".zip": ("file", "application/zip"),
    ".docx": ("file", "application/vnd.openxmlformats-officedocument.wordprocessingml.document"),
    ".xlsx": ("file", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"),
    ".pptx": ("file", "application/vnd.openxmlformats-officedocument.presentationml.presentation"),
}
ATTACHMENT_EXTENSIONS: frozenset[str] = frozenset(ATTACHMENT_EXT_MAP)
ACTIVE_SCRIPT_EXTENSIONS: frozenset[str] = frozenset({".svg", ".svgz", ".html", ".htm", ".xhtml", ".js", ".mjs", ".xml"})
DANGEROUS_DOWNLOAD_MIMES: frozenset[str] = frozenset({
    "image/svg+xml", "text/html", "application/xhtml+xml",
    "application/javascript", "text/javascript", "application/xml", "text/xml",
})
_MAGIC_PREFIXES: dict[str, tuple[bytes, ...]] = {
    "image/png": (b"\x89PNG\r\n\x1a\n",), "image/jpeg": (b"\xff\xd8\xff",),
    "image/gif": (b"GIF87a", b"GIF89a"), "video/webm": (b"\x1a\x45\xdf\xa3",),
    "audio/ogg": (b"OggS",), "application/pdf": (b"%PDF-",), "application/zip": (b"PK\x03\x04", b"PK\x05\x06"),
}


class MarkdownAssetError(CompanionError):
    """Structured 0-PII fail-closed error raised during local asset ingestion."""
    default_code, default_status = "markdown_asset_invalid", 400


@dataclass(frozen=True)
class LocalAssetPayload:
    basename: str
    raw_bytes: bytes
    mime_type: str
    kind: AssetKind
    sha256: str
    size_bytes: int


def _fail(reason: str, bname: str, code: str, status: int = 400) -> MarkdownAssetError:
    return MarkdownAssetError(f"{reason}: {bname}", code=code, http_status=status)


def safe_basename(raw: str) -> str:
    name = str(raw or "").replace("\\", "/").rstrip("/").rsplit("/", 1)[-1]
    return "".join(ch for ch in name if ord(ch) >= 0x20 and ord(ch) != 0x7F)[:64] or "asset"


def is_dangerous_download_mime(mime_type: str) -> bool:
    base = str(mime_type or "").split(";", 1)[0].strip().lower()
    return base in DANGEROUS_DOWNLOAD_MIMES or "svg" in base or "html" in base


def parse_local_file_uri(raw_uri: str) -> str:
    split = urlsplit(raw_uri)
    if split.scheme.lower() != "file":
        raise _fail("Forbidden URI scheme", safe_basename(raw_uri), "markdown_asset_forbidden_scheme", 403)
    if (split.netloc or "").strip().lower() not in ("", "localhost"):
        raise _fail("Remote file URI forbidden", safe_basename(split.path), "markdown_asset_remote_file_uri", 403)
    decoded = unquote(split.path or "")
    if not decoded.startswith("/"):
        raise _fail("Invalid file URI path", safe_basename(raw_uri), "markdown_asset_path_traversal", 403)
    return decoded


def verify_magic_bytes(raw_bytes: bytes, mime_type: str) -> bool:
    if not raw_bytes:
        return False
    mime = mime_type.split(";", 1)[0].strip().lower()
    if mime in _MAGIC_PREFIXES:
        return raw_bytes.startswith(_MAGIC_PREFIXES[mime])
    if mime.startswith("application/vnd.openxmlformats-officedocument."):
        return raw_bytes.startswith((b"PK\x03\x04", b"PK\x05\x06"))
    if mime in ("image/webp", "audio/wav"):
        return len(raw_bytes) >= 12 and raw_bytes[:4] == b"RIFF" and raw_bytes[8:12] == (b"WEBP" if mime == "image/webp" else b"WAVE")
    if mime in ("video/mp4", "video/quicktime", "audio/mp4"):
        return len(raw_bytes) >= 8 and raw_bytes[4:8] == b"ftyp"
    if mime in ("audio/mpeg", "audio/aac"):
        return (mime == "audio/mpeg" and raw_bytes.startswith(b"ID3")) or (
            len(raw_bytes) >= 2 and raw_bytes[0] == 0xFF and (raw_bytes[1] & (0xE0 if mime == "audio/mpeg" else 0xF6)) == (0xE0 if mime == "audio/mpeg" else 0xF0)
        )
    if mime == "text/csv" and b"\x00" not in raw_bytes:
        try:
            head = raw_bytes.decode("utf-8").lstrip("\ufeff \t\r\n").lower()
        except UnicodeDecodeError:
            return False
        return not head.startswith(("<html", "<svg", "<!doctype", "<script"))
    return False


def validate_safe_local_path(
    raw_path: str, *, base_dir: Path | None = None, allowed_root: Path | None = None
) -> Path:
    if not isinstance(raw_path, str) or not raw_path.strip():
        raise _fail("Empty asset path", "asset", "markdown_asset_not_found", 400)
    bname = safe_basename(raw_path)
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw_path):
        raise _fail("Forbidden control characters", bname, "markdown_asset_path_traversal", 403)
    expanded = os.path.expanduser(raw_path) if raw_path.startswith("~") else raw_path
    cand_raw = Path(expanded.replace("\\", "/"))
    if cand_raw.is_absolute():
        cand = cand_raw
    else:
        if base_dir is None:
            raise _fail("Relative path requires base_dir", bname, "markdown_asset_relative_without_base_dir", 400)
        cand = base_dir / cand_raw
    try:
        resolved = cand.resolve()
    except RuntimeError as exc:
        raise _fail("Asset not found", bname, "markdown_asset_not_found", 400) from exc
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise _fail("Asset not found", bname, "markdown_asset_not_found", 400) from exc
        raise _fail("Asset unreadable", bname, "markdown_asset_not_found", 400) from exc
    if allowed_root is not None and not resolved.is_relative_to(allowed_root.resolve()):
        raise _fail("Path outside allowed root", bname, "markdown_asset_path_traversal", 403)
    return resolved


def _read_regular_fd_bounded(target: Path, *, max_bytes: int, bname: str, label: str) -> bytes:
    try:
        fd = os.open(str(target), os.O_RDONLY | _O_NONBLOCK)
    except (FileNotFoundError, NotADirectoryError) as exc:
        raise _fail(f"{label} not found", bname, "markdown_asset_not_found", 400) from exc
    except OSError as exc:
        if exc.errno == errno.EISDIR:
            raise _fail(f"{label} must be a regular file", bname, "markdown_asset_unsupported_type", 400) from exc
        if exc.errno == errno.ELOOP:
            raise _fail(f"{label} not found", bname, "markdown_asset_not_found", 400) from exc
        raise _fail(f"{label} unreadable", bname, "markdown_asset_not_found", 400) from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise _fail(f"{label} must be a regular file", bname, "markdown_asset_unsupported_type", 400)
        if st.st_size > max_bytes:
            raise _fail(f"{label} too large", bname, "markdown_asset_too_large", 413)
    except BaseException:
        os.close(fd)
        raise
    with os.fdopen(fd, "rb") as fh:
        data = fh.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise _fail(f"{label} too large", bname, "markdown_asset_too_large", 413)
    if not data:
        raise _fail(f"{label} is empty", bname, "markdown_asset_empty", 400)
    return data


def read_regular_bytes(raw_path: str, *, max_bytes: int, label: str = "Attachment") -> tuple[Path, bytes]:
    cwd_real = Path.cwd().resolve()
    p = validate_safe_local_path(raw_path, base_dir=cwd_real)
    return p, _read_regular_fd_bounded(p, max_bytes=max_bytes, bname=safe_basename(p.name), label=label)


def read_local_asset(
    raw_target: str, *, base_dir: Path | None, allowed_root: Path | None = None,
    require_media_only: bool = False, max_bytes: int = MAX_MEDIA_BYTES,
) -> LocalAssetPayload:
    is_uri = str(raw_target or "").strip().lower().startswith("file:")
    path_str = parse_local_file_uri(raw_target.strip()) if is_uri else str(raw_target or "").strip()
    cand = validate_safe_local_path(path_str, base_dir=base_dir, allowed_root=allowed_root)
    if not cand.exists() and not is_uri and "%" in path_str and (dec := unquote(path_str)) != path_str:
        cand = validate_safe_local_path(dec, base_dir=base_dir, allowed_root=allowed_root)
    bname = safe_basename(cand.name)
    entry = ATTACHMENT_EXT_MAP.get(cand.suffix.lower())
    if entry is None or (require_media_only and entry[0] not in ("image", "video", "audio")):
        raise _fail("Unsupported asset type", bname, "markdown_asset_unsupported_type", 400)
    kind, mime_type = entry
    data = _read_regular_fd_bounded(cand, max_bytes=max_bytes, bname=bname, label="Asset")
    if not verify_magic_bytes(data, mime_type):
        raise _fail("Asset MIME magic mismatch", bname, "markdown_asset_mime_mismatch", 400)
    return LocalAssetPayload(bname, data, mime_type, kind, hashlib.sha256(data).hexdigest(), len(data))

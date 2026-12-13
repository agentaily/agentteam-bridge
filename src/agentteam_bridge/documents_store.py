"""Immutable content-hash deduplicated Markdown document store and route wrappers (TD-294/TD-433)."""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
import errno, hashlib, json, os, secrets, stat, threading, time
from pathlib import Path
from typing import Any, Callable, Iterator, Mapping, Sequence

try:
    import fcntl
except ImportError:  # pragma: no cover
    fcntl = None  # type: ignore[assignment]

from ._documents_routes import dispatch_documents_lan_route, dispatch_documents_local_route
from ._protocol_document import (
    DOC_ID_RE, DOCUMENT_CONTENT_HASH_RE, DOCUMENT_TYPES, MAX_DOCUMENT_BADGE_CHARS, MAX_DOCUMENT_BYTES,
    MAX_DOCUMENT_SUBTITLE_CHARS, MAX_DOCUMENT_TITLE_CHARS, MAX_DOCUMENT_VERSION_CHARS, has_ascii_ctrl,
)
from .config import (
    CompanionConflictError, CompanionForbiddenError, CompanionGoneError, CompanionNotFoundError,
    CompanionPayloadTooLargeError, CompanionValidationError, ensure_dir_0700,
)

MAX_DOCUMENT_LOCAL_BODY_BYTES: int = 4 * 1024 * 1024
MAX_DOCUMENTS: int = 500
SNAPSHOT_HASH_DOMAIN: str = "agentteam.document.snapshot.v1"
_O_NOFOLLOW: int = getattr(os, "O_NOFOLLOW", 0)
_SYMLINK_ERR: str = "Symlink document is forbidden"


@dataclass(frozen=True)
class DocumentMeta:
    doc_id: str
    title: str
    subtitle: str = ""
    doc_type: str = "report"
    version: str = ""
    badge: str = ""
    content_hash: str = ""
    size_bytes: int = 0
    updated_at: str = ""
    read_only: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "docId": self.doc_id, "title": self.title, "subtitle": self.subtitle, "docType": self.doc_type,
            "version": self.version, "badge": self.badge, "url": f"/api/v1/documents/{self.doc_id}",
            "contentHash": self.content_hash, "sizeBytes": int(self.size_bytes), "updatedAt": self.updated_at, "readOnly": bool(self.read_only),
        }

    def to_card_payload(self, *, card_id: str | None = None) -> dict[str, Any]:
        cid = (card_id or "").strip() or f"card_doc_{self.doc_id}"
        if len(cid) > 64:
            cid = f"card_{hashlib.sha256(self.doc_id.encode('utf-8')).hexdigest()[:16]}"
        out: dict[str, Any] = {
            "cardId": cid, "docId": self.doc_id, "title": self.title, "docType": self.doc_type,
            "url": f"/api/v1/documents/{self.doc_id}", "readOnly": bool(self.read_only),
        }
        out.update({k: v for k, v in (("subtitle", self.subtitle), ("version", self.version), ("badge", self.badge), ("contentHash", self.content_hash), ("updatedAt", self.updated_at)) if v})
        if self.size_bytes is not None:
            out["sizeBytes"] = int(self.size_bytes)
        return out


@dataclass(frozen=True)
class DocumentRecord:
    meta: DocumentMeta
    markdown: str
    deduplicated: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {**self.meta.to_dict(), "markdown": self.markdown}


def validate_doc_id(raw_id: Any) -> str:
    if not isinstance(raw_id, str) or not raw_id or raw_id != raw_id.strip():
        raise CompanionValidationError("Invalid document id", code="invalid_doc_id")
    if any(tok in raw_id for tok in ("%", "/", "\\", "\x00", "..")) or not DOC_ID_RE.fullmatch(raw_id):
        raise CompanionValidationError("Invalid document id", code="invalid_doc_id")
    return raw_id


def _validate_doc_type(raw: Any) -> str:
    if not isinstance(raw, str) or raw not in DOCUMENT_TYPES:
        raise CompanionValidationError("Invalid docType", code="invalid_doc_type")
    return raw


def _validate_clean_text(raw: Any, field: str, *, max_chars: int, required: bool) -> str:
    if raw is None and not required:
        return ""
    if not isinstance(raw, str) or has_ascii_ctrl(raw):
        raise CompanionValidationError(f"Invalid {field}", code="invalid_request")
    trimmed = raw.strip()
    if (required and not trimmed) or len(raw) > max_chars:
        raise CompanionValidationError(f"Invalid {field} length", code="invalid_request")
    return trimmed


def _validate_all_meta(title: Any, subtitle: Any, doc_type: Any, version: Any, badge: Any, read_only: Any) -> tuple[str, str, str, str, str]:
    if not isinstance(read_only, bool):
        raise CompanionValidationError("readOnly must be boolean", code="invalid_request")
    return (
        _validate_clean_text(title, "title", max_chars=MAX_DOCUMENT_TITLE_CHARS, required=True),
        _validate_clean_text(subtitle, "subtitle", max_chars=MAX_DOCUMENT_SUBTITLE_CHARS, required=False),
        _validate_doc_type(doc_type),
        _validate_clean_text(version, "version", max_chars=MAX_DOCUMENT_VERSION_CHARS, required=False),
        _validate_clean_text(badge, "badge", max_chars=MAX_DOCUMENT_BADGE_CHARS, required=False),
    )


def compute_snapshot_sha256(*, content_hash: str, title: str, subtitle: str = "", doc_type: str = "report", version: str = "", badge: str = "", read_only: bool = True) -> str:
    if not isinstance(content_hash, str) or not DOCUMENT_CONTENT_HASH_RE.fullmatch(content_hash):
        raise CompanionValidationError("Invalid contentHash", code="invalid_request")
    c_title, c_sub, c_type, c_ver, c_badge = _validate_all_meta(title, subtitle, doc_type, version, badge, read_only)
    canonical = {"badge": c_badge, "contentHash": content_hash, "docType": c_type, "domain": SNAPSHOT_HASH_DOMAIN, "readOnly": bool(read_only), "subtitle": c_sub, "title": c_title, "version": c_ver}
    return hashlib.sha256(json.dumps(canonical, ensure_ascii=False, separators=(",", ":"), sort_keys=True).encode("utf-8")).hexdigest()


def derive_snapshot_doc_id(*, content_hash: str, title: str, subtitle: str = "", doc_type: str = "report", version: str = "", badge: str = "", read_only: bool = True) -> str:
    return "doc_" + compute_snapshot_sha256(content_hash=content_hash, title=title, subtitle=subtitle, doc_type=doc_type, version=version, badge=badge, read_only=read_only)[:24]


def _atomic_write_bytes_0600(target: Path, payload: bytes) -> None:
    if os.path.lexists(target) and stat.S_ISLNK(os.lstat(target).st_mode):
        raise CompanionForbiddenError(_SYMLINK_ERR, code="symlink_forbidden")
    tmp = target.parent / f".{target.name}.{secrets.token_hex(6)}.tmp"
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_NOFOLLOW, 0o600)
    try:
        if os.name == "posix":
            os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(payload)
            fh.flush()
            os.fsync(fh.fileno())
        if os.path.lexists(target) and stat.S_ISLNK(os.lstat(target).st_mode):
            raise CompanionForbiddenError(_SYMLINK_ERR, code="symlink_forbidden")
        os.replace(str(tmp), str(target))
        if os.name == "posix":
            os.chmod(target, 0o600)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise


def _read_regular_nofollow(path: Path, max_bytes: int, *, files_dir: Path | None = None) -> bytes | None:
    try:
        fd = os.open(str(path), os.O_RDONLY | _O_NOFOLLOW)
    except OSError as exc:
        if exc.errno == errno.ENOENT:
            return None
        raise CompanionForbiddenError(_SYMLINK_ERR, code="symlink_forbidden") from exc
    with os.fdopen(fd, "rb") as fh:
        if not stat.S_ISREG(os.fstat(fh.fileno()).st_mode) or (files_dir is not None and not path.resolve(strict=True).is_relative_to(files_dir.resolve(strict=True))):
            raise CompanionForbiddenError(_SYMLINK_ERR, code="symlink_forbidden")
        return fh.read(max_bytes + 1)


def _entry_mode(obj: Mapping[str, Any]) -> str:
    raw = obj.get("mode")
    return "" if raw is None else (raw.strip().lower() if isinstance(raw, str) else "__invalid__")


def _entry_snapshot_sha256(obj: Mapping[str, Any]) -> str:
    if _entry_mode(obj) not in ("", "snapshot"):
        return ""
    raw_snap = obj.get("snapshotHash")
    if isinstance(raw_snap, str) and DOCUMENT_CONTENT_HASH_RE.fullmatch(raw_snap):
        return raw_snap[7:]
    try:
        return compute_snapshot_sha256(
            content_hash=obj.get("contentHash"), title=obj.get("title"),  # type: ignore[arg-type]
            subtitle="" if obj.get("subtitle") is None else obj.get("subtitle"), doc_type="report" if obj.get("docType") is None else obj.get("docType"),  # type: ignore[arg-type]
            version="" if obj.get("version") is None else obj.get("version"), badge="" if obj.get("badge") is None else obj.get("badge"), read_only=obj.get("readOnly", True),  # type: ignore[arg-type]
        )
    except CompanionValidationError:
        return ""


def _meta_from_index(doc_id: str, obj: Mapping[str, Any]) -> DocumentMeta:
    return DocumentMeta(
        doc_id, str(obj.get("title") or doc_id), str(obj.get("subtitle") or ""), str(obj.get("docType") or "report"),
        str(obj.get("version") or ""), str(obj.get("badge") or ""), str(obj.get("contentHash") or ""),
        int(obj.get("sizeBytes") or 0), str(obj.get("updatedAt") or ""), bool(obj.get("readOnly", True)),
    )


class DocumentStore:
    """Atomic, 0600/0700, symlink-safe immutable snapshot store under <state_dir>/documents/."""

    def __init__(self, root_dir: str | Path, *, max_bytes: int = MAX_DOCUMENT_BYTES, max_documents: int = MAX_DOCUMENTS, clock: Callable[[], float] = time.time, telemetry_cb: Callable[[str, Mapping[str, Any]], None] | None = None) -> None:
        self._root_dir = Path(root_dir).expanduser()
        self._files_dir, self._index_path = self._root_dir / "files", self._root_dir / "index.json"
        self._max_bytes, self._max_documents = int(max_bytes), int(max_documents)
        self._clock, self._telemetry_cb, self._lock = clock, telemetry_cb, threading.RLock()

    @property
    def root_dir(self) -> Path:
        return self._root_dir

    def _emit(self, event: str, fields: Mapping[str, Any]) -> None:
        if self._telemetry_cb is not None:
            try:
                self._telemetry_cb(event, fields)
            except Exception:
                pass

    @contextmanager
    def _locked(self, *, create: bool) -> Iterator[None]:
        with self._lock:
            if create:
                ensure_dir_0700(self._root_dir)
                ensure_dir_0700(self._files_dir)
            lock_fd: int | None = None
            try:
                if fcntl is not None and self._root_dir.is_dir():
                    lock_fd = os.open(str(self._root_dir / ".documents.lock"), os.O_CREAT | os.O_RDWR | _O_NOFOLLOW, 0o600)
                    if os.name == "posix":
                        os.fchmod(lock_fd, 0o600)
                    fcntl.flock(lock_fd, fcntl.LOCK_EX)
                yield
            finally:
                if lock_fd is not None:
                    try:
                        fcntl.flock(lock_fd, fcntl.LOCK_UN)
                    finally:
                        os.close(lock_fd)

    def _load_index_unlocked(self) -> dict[str, dict[str, Any]]:
        raw = _read_regular_nofollow(self._index_path, 4 * 1024 * 1024)
        docs = (json.loads(raw.decode("utf-8")) if raw else {}).get("documents")
        return {str(k): dict(v) for k, v in docs.items() if isinstance(v, Mapping)} if isinstance(docs, Mapping) else {}

    def _save_index_unlocked(self, docs: Mapping[str, Mapping[str, Any]]) -> None:
        _atomic_write_bytes_0600(self._index_path, (json.dumps({"schemaVersion": 1, "documents": dict(docs)}, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode("utf-8"))

    def _ensure_snapshot_file_unlocked(self, clean_id: str, md_bytes: bytes) -> None:
        md_path = self._files_dir / f"{clean_id}.md"
        try:
            st = os.lstat(md_path)
        except FileNotFoundError:
            _atomic_write_bytes_0600(md_path, md_bytes)
            return
        except OSError as exc:
            raise CompanionForbiddenError(_SYMLINK_ERR, code="symlink_forbidden") from exc
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            raise CompanionForbiddenError(_SYMLINK_ERR, code="symlink_forbidden")

    def prevalidate_publish(self, *, markdown: Any, title: Any, doc_id: Any = None, subtitle: Any = "", doc_type: Any = "report", version: Any = "", badge: Any = "", read_only: Any = True) -> tuple[str, str, str, str, str, str | None]:
        if not isinstance(markdown, str) or not markdown.strip():
            raise CompanionValidationError("Document markdown body must be non-empty", code="invalid_document_body")
        c_title, c_sub, c_type, c_ver, c_badge = _validate_all_meta(title, subtitle, doc_type, version, badge, read_only)
        return c_title, c_sub, c_type, c_ver, c_badge, (validate_doc_id(doc_id) if (doc_id is not None and doc_id != "") else None)

    def publish(self, *, markdown: str, title: str, doc_id: str | None = None, subtitle: str = "", doc_type: str = "report", version: str = "", badge: str = "", read_only: bool = True) -> DocumentRecord:
        c_title, c_sub, c_type, c_ver, c_badge, explicit_id = self.prevalidate_publish(markdown=markdown, title=title, doc_id=doc_id, subtitle=subtitle, doc_type=doc_type, version=version, badge=badge, read_only=read_only)
        md_bytes = markdown.encode("utf-8")
        if len(md_bytes) > self._max_bytes:
            raise CompanionPayloadTooLargeError("Document exceeds maximum size", code="document_too_large")
        content_hash = "sha256:" + hashlib.sha256(md_bytes).hexdigest()
        snap_sha = compute_snapshot_sha256(content_hash=content_hash, title=c_title, subtitle=c_sub, doc_type=c_type, version=c_ver, badge=c_badge, read_only=read_only)
        target_id = explicit_id or f"doc_{snap_sha[:24]}"
        with self._locked(create=True):
            docs = self._load_index_unlocked()
            existing, dedup_id = docs.get(target_id), None
            if existing is not None:
                if _entry_mode(existing) not in ("", "snapshot") or _entry_snapshot_sha256(existing) != snap_sha:
                    raise CompanionConflictError("Document already exists with different content", code="document_already_exists")
                dedup_id = target_id
            elif explicit_id is None:
                matches = [(str(e.get("updatedAt") or ""), d) for d, e in docs.items() if _entry_mode(e) in ("", "snapshot") and _entry_snapshot_sha256(e) == snap_sha]
                dedup_id = min(matches)[1] if matches else None
            if dedup_id is not None:
                self._ensure_snapshot_file_unlocked(dedup_id, md_bytes)
                out_meta, is_dedup = _meta_from_index(dedup_id, docs[dedup_id]), True
            else:
                if len(docs) >= self._max_documents:
                    raise CompanionConflictError("Document limit exceeded", code="document_limit_exceeded")
                out_meta = DocumentMeta(target_id, c_title, c_sub, c_type, c_ver, c_badge, content_hash, len(md_bytes), datetime.fromtimestamp(float(self._clock()), tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), read_only)
                target_path = self._files_dir / f"{target_id}.md"
                _atomic_write_bytes_0600(target_path, md_bytes)
                docs[target_id] = {**out_meta.to_dict(), "snapshotHash": f"sha256:{snap_sha}"}
                try:
                    self._save_index_unlocked(docs)
                except BaseException:
                    target_path.unlink(missing_ok=True)
                    raise
                is_dedup = False
        self._emit("at_document_published", {"docType": out_meta.doc_type, "sizeBytes": out_meta.size_bytes, "deduplicated": is_dedup, "status": 201})
        return DocumentRecord(meta=out_meta, markdown=markdown, deduplicated=is_dedup)

    def _read_snapshot_unlocked(self, clean_id: str, base_meta: DocumentMeta) -> DocumentRecord:
        raw = _read_regular_nofollow(self._files_dir / f"{clean_id}.md", self._max_bytes, files_dir=self._files_dir)
        if raw is None:
            raise CompanionNotFoundError("Document not found", code="document_not_found")
        if len(raw) > self._max_bytes:
            raise CompanionPayloadTooLargeError("Document exceeds maximum size", code="document_too_large")
        try:
            return DocumentRecord(meta=base_meta, markdown=raw.decode("utf-8"))
        except UnicodeDecodeError as exc:
            raise CompanionValidationError("Document is not valid UTF-8", code="invalid_document_body") from exc

    def get(self, doc_id: str) -> DocumentRecord:
        clean_id = validate_doc_id(doc_id)
        with self._locked(create=False):
            entry = self._load_index_unlocked().get(clean_id)
            if entry is None:
                raise CompanionNotFoundError("Document not found", code="document_not_found")
            mode = _entry_mode(entry)
            if mode == "live":
                raise CompanionGoneError("Live document references have been retired; republish as an immutable snapshot", code="live_document_retired")
            if mode not in ("", "snapshot"):
                raise CompanionValidationError("Unsupported document mode", code="unsupported_document_mode")
            return self._read_snapshot_unlocked(clean_id, _meta_from_index(clean_id, entry))

    def list_metas(self, *, doc_type: str | None = None) -> list[DocumentMeta]:
        clean_type = _validate_doc_type(doc_type) if doc_type is not None else None
        with self._locked(create=False):
            metas = [_meta_from_index(did, obj) for did, obj in self._load_index_unlocked().items() if _entry_mode(obj) in ("", "snapshot")]
        if clean_type is not None:
            metas = [m for m in metas if m.doc_type == clean_type]
        metas.sort(key=lambda m: m.doc_id)
        metas.sort(key=lambda m: m.updated_at, reverse=True)
        return metas

    def delete(self, doc_id: str) -> bool:
        clean_id = validate_doc_id(doc_id)
        with self._locked(create=False):
            if not self._root_dir.is_dir():
                return False
            docs = self._load_index_unlocked()
            removed = docs.pop(clean_id, None)
            md_path = self._files_dir / f"{clean_id}.md"
            file_existed = os.path.lexists(md_path)
            md_path.unlink(missing_ok=True)
            if removed is not None:
                self._save_index_unlocked(docs)
        if removed is not None or file_existed:
            self._emit("at_document_deleted", {"docType": str((removed or {}).get("docType") or ""), "sizeBytes": int((removed or {}).get("sizeBytes") or 0), "status": 200})
            return True
        return False

    def close(self) -> None:
        return None

def handle_documents_lan_route(document_store: DocumentStore | None, method: str, path: str, query: Mapping[str, Any], headers: Sequence[tuple[str, str]]) -> tuple[int, list[tuple[str, str]], bytes] | None:
    return dispatch_documents_lan_route(document_store, method, path, query, headers, validate_doc_id_fn=validate_doc_id)


def handle_documents_local_route(document_store: DocumentStore | None, method: str, path: str, query: Mapping[str, Any], body: bytes, *, media_store: Any = None) -> tuple[int, list[tuple[str, str]], bytes] | None:
    return dispatch_documents_local_route(document_store, method, path, query, body, validate_doc_id_fn=validate_doc_id, media_store=media_store)


__all__ = [
    "DOC_ID_RE", "DOCUMENT_TYPES", "MAX_DOCUMENTS", "MAX_DOCUMENT_BYTES", "MAX_DOCUMENT_LOCAL_BODY_BYTES",
    "SNAPSHOT_HASH_DOMAIN", "DocumentMeta", "DocumentRecord", "DocumentStore", "compute_snapshot_sha256",
    "derive_snapshot_doc_id", "handle_documents_lan_route", "handle_documents_local_route", "validate_doc_id",
]

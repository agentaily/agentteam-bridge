"""Resource CRUD mixin (devices, favorites, quick phrases, skills, media, index meta) for CompanionStore."""
from __future__ import annotations

from contextlib import nullcontext
import hashlib
import json
import os
from pathlib import Path
import secrets
import sqlite3
import tempfile
import threading
from typing import Any, Mapping

from ._store_schema import MAX_MEDIA_BYTES, MediaRecord
from .config import (
    CompanionConflictError,
    CompanionNotFoundError,
    CompanionPayloadTooLargeError,
    CompanionUnavailableError,
    CompanionValidationError,
    ensure_dir_0700,
)
from .protocol_v1 import validate_conversation_id

_DEVICE_FLUSH_INTERVAL_MS: int = 60_000


class _CompanionResourcesMixin:
    _lock: threading.RLock
    _conn: sqlite3.Connection
    _workspace_storage: Any
    _last_device_flush_ms: int
    media_dir: Path

    def _now_ms(self) -> int: ...

    def _machine_devices_lock(self) -> Any:
        ws_mgr = getattr(self, "_workspace_storage", None)
        return ws_mgr.machine_devices_lock() if ws_mgr is not None else nullcontext()

    def _flush_devices_canonical_locked(self, now_ms: int) -> None:
        ws_mgr = getattr(self, "_workspace_storage", None)
        if ws_mgr is None:
            return
        rows = self._conn.execute("SELECT * FROM paired_devices ORDER BY paired_at_ms DESC").fetchall()
        ws_mgr.write_devices_canonical([dict(r) for r in rows])
        self._last_device_flush_ms = now_ms

    def _flush_skills_canonical_locked(self) -> None:
        ws_mgr = getattr(self, "_workspace_storage", None)
        if ws_mgr is None:
            return
        rows = self._conn.execute("SELECT * FROM skills_registry ORDER BY command ASC").fetchall()
        ws_mgr.write_skills_canonical([dict(r) for r in rows])

    def _resolve_ws_ctx(self, conversation_id: str | None, *, require_ready: bool) -> Any:
        ws_mgr = getattr(self, "_workspace_storage", None)
        if ws_mgr is None:
            return None
        cid = str(conversation_id or "dm:default").strip() or "dm:default"
        return ws_mgr.resolve_for_conversation(cid, require_ready=require_ready)

    # --- Index Meta & Document Index ---

    def get_index_meta(self, key: str) -> str | None:
        with self._lock:
            row = self._conn.execute("SELECT value FROM index_meta WHERE key = ?", (str(key),)).fetchone()
            return str(row["value"]) if row is not None else None

    def set_index_meta(self, key: str, value: str) -> None:
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                self._conn.execute(
                    "INSERT INTO index_meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    (str(key), str(value)),
                )
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

    def upsert_document_index(self, *, workspace_key: str, meta: Any) -> None:
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                self._conn.execute(
                    "INSERT INTO document_index (workspace_key, doc_id, title, doc_type, content_hash, size_bytes, updated_at)"
                    " VALUES (?, ?, ?, ?, ?, ?, ?)"
                    " ON CONFLICT(workspace_key, doc_id) DO UPDATE SET title = excluded.title,"
                    " doc_type = excluded.doc_type, content_hash = excluded.content_hash,"
                    " size_bytes = excluded.size_bytes, updated_at = excluded.updated_at",
                    (
                        str(workspace_key), str(meta.doc_id), str(meta.title), str(meta.doc_type),
                        str(meta.content_hash), int(meta.size_bytes), str(meta.updated_at),
                    ),
                )
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

    def delete_document_index(self, *, workspace_key: str, doc_id: str) -> None:
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                self._conn.execute(
                    "DELETE FROM document_index WHERE workspace_key = ? AND doc_id = ?",
                    (str(workspace_key), str(doc_id)),
                )
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

    def find_document_workspace_keys(self, doc_id: str) -> list[str]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT workspace_key FROM document_index WHERE doc_id = ? ORDER BY workspace_key ASC",
                (str(doc_id),),
            ).fetchall()
            return [str(r["workspace_key"]) for r in rows]

    def find_media_workspace_keys(self, media_id: str) -> list[str]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT workspace_key FROM media_objects WHERE media_id = ? ORDER BY workspace_key ASC",
                (str(media_id),),
            ).fetchall()
            return [str(r["workspace_key"]) for r in rows]

    # --- Paired Devices ---

    def upsert_paired_device(
        self, *, device_id: str, device_name: str, x25519_pubkey_b64: str, token_hash: str,
    ) -> dict[str, Any]:
        now_ms = self._now_ms()
        with self._machine_devices_lock():
            with self._lock:
                self._conn.execute("BEGIN IMMEDIATE")
                try:
                    self._conn.execute(
                        "INSERT INTO paired_devices (device_id, device_name, x25519_pubkey_b64, token_hash,"
                        " status, paired_at_ms, last_seen_at_ms) VALUES (?, ?, ?, ?, 'active', ?, ?)"
                        " ON CONFLICT(device_id) DO UPDATE SET device_name = excluded.device_name,"
                        " x25519_pubkey_b64 = excluded.x25519_pubkey_b64, token_hash = excluded.token_hash,"
                        " status = 'active', paired_at_ms = excluded.paired_at_ms, last_seen_at_ms = excluded.last_seen_at_ms",
                        (device_id, device_name, x25519_pubkey_b64, token_hash, now_ms, now_ms),
                    )
                    self._flush_devices_canonical_locked(now_ms)
                    self._conn.execute("COMMIT")
                except Exception:
                    self._conn.execute("ROLLBACK")
                    raise
        return {
            "device_id": device_id, "device_name": device_name, "x25519_pubkey_b64": x25519_pubkey_b64,
            "token_hash": token_hash, "status": "active", "paired_at_ms": now_ms, "last_seen_at_ms": now_ms,
        }

    def get_device(self, device_id: str) -> dict[str, Any] | None:
        with self._lock:
            try:
                row = self._conn.execute("SELECT * FROM paired_devices WHERE device_id = ?", (device_id,)).fetchone()
            except sqlite3.Error as exc:
                raise CompanionUnavailableError("Database unavailable", code="service_unavailable") from exc
            return dict(row) if row is not None else None

    def get_active_device(self, device_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM paired_devices WHERE device_id = ? AND status = 'active'", (device_id,)
            ).fetchone()
            return dict(row) if row is not None else None

    def list_paired_devices(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM paired_devices ORDER BY paired_at_ms DESC").fetchall()
            return [dict(r) for r in rows]

    def revoke_device(self, device_id: str) -> bool:
        now_ms = self._now_ms()
        with self._machine_devices_lock():
            with self._lock:
                self._conn.execute("BEGIN IMMEDIATE")
                try:
                    cur = self._conn.execute(
                        "UPDATE paired_devices SET status = 'revoked' WHERE device_id = ? AND status = 'active'",
                        (device_id,),
                    )
                    if cur.rowcount > 0:
                        self._flush_devices_canonical_locked(now_ms)
                    self._conn.execute("COMMIT")
                    return cur.rowcount > 0
                except Exception:
                    self._conn.execute("ROLLBACK")
                    raise

    def revoke_all_devices(self) -> list[str]:
        now_ms = self._now_ms()
        with self._machine_devices_lock():
            with self._lock:
                self._conn.execute("BEGIN IMMEDIATE")
                try:
                    rows = self._conn.execute(
                        "SELECT device_id FROM paired_devices WHERE status = 'active' ORDER BY paired_at_ms DESC"
                    ).fetchall()
                    revoked_ids = [str(r["device_id"]) for r in rows]
                    if revoked_ids:
                        self._conn.execute("UPDATE paired_devices SET status = 'revoked' WHERE status = 'active'")
                        self._flush_devices_canonical_locked(now_ms)
                    self._conn.execute("COMMIT")
                    return revoked_ids
                except Exception:
                    self._conn.execute("ROLLBACK")
                    raise

    def touch_device_last_seen(self, device_id: str) -> None:
        now_ms = self._now_ms()
        need_flush = (now_ms - getattr(self, "_last_device_flush_ms", 0)) >= _DEVICE_FLUSH_INTERVAL_MS
        lock_ctx = self._machine_devices_lock() if need_flush else nullcontext()
        with lock_ctx:
            with self._lock:
                try:
                    self._conn.execute("BEGIN IMMEDIATE")
                    self._conn.execute(
                        "UPDATE paired_devices SET last_seen_at_ms = ? WHERE device_id = ?", (now_ms, device_id)
                    )
                    if need_flush:
                        self._flush_devices_canonical_locked(now_ms)
                    self._conn.execute("COMMIT")
                except sqlite3.Error as exc:
                    try:
                        self._conn.execute("ROLLBACK")
                    except sqlite3.Error:
                        pass
                    raise CompanionUnavailableError("Database unavailable", code="service_unavailable") from exc
                except Exception:
                    try:
                        self._conn.execute("ROLLBACK")
                    except sqlite3.Error:
                        pass
                    raise

    # --- Favorites ---

    def list_favorites(
        self, *, limit: int = 100, conversation_id: str | None = None, workspace_key: str | None = None,
    ) -> list[dict[str, Any]]:
        clamped = max(1, min(500, int(limit)))
        ws_key = workspace_key
        if ws_key is None and conversation_id is not None and getattr(self, "_workspace_storage", None) is not None:
            ws_key = self._resolve_ws_ctx(conversation_id, require_ready=False).workspace_key
        with self._lock:
            if ws_key is not None:
                rows = self._conn.execute(
                    "SELECT * FROM favorites WHERE workspace_key = ? ORDER BY created_at_ms DESC LIMIT ?",
                    (ws_key, clamped),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM favorites ORDER BY created_at_ms DESC LIMIT ?", (clamped,)
                ).fetchall()
            return [
                {
                    "messageId": r["message_id"], "conversationId": r["conversation_id"],
                    "category": r["category"], "summary": json.loads(r["summary_json"]),
                    "createdAtMs": int(r["created_at_ms"]),
                }
                for r in rows
            ]

    def add_favorite(
        self, *, message_id: str, conversation_id: str = "dm:default", category: str = "text", summary: Mapping[str, Any],
    ) -> dict[str, Any]:
        if not str(message_id or "").strip():
            raise CompanionValidationError("messageId is required")
        validate_conversation_id(conversation_id)
        now_ms = self._now_ms()
        summary_dict = dict(summary) if isinstance(summary, Mapping) else {}
        ws = self._resolve_ws_ctx(conversation_id, require_ready=True)
        ws_key = ws.workspace_key if ws is not None else "ws_fallback"
        ws_mgr = getattr(self, "_workspace_storage", None)
        lock_ctx = ws_mgr.workspace_ledger_lock(ws) if ws is not None else nullcontext()
        with lock_ctx:
            with self._lock:
                self._conn.execute("BEGIN IMMEDIATE")
                try:
                    self._conn.execute(
                        "INSERT INTO favorites (workspace_key, message_id, conversation_id, category, summary_json, created_at_ms)"
                        " VALUES (?, ?, ?, ?, ?, ?)"
                        " ON CONFLICT(workspace_key, message_id) DO UPDATE SET conversation_id = excluded.conversation_id,"
                        " category = excluded.category, summary_json = excluded.summary_json, created_at_ms = excluded.created_at_ms",
                        (ws_key, message_id, conversation_id, str(category or "text"),
                         json.dumps(summary_dict, ensure_ascii=False, separators=(",", ":")), now_ms),
                    )
                    if ws is not None:
                        frows = self._conn.execute(
                            "SELECT * FROM favorites WHERE workspace_key = ? ORDER BY created_at_ms DESC", (ws_key,)
                        ).fetchall()
                        ws_mgr.write_favorites_canonical(ws, frows)
                    self._conn.execute("COMMIT")
                except Exception:
                    self._conn.execute("ROLLBACK")
                    raise
        return {
            "messageId": message_id, "conversationId": conversation_id, "category": str(category or "text"),
            "summary": summary_dict, "createdAtMs": now_ms,
        }

    def delete_favorite(self, message_id: str, *, conversation_id: str | None = None) -> bool:
        ws = self._resolve_ws_ctx(conversation_id, require_ready=True) if conversation_id is not None else None
        ws_mgr = getattr(self, "_workspace_storage", None)
        if ws is None and ws_mgr is not None:
            ws = self._resolve_ws_ctx("dm:default", require_ready=True)
        lock_ctx = ws_mgr.workspace_ledger_lock(ws) if ws is not None else nullcontext()
        with lock_ctx:
            with self._lock:
                self._conn.execute("BEGIN IMMEDIATE")
                try:
                    if ws is not None:
                        cur = self._conn.execute(
                            "DELETE FROM favorites WHERE workspace_key = ? AND message_id = ?", (ws.workspace_key, message_id)
                        )
                        if cur.rowcount > 0:
                            frows = self._conn.execute(
                                "SELECT * FROM favorites WHERE workspace_key = ? ORDER BY created_at_ms DESC", (ws.workspace_key,)
                            ).fetchall()
                            ws_mgr.write_favorites_canonical(ws, frows)
                    else:
                        cur = self._conn.execute("DELETE FROM favorites WHERE message_id = ?", (message_id,))
                    self._conn.execute("COMMIT")
                    return cur.rowcount > 0
                except Exception:
                    self._conn.execute("ROLLBACK")
                    raise

    # --- Quick Phrases ---

    def list_quick_phrases(self, *, conversation_id: str | None = None, workspace_key: str | None = None) -> list[dict[str, Any]]:
        ws_key = workspace_key
        if ws_key is None:
            ws = self._resolve_ws_ctx(conversation_id, require_ready=False)
            ws_key = ws.workspace_key if ws is not None else "ws_fallback"
        with self._lock:
            rows = self._conn.execute(
                "SELECT id, text, updated_at_ms FROM quick_phrases WHERE workspace_key = ? AND deleted = 0 ORDER BY updated_at_ms DESC",
                (ws_key,),
            ).fetchall()
            return [{"id": r["id"], "text": r["text"], "updatedAtMs": int(r["updated_at_ms"])} for r in rows]

    def upsert_quick_phrase(
        self, *, phrase_id: str | None = None, text: str, conversation_id: str | None = None,
    ) -> dict[str, Any]:
        clean_text = str(text or "").strip()
        if not clean_text or len(clean_text) > 500:
            raise CompanionValidationError("Quick phrase text must be 1..500 chars")
        pid = str(phrase_id or "").strip() or f"qp_{secrets.token_hex(6)}"
        now_ms = self._now_ms()
        ws = self._resolve_ws_ctx(conversation_id, require_ready=True)
        ws_key = ws.workspace_key if ws is not None else "ws_fallback"
        ws_mgr = getattr(self, "_workspace_storage", None)
        lock_ctx = ws_mgr.workspace_meta_lock(ws) if ws is not None else nullcontext()
        with lock_ctx:
            with self._lock:
                self._conn.execute("BEGIN IMMEDIATE")
                try:
                    self._conn.execute(
                        "INSERT INTO quick_phrases (workspace_key, id, text, updated_at_ms, deleted) VALUES (?, ?, ?, ?, 0)"
                        " ON CONFLICT(workspace_key, id) DO UPDATE SET text = excluded.text,"
                        " updated_at_ms = excluded.updated_at_ms, deleted = 0",
                        (ws_key, pid, clean_text, now_ms),
                    )
                    if ws is not None:
                        qrows = self._conn.execute(
                            "SELECT id, text, updated_at_ms FROM quick_phrases WHERE workspace_key = ? AND deleted = 0 ORDER BY updated_at_ms DESC",
                            (ws_key,),
                        ).fetchall()
                        ws_mgr.write_quick_phrases_canonical(ws, qrows)
                    self._conn.execute("COMMIT")
                except Exception:
                    self._conn.execute("ROLLBACK")
                    raise
        return {"id": pid, "text": clean_text, "updatedAtMs": now_ms}

    def delete_quick_phrase(self, phrase_id: str, *, conversation_id: str | None = None) -> bool:
        now_ms = self._now_ms()
        ws = self._resolve_ws_ctx(conversation_id, require_ready=True)
        ws_key = ws.workspace_key if ws is not None else "ws_fallback"
        ws_mgr = getattr(self, "_workspace_storage", None)
        lock_ctx = ws_mgr.workspace_meta_lock(ws) if ws is not None else nullcontext()
        with lock_ctx:
            with self._lock:
                self._conn.execute("BEGIN IMMEDIATE")
                try:
                    cur = self._conn.execute(
                        "UPDATE quick_phrases SET deleted = 1, updated_at_ms = ? WHERE workspace_key = ? AND id = ? AND deleted = 0",
                        (now_ms, ws_key, phrase_id),
                    )
                    if cur.rowcount > 0 and ws is not None:
                        qrows = self._conn.execute(
                            "SELECT id, text, updated_at_ms FROM quick_phrases WHERE workspace_key = ? AND deleted = 0 ORDER BY updated_at_ms DESC",
                            (ws_key,),
                        ).fetchall()
                        ws_mgr.write_quick_phrases_canonical(ws, qrows)
                    self._conn.execute("COMMIT")
                    return cur.rowcount > 0
                except Exception:
                    self._conn.execute("ROLLBACK")
                    raise

    # --- Skills ---

    def list_skills(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT skill_id, command, title, description, source, updated_at_ms FROM skills_registry ORDER BY command ASC"
            ).fetchall()
            return [
                {
                    "skillId": r["skill_id"], "command": r["command"], "title": r["title"],
                    "description": r["description"], "source": r["source"], "updatedAtMs": int(r["updated_at_ms"]),
                }
                for r in rows
            ]

    def upsert_skill(
        self, *, skill_id: str, command: str, title: str, description: str = "", source: str = "custom",
    ) -> dict[str, Any]:
        sid, cmd, ttl = str(skill_id or "").strip(), str(command or "").strip(), str(title or "").strip()
        if not sid or not cmd.startswith("/") or not ttl:
            raise CompanionValidationError("skillId, /command, and title are required")
        src = str(source or "custom").strip()
        if src not in ("builtin", "custom"):
            raise CompanionValidationError("source must be builtin or custom")
        now_ms = self._now_ms()
        with self._machine_devices_lock():
            with self._lock:
                self._conn.execute("BEGIN IMMEDIATE")
                try:
                    self._conn.execute(
                        "INSERT INTO skills_registry (skill_id, command, title, description, source, updated_at_ms)"
                        " VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT(skill_id) DO UPDATE SET command = excluded.command,"
                        " title = excluded.title, description = excluded.description, source = excluded.source,"
                        " updated_at_ms = excluded.updated_at_ms",
                        (sid, cmd, ttl, str(description or ""), src, now_ms),
                    )
                    self._flush_skills_canonical_locked()
                    self._conn.execute("COMMIT")
                except sqlite3.IntegrityError as exc:
                    self._conn.execute("ROLLBACK")
                    raise CompanionConflictError("Skill command already exists", code="cas_conflict") from exc
                except Exception:
                    self._conn.execute("ROLLBACK")
                    raise
        return {
            "skillId": sid, "command": cmd, "title": ttl, "description": str(description or ""),
            "source": src, "updatedAtMs": now_ms,
        }

    def delete_skill(self, skill_id: str) -> bool:
        with self._machine_devices_lock():
            with self._lock:
                self._conn.execute("BEGIN IMMEDIATE")
                try:
                    cur = self._conn.execute("DELETE FROM skills_registry WHERE skill_id = ?", (skill_id,))
                    if cur.rowcount > 0:
                        self._flush_skills_canonical_locked()
                    self._conn.execute("COMMIT")
                    return cur.rowcount > 0
                except Exception:
                    self._conn.execute("ROLLBACK")
                    raise

    # --- Media ---

    def _write_media_file_0600(self, dest: Path, raw_bytes: bytes) -> None:
        ensure_dir_0700(dest.parent)
        fd, tmp_name = tempfile.mkstemp(prefix=".med_", dir=str(dest.parent))
        tmp_path = Path(tmp_name)
        try:
            if os.name == "posix":
                os.fchmod(fd, 0o600)
            with os.fdopen(fd, "wb") as fh:
                fh.write(raw_bytes)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp_path, dest)
            if os.name == "posix":
                os.chmod(dest, 0o600)
        except Exception:
            tmp_path.unlink(missing_ok=True)
            raise

    def save_media(self, *, raw_bytes: bytes, mime_type: str, conversation_id: str | None = None) -> MediaRecord:
        if not isinstance(raw_bytes, (bytes, bytearray)) or len(raw_bytes) == 0:
            raise CompanionValidationError("Media payload must be non-empty bytes")
        if len(raw_bytes) > MAX_MEDIA_BYTES:
            raise CompanionPayloadTooLargeError("Media exceeds 25 MiB limit", code="payload_too_large")
        clean_mime = str(mime_type or "application/octet-stream").strip().lower()
        if "/" not in clean_mime or len(clean_mime) > 128:
            raise CompanionValidationError("Invalid mimeType")
        payload, digest = bytes(raw_bytes), hashlib.sha256(bytes(raw_bytes)).hexdigest()
        ws = self._resolve_ws_ctx(conversation_id, require_ready=True)
        ws_mgr = getattr(self, "_workspace_storage", None)
        ws_key = ws.workspace_key if ws is not None else "ws_fallback"
        media_base = (ws.data_dir / "media") if ws is not None else self.media_dir
        lock_ctx = ws_mgr.workspace_media_lock(ws) if ws is not None else nullcontext()
        with lock_ctx:
            ensure_dir_0700(media_base)
            root_real = media_base.resolve()
            with self._lock:
                self._conn.execute("BEGIN IMMEDIATE")
                dest: Path | None = None
                try:
                    existing = self._conn.execute(
                        "SELECT media_id, sha256, mime_type, size_bytes, rel_path, created_at_ms"
                        " FROM media_objects WHERE workspace_key = ? AND sha256 = ? AND mime_type = ?"
                        " ORDER BY created_at_ms ASC LIMIT 1",
                        (ws_key, digest, clean_mime),
                    ).fetchone()
                    if existing is not None:
                        rel_path = str(existing["rel_path"])
                        target = (media_base / rel_path).resolve()
                        if target.is_relative_to(root_real):
                            if not target.is_file():
                                if ws is not None:
                                    ws_mgr.write_media_blob_nofollow(ws, media_base / rel_path, payload)
                                else:
                                    self._write_media_file_0600(media_base / rel_path, payload)
                            self._conn.execute("ROLLBACK")
                            return MediaRecord(
                                media_id=str(existing["media_id"]), sha256=str(existing["sha256"]),
                                mime_type=str(existing["mime_type"]), size_bytes=int(existing["size_bytes"]),
                                rel_path=rel_path, created_at_ms=int(existing["created_at_ms"]),
                                deduplicated=True, workspace_key=ws_key,
                            )
                    media_id = f"med_{secrets.token_hex(12)}"
                    rel_path = f"blobs/{media_id}.bin" if ws is not None else f"{media_id}.bin"
                    dest = media_base / rel_path
                    if ws is not None:
                        ws_mgr.write_media_blob_nofollow(ws, dest, payload)
                    else:
                        self._write_media_file_0600(dest, payload)
                    now_ms = self._now_ms()
                    self._conn.execute(
                        "INSERT INTO media_objects (media_id, workspace_key, sha256, mime_type, size_bytes, rel_path, created_at_ms)"
                        " VALUES (?, ?, ?, ?, ?, ?, ?)",
                        (media_id, ws_key, digest, clean_mime, len(payload), rel_path, now_ms),
                    )
                    if ws is not None:
                        mrows = self._conn.execute(
                            "SELECT * FROM media_objects WHERE workspace_key = ? ORDER BY created_at_ms ASC", (ws_key,)
                        ).fetchall()
                        ws_mgr.write_media_index_canonical(ws, mrows)
                    self._conn.execute("COMMIT")
                except Exception:
                    self._conn.execute("ROLLBACK")
                    if dest is not None:
                        dest.unlink(missing_ok=True)
                    raise
        return MediaRecord(
            media_id=media_id, sha256=digest, mime_type=clean_mime, size_bytes=len(payload),
            rel_path=rel_path, created_at_ms=now_ms, deduplicated=False, workspace_key=ws_key,
        )

    def get_media(self, media_id: str, *, conversation_id: str | None = None) -> tuple[MediaRecord, Path]:
        clean_id = str(media_id or "").strip()
        if not clean_id or "/" in clean_id or "\\" in clean_id or ".." in clean_id:
            raise CompanionNotFoundError("Media not found", code="media_not_found")
        ws_mgr = getattr(self, "_workspace_storage", None)
        if ws_mgr is not None:
            ws = ws_mgr.resolve_media_workspace_by_media_id(clean_id, conversation_id=conversation_id)
            with self._lock:
                row = self._conn.execute(
                    "SELECT * FROM media_objects WHERE media_id = ? AND workspace_key = ?",
                    (clean_id, ws.workspace_key),
                ).fetchone()
            if row is None:
                ws_mgr.note_cross_workspace_media_miss(clean_id)
                raise CompanionNotFoundError("Media not found", code="media_not_found")
            rec = MediaRecord(
                media_id=row["media_id"], sha256=row["sha256"], mime_type=row["mime_type"],
                size_bytes=int(row["size_bytes"]), rel_path=row["rel_path"],
                created_at_ms=int(row["created_at_ms"]), workspace_key=str(row["workspace_key"]),
            )
            target = ws_mgr.resolve_media_blob_path(ws, rec.rel_path)
            if not target.is_file():
                raise CompanionNotFoundError("Media file missing", code="media_not_found")
            return rec, target
        with self._lock:
            row = self._conn.execute("SELECT * FROM media_objects WHERE media_id = ?", (clean_id,)).fetchone()
        if row is None:
            raise CompanionNotFoundError("Media not found", code="media_not_found")
        rec = MediaRecord(
            media_id=row["media_id"], sha256=row["sha256"], mime_type=row["mime_type"],
            size_bytes=int(row["size_bytes"]), rel_path=row["rel_path"],
            created_at_ms=int(row["created_at_ms"]), workspace_key=str(row["workspace_key"]),
        )
        root_real = self.media_dir.resolve()
        target = (self.media_dir / rec.rel_path).resolve()
        if not target.is_relative_to(root_real) or not target.is_file():
            raise CompanionNotFoundError("Media file missing", code="media_not_found")
        return rec, target

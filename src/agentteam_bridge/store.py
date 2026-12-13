"""SQLite WAL local store and Singleflight gate for AgentTeam Companion (TD-075 v1)."""
from __future__ import annotations

from contextlib import nullcontext
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import sqlite3
import threading
import time
from typing import Any, Callable, Mapping, Sequence
import uuid

from ._canonical_ledger import (
    build_conversation_reset_record,
    build_delivery_state_record,
    build_form_submit_record,
    build_message_append_record,
    build_recall_record,
)
from ._store_bindings import _CompanionBindingsMixin
from ._store_resources import _CompanionResourcesMixin
from ._store_schema import (
    INIT_SCHEMA_SQL, MAX_MEDIA_BYTES, AppendResult, MediaRecord, SingleflightGate, row_to_envelope,
)
from .config import (
    CompanionConflictError, CompanionError, CompanionNotFoundError,
    CompanionUnavailableError, CompanionValidationError, ensure_dir_0700,
)
from .protocol_v1 import (
    DEFAULT_SYNC_LIMIT, MAX_SYNC_LIMIT, MAX_SYNC_PAGE_BYTES, SCHEMA_VERSION, ProtocolValidationError,
    build_history_response, build_recalled_placeholder_block, build_sync_response, effective_seq_of,
    next_monotonic_epoch_ms, validate_and_normalize_envelope, validate_conversation_id, validate_form_answer,
)


class CompanionStore(_CompanionBindingsMixin, _CompanionResourcesMixin):
    """Local SQLite WAL ledger for TD-075 messages, devices, favorites, skills, and media."""

    def __init__(
        self,
        db_path: str | Path,
        *,
        media_dir: str | Path | None = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.db_path = Path(db_path).expanduser()
        self.media_dir = (
            Path(media_dir).expanduser() if media_dir is not None else (self.db_path.parent / "media")
        )
        self._clock = clock
        self._lock = threading.RLock()
        self._workspace_storage: Any = None
        self._last_device_flush_ms: int = 0
        self._open_connection()

    def _open_connection(self) -> None:
        ensure_dir_0700(self.db_path.parent)
        self._conn = sqlite3.connect(
            str(self.db_path),
            isolation_level=None,
            check_same_thread=False,
        )
        self._conn.row_factory = sqlite3.Row
        self._configure_and_migrate()
        if os.name == "posix" and self.db_path.exists():
            os.chmod(self.db_path, 0o600)

    def attach_workspace_storage(self, ws_mgr: Any) -> None:
        self._workspace_storage = ws_mgr

    def reopen_db(self) -> None:
        with self._lock:
            self._open_connection()

    def _prepare_ledger_write(self, conversation_id: str) -> tuple[str, Any, Any]:
        ws_mgr = self._workspace_storage
        if ws_mgr is None:
            return "ws_fallback", nullcontext(), None
        ws = ws_mgr.resolve_for_conversation(conversation_id, require_ready=True)
        return ws.workspace_key, ws_mgr.workspace_ledger_lock(ws), ws

    def _configure_and_migrate(self) -> None:
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute("PRAGMA synchronous=FULL")
            self._conn.execute("PRAGMA foreign_keys=ON")
            self._conn.execute("PRAGMA busy_timeout=5000")
            self._conn.execute("PRAGMA cache_size=-4000")
            self._conn.execute("PRAGMA temp_store=MEMORY")
            self._conn.executescript(INIT_SCHEMA_SQL)
            self._conn.execute("INSERT OR IGNORE INTO index_meta (key, value) VALUES ('index_schema_version', '2')")
            self._conn.execute("INSERT OR IGNORE INTO index_meta (key, value) VALUES ('rebuild_status', 'ready')")

    def _now_ms(self) -> int:
        return max(1, int(self._clock() * 1000))

    def _ensure_conversation_locked(
        self, conversation_id: str, *, workspace_key: str = "ws_fallback"
    ) -> tuple[int, int, int]:
        row = self._conn.execute(
            "SELECT latest_seq, max_epoch_ms, reset_generation FROM conversations WHERE conversation_id = ?",
            (conversation_id,),
        ).fetchone()
        if row is not None:
            return int(row["latest_seq"]), int(row["max_epoch_ms"]), int(row["reset_generation"])
        now_ms = self._now_ms()
        self._conn.execute(
            "INSERT OR IGNORE INTO conversations (conversation_id, workspace_key, latest_seq, max_epoch_ms,"
            " reset_generation, updated_at_ms) VALUES (?, ?, 0, 0, 0, ?)",
            (conversation_id, workspace_key, now_ms),
        )
        return 0, 0, 0

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def health_check(self) -> dict[str, Any]:
        with self._lock:
            try:
                val = self._conn.execute("SELECT 1").fetchone()
                return {"ok": bool(val and val[0] == 1)}
            except sqlite3.Error as exc:
                raise CompanionUnavailableError("Database unavailable", code="service_unavailable") from exc

    def get_watermark(self, conversation_id: str = "dm:default") -> tuple[int, int, int]:
        validate_conversation_id(conversation_id)
        with self._lock:
            row = self._conn.execute(
                "SELECT latest_seq, max_epoch_ms, reset_generation FROM conversations WHERE conversation_id = ?",
                (conversation_id,),
            ).fetchone()
            if row is None:
                return 0, 0, 0
            return int(row["latest_seq"]), int(row["max_epoch_ms"]), int(row["reset_generation"])

    def append_message(
        self,
        *,
        conversation_id: str = "dm:default",
        sender_id: str,
        sender_role: str,
        client_msg_id: str,
        blocks: Sequence[Mapping[str, Any]],
        delivery_state: str = "sent",
        reply_to_msg_id: str | None = None,
        request_sha256: str = "",
        expected_reset_generation: int | None = None,
        meta: Mapping[str, Any] | None = None,
        msg_id: str | None = None,
    ) -> AppendResult:
        validate_conversation_id(conversation_id)
        ws_key, ws_lock, ws = self._prepare_ledger_write(conversation_id)
        with ws_lock:
            with self._lock:
                self._conn.execute("BEGIN IMMEDIATE")
                try:
                    latest_seq, max_epoch_ms, reset_gen = self._ensure_conversation_locked(
                        conversation_id, workspace_key=ws_key
                    )
                    if expected_reset_generation is not None and int(expected_reset_generation) != reset_gen:
                        self._conn.execute("ROLLBACK")
                        raise CompanionConflictError("Conversation was reset", code="conversation_reset_stale")

                    existing_row = self._conn.execute(
                        "SELECT * FROM messages WHERE conversation_id = ? AND client_msg_id = ?",
                        (conversation_id, client_msg_id),
                    ).fetchone()
                    if existing_row is not None:
                        existing_hash = str(existing_row["request_sha256"] or "")
                        if request_sha256 and existing_hash and request_sha256 != existing_hash:
                            self._conn.execute("ROLLBACK")
                            raise CompanionConflictError(
                                "clientMsgId conflict with different payload hash",
                                code="client_msg_id_conflict",
                            )
                        existing_env = row_to_envelope(existing_row)
                        reply_row = self._conn.execute(
                            "SELECT * FROM messages WHERE conversation_id = ? AND reply_to_msg_id = ? ORDER BY seq DESC LIMIT 1",
                            (conversation_id, existing_env["msgId"]),
                        ).fetchone()
                        existing_reply = row_to_envelope(reply_row) if reply_row is not None else None
                        self._conn.execute("COMMIT")
                        return AppendResult(existing_env, True, reset_gen, latest_seq, existing_reply)

                    new_seq = latest_seq + 1
                    epoch_ms = next_monotonic_epoch_ms(max_epoch_ms, self._now_ms())
                    raw_env: dict[str, Any] = {
                        "schemaVersion": SCHEMA_VERSION, "msgId": msg_id or f"msg_{uuid.uuid4().hex[:16]}",
                        "clientMsgId": client_msg_id, "conversationId": conversation_id,
                        "seq": new_seq, "epoch": epoch_ms, "senderId": sender_id,
                        "senderRole": sender_role, "deliveryState": delivery_state,
                        "blocks": list(blocks), "revision": 1,
                    }
                    if reply_to_msg_id:
                        raw_env["replyToMsgId"] = reply_to_msg_id
                    if meta:
                        raw_env["meta"] = dict(meta)
                    try:
                        env = validate_and_normalize_envelope(raw_env)
                    except ProtocolValidationError as exc:
                        self._conn.execute("ROLLBACK")
                        raise CompanionValidationError(str(exc), code=exc.code, http_status=exc.http_status) from exc

                    if ws is not None:
                        rec = build_message_append_record(
                            ts_ms=epoch_ms, reset_generation=reset_gen,
                            request_sha256=str(request_sha256 or ""), envelope=env,
                        )
                        self._workspace_storage.append_ledger_record(ws, conversation_id, rec)
                    self._conn.execute(
                        "INSERT INTO messages (msg_id, workspace_key, conversation_id, client_msg_id, seq, updated_seq,"
                        " effective_seq, epoch_ms, revision, sender_id, sender_role, delivery_state, reply_to_msg_id,"
                        " blocks_json, meta_json, request_sha256) VALUES (?, ?, ?, ?, ?, NULL, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                        (
                            env["msgId"], ws_key, conversation_id, env["clientMsgId"], new_seq, new_seq, epoch_ms,
                            env["revision"], env["senderId"], env["senderRole"], env["deliveryState"],
                            env.get("replyToMsgId"), json.dumps(env["blocks"], ensure_ascii=False, separators=(",", ":")),
                            json.dumps(env.get("meta") or {}, ensure_ascii=False, separators=(",", ":")), str(request_sha256 or ""),
                        ),
                    )
                    self._conn.execute(
                        "UPDATE conversations SET workspace_key = ?, latest_seq = ?, max_epoch_ms = ?, updated_at_ms = ? WHERE conversation_id = ?",
                        (ws_key, new_seq, epoch_ms, epoch_ms, conversation_id),
                    )
                    self._conn.execute(
                        "UPDATE session_bindings SET last_active_at_ms = ? WHERE conversation_id = ? AND status = 'active'",
                        (epoch_ms, conversation_id),
                    )
                    self._conn.execute("COMMIT")
                    return AppendResult(env, False, reset_gen, new_seq, None)
                except CompanionError:
                    try:
                        self._conn.execute("ROLLBACK")
                    except sqlite3.Error:
                        pass
                    raise
                except Exception:
                    try:
                        self._conn.execute("ROLLBACK")
                    except sqlite3.Error:
                        pass
                    raise

    def update_message_delivery_state(
        self,
        *,
        conversation_id: str = "dm:default",
        msg_id: str,
        delivery_state: str,
        error_code: str = "",
    ) -> tuple[dict[str, Any], int]:
        validate_conversation_id(conversation_id)
        ws_key, ws_lock, ws = self._prepare_ledger_write(conversation_id)
        with ws_lock:
            with self._lock:
                self._conn.execute("BEGIN IMMEDIATE")
                try:
                    latest_seq, max_epoch_ms, reset_gen = self._ensure_conversation_locked(
                        conversation_id, workspace_key=ws_key
                    )
                    row = self._conn.execute(
                        "SELECT * FROM messages WHERE conversation_id = ? AND msg_id = ?",
                        (conversation_id, msg_id),
                    ).fetchone()
                    if row is None:
                        self._conn.execute("ROLLBACK")
                        raise CompanionNotFoundError("Message not found", code="not_found")
                    new_seq = latest_seq + 1
                    new_rev = max(2, int(row["revision"]) + 1)
                    env = row_to_envelope(row)
                    env["deliveryState"] = str(delivery_state)
                    env["updatedSeq"] = new_seq
                    env["revision"] = new_rev
                    if error_code:
                        meta = dict(env.get("meta") or {})
                        meta["deliveryError"] = str(error_code)[:64]
                        env["meta"] = meta
                    try:
                        env = validate_and_normalize_envelope(env)
                    except ProtocolValidationError as exc:
                        self._conn.execute("ROLLBACK")
                        raise CompanionValidationError(str(exc), code=exc.code, http_status=exc.http_status) from exc
                    now_ms = next_monotonic_epoch_ms(max_epoch_ms, self._now_ms())
                    if ws is not None:
                        rec = build_delivery_state_record(ts_ms=now_ms, reset_generation=reset_gen, env=env)
                        self._workspace_storage.append_ledger_record(ws, conversation_id, rec)
                    self._conn.execute(
                        "UPDATE messages SET updated_seq = ?, effective_seq = ?, revision = ?, delivery_state = ?, meta_json = ?"
                        " WHERE conversation_id = ? AND msg_id = ?",
                        (new_seq, effective_seq_of(env), new_rev, env["deliveryState"],
                         json.dumps(env.get("meta") or {}, ensure_ascii=False, separators=(",", ":")),
                         conversation_id, msg_id),
                    )
                    self._conn.execute(
                        "UPDATE conversations SET latest_seq = ?, max_epoch_ms = ?, updated_at_ms = ? WHERE conversation_id = ?",
                        (new_seq, now_ms, now_ms, conversation_id),
                    )
                    self._conn.execute("COMMIT")
                    return env, new_seq
                except CompanionError:
                    try:
                        self._conn.execute("ROLLBACK")
                    except sqlite3.Error:
                        pass
                    raise
                except Exception:
                    try:
                        self._conn.execute("ROLLBACK")
                    except sqlite3.Error:
                        pass
                    raise

    def find_by_client_msg_id(
        self,
        *,
        conversation_id: str = "dm:default",
        client_msg_id: str,
    ) -> dict[str, Any] | None:
        validate_conversation_id(conversation_id)
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM messages WHERE conversation_id = ? AND client_msg_id = ?",
                (conversation_id, client_msg_id),
            ).fetchone()
            return row_to_envelope(row) if row is not None else None

    def sync_after_seq(
        self,
        *,
        conversation_id: str = "dm:default",
        after_seq: int = 0,
        limit: int = DEFAULT_SYNC_LIMIT,
    ) -> dict[str, Any]:
        validate_conversation_id(conversation_id)
        clamped_limit = max(1, min(MAX_SYNC_LIMIT, int(limit)))
        clean_after = max(0, int(after_seq))
        with self._lock:
            latest_seq, _, _ = self.get_watermark(conversation_id)
            server_epoch = self._now_ms()
            if clean_after > latest_seq:
                if latest_seq == 0:
                    return build_sync_response(
                        conversation_id=conversation_id,
                        items=[],
                        after_seq=clean_after,
                        latest_seq=0,
                        has_more=False,
                        server_epoch_ms=server_epoch,
                    )
                query_after = 0
            else:
                query_after = clean_after

            rows = self._conn.execute(
                """
                SELECT * FROM messages
                WHERE conversation_id = ? AND effective_seq > ?
                ORDER BY effective_seq ASC
                LIMIT ?
                """,
                (conversation_id, query_after, clamped_limit + 1),
            ).fetchall()

            has_more = len(rows) > clamped_limit
            selected_rows = rows[:clamped_limit]
            items: list[dict[str, Any]] = []
            byte_budget = 0
            for idx, row in enumerate(selected_rows):
                env = row_to_envelope(row)
                item_size = len(
                    json.dumps(env, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
                )
                if idx > 0 and byte_budget + item_size > MAX_SYNC_PAGE_BYTES:
                    has_more = True
                    break
                items.append(env)
                byte_budget += item_size

            return build_sync_response(
                conversation_id=conversation_id,
                items=items,
                after_seq=clean_after,
                latest_seq=latest_seq,
                has_more=has_more,
                server_epoch_ms=server_epoch,
            )

    def history_before_seq(
        self,
        *,
        conversation_id: str = "dm:default",
        before_seq: int | None = None,
        limit: int = DEFAULT_SYNC_LIMIT,
    ) -> dict[str, Any]:
        validate_conversation_id(conversation_id)
        clamped_limit = max(1, min(MAX_SYNC_LIMIT, int(limit)))
        with self._lock:
            latest_seq, _, _ = self.get_watermark(conversation_id)
            if before_seq is None:
                rows = self._conn.execute(
                    """
                    SELECT * FROM messages
                    WHERE conversation_id = ?
                    ORDER BY seq DESC
                    LIMIT ?
                    """,
                    (conversation_id, clamped_limit + 1),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    """
                    SELECT * FROM messages
                    WHERE conversation_id = ? AND seq < ?
                    ORDER BY seq DESC
                    LIMIT ?
                    """,
                    (conversation_id, int(before_seq), clamped_limit + 1),
                ).fetchall()
            has_more = len(rows) > clamped_limit
            page_rows = list(reversed(rows[:clamped_limit]))
            items = [row_to_envelope(r) for r in page_rows]
            return build_history_response(
                conversation_id=conversation_id,
                items=items,
                latest_seq=latest_seq,
                has_more=has_more,
                server_epoch_ms=self._now_ms(),
            )

    def recall_message(
        self,
        *,
        conversation_id: str = "dm:default",
        msg_id: str,
        reason: str = "",
        expected_revision: int | None = None,
    ) -> tuple[dict[str, Any], int]:
        validate_conversation_id(conversation_id)
        ws_key, ws_lock, ws = self._prepare_ledger_write(conversation_id)
        with ws_lock:
            with self._lock:
                self._conn.execute("BEGIN IMMEDIATE")
                try:
                    latest_seq, max_epoch_ms, reset_gen = self._ensure_conversation_locked(
                        conversation_id, workspace_key=ws_key
                    )
                    row = self._conn.execute(
                        "SELECT * FROM messages WHERE conversation_id = ? AND msg_id = ?",
                        (conversation_id, msg_id),
                    ).fetchone()
                    if row is None:
                        self._conn.execute("ROLLBACK")
                        raise CompanionNotFoundError("Message not found", code="not_found")
                    cur_rev = int(row["revision"])
                    if expected_revision is not None and int(expected_revision) != cur_rev:
                        self._conn.execute("ROLLBACK")
                        raise CompanionConflictError("Revision mismatch", code="cas_conflict")
                    new_seq = latest_seq + 1
                    new_rev = max(2, cur_rev + 1)
                    env = row_to_envelope(row)
                    env["deliveryState"] = "recalled"
                    env["updatedSeq"] = new_seq
                    env["revision"] = new_rev
                    env["blocks"] = [build_recalled_placeholder_block(revision=new_rev)]
                    if reason:
                        meta = dict(env.get("meta") or {})
                        meta["recallReason"] = str(reason)[:200]
                        env["meta"] = meta
                    try:
                        env = validate_and_normalize_envelope(env)
                    except ProtocolValidationError as exc:
                        self._conn.execute("ROLLBACK")
                        raise CompanionValidationError(str(exc), code=exc.code, http_status=exc.http_status) from exc
                    now_ms = next_monotonic_epoch_ms(max_epoch_ms, self._now_ms())
                    if ws is not None:
                        rec = build_recall_record(ts_ms=now_ms, reset_generation=reset_gen, env=env)
                        self._workspace_storage.append_ledger_record(ws, conversation_id, rec)
                    self._conn.execute(
                        "UPDATE messages SET updated_seq = ?, effective_seq = ?, revision = ?, delivery_state = ?,"
                        " blocks_json = ?, meta_json = ? WHERE conversation_id = ? AND msg_id = ?",
                        (new_seq, effective_seq_of(env), new_rev, env["deliveryState"],
                         json.dumps(env["blocks"], ensure_ascii=False, separators=(",", ":")),
                         json.dumps(env.get("meta") or {}, ensure_ascii=False, separators=(",", ":")),
                         conversation_id, msg_id),
                    )
                    self._conn.execute(
                        "UPDATE conversations SET latest_seq = ?, max_epoch_ms = ?, updated_at_ms = ? WHERE conversation_id = ?",
                        (new_seq, now_ms, now_ms, conversation_id),
                    )
                    self._conn.execute("COMMIT")
                    return env, new_seq
                except CompanionError:
                    try:
                        self._conn.execute("ROLLBACK")
                    except sqlite3.Error:
                        pass
                    raise
                except Exception:
                    try:
                        self._conn.execute("ROLLBACK")
                    except sqlite3.Error:
                        pass
                    raise

    def submit_form(
        self,
        *,
        conversation_id: str = "dm:default",
        msg_id: str,
        card_id: str,
        answers: Sequence[Mapping[str, Any]],
        extra_text: str = "",
    ) -> tuple[dict[str, Any], int]:
        validate_conversation_id(conversation_id)
        if not str(card_id or "").strip():
            raise CompanionValidationError("cardId is required")
        if not isinstance(answers, Sequence) or isinstance(answers, (str, bytes)) or not answers:
            raise CompanionValidationError("answers must be a non-empty array")
        try:
            clean_answers = [validate_form_answer(a) for a in answers]
        except ProtocolValidationError as exc:
            raise CompanionValidationError(str(exc), code=exc.code, http_status=exc.http_status) from exc

        ws_key, ws_lock, ws = self._prepare_ledger_write(conversation_id)
        with ws_lock:
            with self._lock:
                self._conn.execute("BEGIN IMMEDIATE")
                try:
                    latest_seq, max_epoch_ms, reset_gen = self._ensure_conversation_locked(
                        conversation_id, workspace_key=ws_key
                    )
                    row = self._conn.execute(
                        "SELECT * FROM messages WHERE conversation_id = ? AND msg_id = ?",
                        (conversation_id, msg_id),
                    ).fetchone()
                    if row is None:
                        self._conn.execute("ROLLBACK")
                        raise CompanionNotFoundError("Message not found", code="not_found")
                    if str(row["delivery_state"]) == "recalled":
                        self._conn.execute("ROLLBACK")
                        raise CompanionConflictError("Cannot submit form on recalled message", code="cas_conflict")
                    env = row_to_envelope(row)
                    matched = False
                    now_iso = datetime.fromtimestamp(self._clock(), tz=timezone.utc).isoformat()
                    for blk in env["blocks"]:
                        if blk.get("type") == "form_card" and blk.get("payload", {}).get("cardId") == card_id:
                            blk["status"] = "submitted"
                            blk["revision"] = int(blk.get("revision", 1)) + 1
                            blk["payload"]["answers"] = clean_answers
                            blk["payload"]["answeredAt"] = now_iso
                            matched = True
                            break
                    if not matched:
                        self._conn.execute("ROLLBACK")
                        raise CompanionNotFoundError("Form card not found in message", code="not_found")
                    new_seq = latest_seq + 1
                    new_rev = max(2, int(row["revision"]) + 1)
                    env["updatedSeq"] = new_seq
                    env["revision"] = new_rev
                    if extra_text:
                        meta = dict(env.get("meta") or {})
                        meta["formExtraText"] = str(extra_text)[:2000]
                        env["meta"] = meta
                    try:
                        env = validate_and_normalize_envelope(env)
                    except ProtocolValidationError as exc:
                        self._conn.execute("ROLLBACK")
                        raise CompanionValidationError(str(exc), code=exc.code, http_status=exc.http_status) from exc
                    now_ms = next_monotonic_epoch_ms(max_epoch_ms, self._now_ms())
                    if ws is not None:
                        rec = build_form_submit_record(ts_ms=now_ms, reset_generation=reset_gen, env=env)
                        self._workspace_storage.append_ledger_record(ws, conversation_id, rec)
                    self._conn.execute(
                        "UPDATE messages SET updated_seq = ?, effective_seq = ?, revision = ?, blocks_json = ?, meta_json = ?"
                        " WHERE conversation_id = ? AND msg_id = ?",
                        (new_seq, effective_seq_of(env), new_rev,
                         json.dumps(env["blocks"], ensure_ascii=False, separators=(",", ":")),
                         json.dumps(env.get("meta") or {}, ensure_ascii=False, separators=(",", ":")),
                         conversation_id, msg_id),
                    )
                    self._conn.execute(
                        "UPDATE conversations SET latest_seq = ?, max_epoch_ms = ?, updated_at_ms = ? WHERE conversation_id = ?",
                        (new_seq, now_ms, now_ms, conversation_id),
                    )
                    self._conn.execute("COMMIT")
                    return env, new_seq
                except CompanionError:
                    try:
                        self._conn.execute("ROLLBACK")
                    except sqlite3.Error:
                        pass
                    raise
                except Exception:
                    try:
                        self._conn.execute("ROLLBACK")
                    except sqlite3.Error:
                        pass
                    raise

    def reset_conversation(self, *, conversation_id: str = "dm:default") -> dict[str, Any]:
        validate_conversation_id(conversation_id)
        ws_key, ws_lock, ws = self._prepare_ledger_write(conversation_id)
        with self._machine_bindings_lock():
            with ws_lock:
                with self._lock:
                    self._conn.execute("BEGIN IMMEDIATE")
                    try:
                        _, max_epoch_ms, reset_gen = self._ensure_conversation_locked(
                            conversation_id, workspace_key=ws_key
                        )
                        new_gen = reset_gen + 1
                        now_ms = next_monotonic_epoch_ms(max_epoch_ms, self._now_ms())
                        if ws is not None:
                            rec = build_conversation_reset_record(ts_ms=now_ms, reset_generation=new_gen)
                            self._workspace_storage.append_ledger_record(ws, conversation_id, rec)
                        self._conn.execute("DELETE FROM messages WHERE conversation_id = ?", (conversation_id,))
                        self._conn.execute(
                            "UPDATE conversations SET latest_seq = 0, max_epoch_ms = ?, reset_generation = ?, updated_at_ms = ? WHERE conversation_id = ?",
                            (now_ms, new_gen, now_ms, conversation_id),
                        )
                        self._conn.execute(
                            "UPDATE session_bindings SET cli_session_id = '', updated_at_ms = ? WHERE conversation_id = ?",
                            (now_ms, conversation_id),
                        )
                        self._flush_bindings_canonical_locked()
                        self._conn.execute("COMMIT")
                        return {
                            "ok": True, "schemaVersion": SCHEMA_VERSION, "conversationId": conversation_id,
                            "latestSeq": 0, "resetGeneration": new_gen, "syncCursor": "0",
                        }
                    except Exception:
                        try:
                            self._conn.execute("ROLLBACK")
                        except sqlite3.Error:
                            pass
                        raise

    def try_register_ingested_event(
        self,
        *,
        dedup_key: str,
        event_id: str,
        source: str,
        event_type: str,
        ttl_sec: int = 86400,
    ) -> bool:
        """Atomically record a 0-PII event dedup key (never stores payload/summary)."""
        now_ms = self._now_ms()
        expires_ms = now_ms + max(1, int(ttl_sec)) * 1000
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                self._conn.execute("DELETE FROM ingested_events WHERE expires_at_ms <= ?", (now_ms,))
                existing = self._conn.execute(
                    "SELECT 1 FROM ingested_events WHERE dedup_key = ?",
                    (dedup_key,),
                ).fetchone()
                if existing is not None:
                    self._conn.execute("COMMIT")
                    return False
                self._conn.execute(
                    """
                    INSERT INTO ingested_events
                        (dedup_key, event_id, source, event_type, status, received_at_ms, expires_at_ms)
                    VALUES (?, ?, ?, ?, 'queued', ?, ?)
                    """,
                    (dedup_key, event_id, source, event_type, now_ms, expires_ms),
                )
                self._conn.execute("COMMIT")
                return True
            except Exception:
                try:
                    self._conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise

    def delete_ingested_event(self, dedup_key: str) -> bool:
        """Rollback an event dedup row when enqueue fails (e.g., queue full)."""
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                cur = self._conn.execute(
                    "DELETE FROM ingested_events WHERE dedup_key = ?",
                    (dedup_key,),
                )
                self._conn.execute("COMMIT")
                return cur.rowcount > 0
            except Exception:
                try:
                    self._conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise


__all__ = ["AppendResult", "CompanionStore", "MAX_MEDIA_BYTES", "MediaRecord", "SingleflightGate"]

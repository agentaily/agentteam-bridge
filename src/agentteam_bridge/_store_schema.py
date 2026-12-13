"""SQLite schema DDL, record types, and SingleflightGate for CompanionStore."""
from __future__ import annotations

from dataclasses import dataclass
import json
import sqlite3
import threading
import time
from typing import Any, Callable

from .config import CompanionConflictError, CompanionUnavailableError
from .protocol_v1 import SCHEMA_VERSION

MAX_MEDIA_BYTES: int = 25 * 1024 * 1024

INIT_SCHEMA_SQL: str = """
CREATE TABLE IF NOT EXISTS index_meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS document_index (
    workspace_key TEXT NOT NULL,
    doc_id TEXT NOT NULL,
    title TEXT NOT NULL,
    doc_type TEXT NOT NULL,
    content_hash TEXT NOT NULL,
    size_bytes INTEGER NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (workspace_key, doc_id)
);
CREATE INDEX IF NOT EXISTS idx_document_index_doc_id
    ON document_index(doc_id);
CREATE TABLE IF NOT EXISTS conversations (
    conversation_id TEXT PRIMARY KEY,
    workspace_key TEXT NOT NULL DEFAULT 'ws_fallback',
    latest_seq INTEGER NOT NULL DEFAULT 0,
    max_epoch_ms INTEGER NOT NULL DEFAULT 0,
    reset_generation INTEGER NOT NULL DEFAULT 0,
    updated_at_ms INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS messages (
    msg_id TEXT PRIMARY KEY,
    workspace_key TEXT NOT NULL DEFAULT 'ws_fallback',
    conversation_id TEXT NOT NULL,
    client_msg_id TEXT NOT NULL,
    seq INTEGER NOT NULL,
    updated_seq INTEGER,
    effective_seq INTEGER NOT NULL,
    epoch_ms INTEGER NOT NULL,
    revision INTEGER NOT NULL DEFAULT 1,
    sender_id TEXT NOT NULL,
    sender_role TEXT NOT NULL,
    delivery_state TEXT NOT NULL,
    reply_to_msg_id TEXT,
    blocks_json TEXT NOT NULL,
    meta_json TEXT NOT NULL DEFAULT '{}',
    request_sha256 TEXT NOT NULL DEFAULT '',
    UNIQUE(conversation_id, client_msg_id)
);
CREATE INDEX IF NOT EXISTS idx_messages_conv_seq
    ON messages(conversation_id, seq);
CREATE INDEX IF NOT EXISTS idx_messages_conv_eff_seq
    ON messages(conversation_id, effective_seq);
CREATE INDEX IF NOT EXISTS idx_messages_ws_conv_eff_seq
    ON messages(workspace_key, conversation_id, effective_seq);
CREATE INDEX IF NOT EXISTS idx_messages_conv_reply
    ON messages(conversation_id, reply_to_msg_id);
CREATE TABLE IF NOT EXISTS favorites (
    workspace_key TEXT NOT NULL DEFAULT 'ws_fallback',
    message_id TEXT NOT NULL,
    conversation_id TEXT NOT NULL,
    category TEXT NOT NULL,
    summary_json TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL,
    PRIMARY KEY (workspace_key, message_id)
);
CREATE TABLE IF NOT EXISTS quick_phrases (
    workspace_key TEXT NOT NULL DEFAULT 'ws_fallback',
    id TEXT NOT NULL,
    text TEXT NOT NULL,
    updated_at_ms INTEGER NOT NULL,
    deleted INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (workspace_key, id)
);
CREATE TABLE IF NOT EXISTS media_objects (
    media_id TEXT PRIMARY KEY,
    workspace_key TEXT NOT NULL DEFAULT 'ws_fallback',
    sha256 TEXT NOT NULL,
    mime_type TEXT NOT NULL,
    size_bytes INTEGER NOT NULL,
    rel_path TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_media_objects_sha256_mime
    ON media_objects(sha256, mime_type);
CREATE INDEX IF NOT EXISTS idx_media_objects_ws_sha256_mime
    ON media_objects(workspace_key, sha256, mime_type);
CREATE TABLE IF NOT EXISTS paired_devices (
    device_id TEXT PRIMARY KEY,
    device_name TEXT NOT NULL,
    x25519_pubkey_b64 TEXT NOT NULL,
    token_hash TEXT NOT NULL,
    status TEXT NOT NULL,
    paired_at_ms INTEGER NOT NULL,
    last_seen_at_ms INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS skills_registry (
    skill_id TEXT PRIMARY KEY,
    command TEXT UNIQUE NOT NULL,
    title TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    source TEXT NOT NULL DEFAULT 'custom',
    updated_at_ms INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS ingested_events (
    dedup_key TEXT PRIMARY KEY,
    event_id TEXT NOT NULL,
    source TEXT NOT NULL,
    event_type TEXT NOT NULL,
    status TEXT NOT NULL,
    received_at_ms INTEGER NOT NULL,
    expires_at_ms INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_ingested_events_exp
    ON ingested_events(expires_at_ms);
CREATE TABLE IF NOT EXISTS session_bindings (
    conversation_id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    adapter_kind TEXT NOT NULL DEFAULT '',
    adapter_preset TEXT NOT NULL DEFAULT '',
    cli_session_id TEXT NOT NULL DEFAULT '',
    local_cwd TEXT NOT NULL DEFAULT '',
    workspace_root TEXT NOT NULL DEFAULT '',
    data_dir_override TEXT NOT NULL DEFAULT '',
    workspace_key TEXT NOT NULL DEFAULT 'ws_fallback',
    workspace_status TEXT NOT NULL DEFAULT 'ready',
    cwd_label TEXT NOT NULL DEFAULT '',
    terminal_meta_json TEXT NOT NULL DEFAULT '{}',
    status TEXT NOT NULL DEFAULT 'active',
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL,
    last_active_at_ms INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_session_bindings_status_active
    ON session_bindings(status, last_active_at_ms DESC);
"""


@dataclass(frozen=True)
class AppendResult:
    envelope: dict[str, Any]
    deduplicated: bool
    reset_generation: int
    latest_seq: int
    existing_reply: dict[str, Any] | None = None


@dataclass(frozen=True)
class MediaRecord:
    media_id: str
    sha256: str
    mime_type: str
    size_bytes: int
    rel_path: str
    created_at_ms: int
    deduplicated: bool = False
    workspace_key: str = "ws_fallback"


class _SingleflightSlot:
    __slots__ = ("event", "done", "result", "error")

    def __init__(self) -> None:
        self.event = threading.Event()
        self.done = False
        self.result: Any = None
        self.error: BaseException | None = None


class SingleflightGate:
    """In-flight deduplication gate with strict done->unlock->set wake ordering."""

    def __init__(
        self,
        *,
        max_slots: int = 4096,
        wait_timeout_sec: float = 60.0,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._max_slots = max(1, int(max_slots))
        self._wait_timeout_sec = max(0.05, float(wait_timeout_sec))
        self._clock = clock
        self._lock = threading.Lock()
        self._slots: dict[tuple[str, str, str, str], _SingleflightSlot] = {}

    def execute(
        self,
        key: tuple[str, str, str, str],
        fn: Callable[[], Any],
        *,
        on_follower_timeout: Callable[[], Any] | None = None,
    ) -> tuple[Any, bool]:
        with self._lock:
            existing = self._slots.get(key)
            if existing is not None:
                is_leader = False
                slot = existing
            else:
                if len(self._slots) >= self._max_slots:
                    raise CompanionUnavailableError(
                        "Singleflight capacity reached",
                        code="service_unavailable",
                    )
                slot = _SingleflightSlot()
                self._slots[key] = slot
                is_leader = True

        if not is_leader:
            finished = slot.event.wait(timeout=self._wait_timeout_sec)
            if not finished and not slot.done:
                if on_follower_timeout is not None:
                    return on_follower_timeout(), True
                raise CompanionConflictError(
                    "In-flight message still processing",
                    code="inflight_timeout",
                )
            if slot.error is not None:
                raise slot.error
            return slot.result, True

        try:
            res = fn()
            slot.result = res
            return res, False
        except BaseException as exc:
            slot.error = exc
            raise
        finally:
            with self._lock:
                slot.done = True
                if self._slots.get(key) is slot:
                    del self._slots[key]
            slot.event.set()


def row_to_envelope(row: sqlite3.Row) -> dict[str, Any]:
    env: dict[str, Any] = {
        "schemaVersion": SCHEMA_VERSION,
        "msgId": row["msg_id"],
        "clientMsgId": row["client_msg_id"],
        "conversationId": row["conversation_id"],
        "seq": int(row["seq"]),
        "epoch": int(row["epoch_ms"]),
        "senderId": row["sender_id"],
        "senderRole": row["sender_role"],
        "deliveryState": row["delivery_state"],
        "blocks": json.loads(row["blocks_json"]),
        "revision": int(row["revision"]),
    }
    if row["reply_to_msg_id"]:
        env["replyToMsgId"] = row["reply_to_msg_id"]
    if row["updated_seq"] is not None:
        env["updatedSeq"] = int(row["updated_seq"])
    meta_raw = row["meta_json"]
    if meta_raw:
        meta = json.loads(meta_raw)
        if meta:
            env["meta"] = meta
    return env

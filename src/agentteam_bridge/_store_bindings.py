"""SQLite session_bindings CRUD, 0-PII cwdLabel sanitization, and 64-binding limit guard."""
from __future__ import annotations

from contextlib import nullcontext
import json
from pathlib import Path
import re
import secrets
import sqlite3
from typing import Any, Mapping

from .config import (
    DEFAULT_AGENT_DISPLAY_NAME, CompanionConflictError, CompanionForbiddenError,
    CompanionNotFoundError, validate_agent_display_name,
)
from .protocol_v1 import ProtocolValidationError, contains_pii_or_secret, validate_conversation_id

DEFAULT_CONVERSATION_ID: str = "dm:default"
MAX_ACTIVE_CONVERSATIONS: int = 64
MAX_CWD_LABEL_CHARS: int = 48
_CONTROL_OR_BIDI_RE = re.compile(r"[\x00-\x1f\x7f\u202a-\u202e\u2066-\u2069]+")


def sanitize_cwd_label(raw_cwd: str | None) -> str:
    """Derive a strictly 0-PII directory basename label (<= 48 chars) from a local path."""
    if not isinstance(raw_cwd, str) or not raw_cwd.strip():
        return ""
    stripped = raw_cwd.strip().rstrip("/\\")
    if not stripped:
        return ""
    last_part = stripped.rsplit("/", 1)[-1].rsplit("\\", 1)[-1]
    cleaned = _CONTROL_OR_BIDI_RE.sub("", Path(last_part).name if last_part else "").strip()
    if not cleaned or cleaned in (".", ".."):
        return ""
    cleaned = cleaned[:MAX_CWD_LABEL_CHARS]
    return "" if contains_pii_or_secret(cleaned) else cleaned


def generate_conversation_id() -> str:
    return f"dm:t_{secrets.token_hex(6)}"


def validate_dm_conversation_id(raw: Any) -> str:
    try:
        return validate_conversation_id(raw, allowed_prefixes=("dm",))
    except ProtocolValidationError as exc:
        raise CompanionForbiddenError(str(exc), code="forbidden_conversation_prefix") from exc


def build_auto_binding_title(*, cwd_label: str, fallback_name: str, sequence_num: int) -> str:
    suffix = f" · #{max(1, int(sequence_num))}"
    base = _CONTROL_OR_BIDI_RE.sub("", str(cwd_label or "").strip()) or _CONTROL_OR_BIDI_RE.sub("", str(fallback_name or "").strip()) or DEFAULT_AGENT_DISPLAY_NAME
    return validate_agent_display_name(f"{base[: max(1, 32 - len(suffix))].rstrip()}{suffix}")


def serialize_binding_public(row: Mapping[str, Any], *, host_label: str | None = None) -> dict[str, Any]:
    """Serialize a session_bindings row to a strictly 0-PII public DTO (zero localCwd/terminalMeta)."""
    out: dict[str, Any] = {
        "conversationId": str(row["conversation_id"]), "title": str(row["title"]),
        "adapterKind": str(row.get("adapter_kind") or ""), "adapterPreset": str(row.get("adapter_preset") or ""),
        "cwdLabel": str(row.get("cwd_label") or ""),
    }
    if host_label is not None:
        out["hostLabel"] = _CONTROL_OR_BIDI_RE.sub("", str(host_label)).strip()[:64]
    return out


class _CompanionBindingsMixin:
    """SQLite session_bindings CRUD mixin for CompanionStore."""

    _lock: Any
    _conn: sqlite3.Connection
    _workspace_storage: Any

    def _now_ms(self) -> int: ...
    def _ensure_conversation_locked(self, conversation_id: str, *, workspace_key: str = "ws_fallback") -> tuple[int, int, int]: ...

    def _machine_bindings_lock(self) -> Any:
        ws_mgr = getattr(self, "_workspace_storage", None)
        return ws_mgr.machine_bindings_lock() if ws_mgr is not None else nullcontext()

    def _flush_bindings_canonical_locked(self) -> None:
        ws_mgr = getattr(self, "_workspace_storage", None)
        if ws_mgr is None:
            return
        rows = self._conn.execute("SELECT * FROM session_bindings ORDER BY conversation_id ASC").fetchall()
        ws_mgr.write_bindings_canonical([self._binding_row_to_dict(r) for r in rows])

    @staticmethod
    def _binding_row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
        out: dict[str, Any] = {
            k: int(row[k]) if k.endswith("_ms") else str(row[k])
            for k in (
                "conversation_id", "title", "adapter_kind", "adapter_preset", "cli_session_id",
                "local_cwd", "workspace_root", "data_dir_override", "workspace_key", "workspace_status",
                "cwd_label", "terminal_meta_json", "status",
                "created_at_ms", "updated_at_ms", "last_active_at_ms",
            )
        }
        if "latest_seq" in row.keys():
            out["latest_seq"] = int(row["latest_seq"])
        return out

    def ensure_default_binding(
        self, *, title: str = DEFAULT_AGENT_DISPLAY_NAME, adapter_kind: str = "",
        adapter_preset: str = "", local_cwd: str = "", workspace_root: str = "",
        data_dir_override: str = "", workspace_key: str = "ws_fallback", workspace_status: str = "ready",
    ) -> dict[str, Any]:
        """Idempotently create dm:default without resurrecting an explicitly unbound row."""
        clean_title = validate_agent_display_name(title) if isinstance(title, str) and title.strip() else DEFAULT_AGENT_DISPLAY_NAME
        cwd_clean, now_ms = str(local_cwd or "").strip(), self._now_ms()
        ws_root, ws_ov = str(workspace_root or "").strip(), str(data_dir_override or "").strip()
        ws_key, ws_st = str(workspace_key or "ws_fallback"), str(workspace_status or "ready")
        with self._machine_bindings_lock():
            with self._lock:
                self._conn.execute("BEGIN IMMEDIATE")
                try:
                    cur = self._conn.execute(
                        "INSERT OR IGNORE INTO session_bindings (conversation_id, title, adapter_kind, adapter_preset,"
                        " cli_session_id, local_cwd, workspace_root, data_dir_override, workspace_key, workspace_status,"
                        " cwd_label, terminal_meta_json, status, created_at_ms, updated_at_ms, last_active_at_ms)"
                        " VALUES (?, ?, ?, ?, '', ?, ?, ?, ?, ?, ?, '{}', 'active', ?, ?, ?)",
                        (DEFAULT_CONVERSATION_ID, clean_title, str(adapter_kind or "").strip(),
                         str(adapter_preset or "").strip(), cwd_clean, ws_root, ws_ov, ws_key, ws_st,
                         sanitize_cwd_label(cwd_clean or ws_root), now_ms, now_ms, now_ms),
                    )
                    self._ensure_conversation_locked(DEFAULT_CONVERSATION_ID, workspace_key=ws_key)
                    if cur.rowcount > 0:
                        self._flush_bindings_canonical_locked()
                    row = self._conn.execute(
                        "SELECT * FROM session_bindings WHERE conversation_id = ?", (DEFAULT_CONVERSATION_ID,)
                    ).fetchone()
                    self._conn.execute("COMMIT")
                    assert row is not None
                    return self._binding_row_to_dict(row)
                except BaseException:
                    self._conn.execute("ROLLBACK")
                    raise

    def count_active_bindings(self) -> int:
        with self._lock:
            row = self._conn.execute("SELECT COUNT(*) AS cnt FROM session_bindings WHERE status = 'active'").fetchone()
            return int(row["cnt"]) if row is not None else 0

    def get_binding(self, conversation_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM session_bindings WHERE conversation_id = ?", (str(conversation_id),)).fetchone()
            return self._binding_row_to_dict(row) if row is not None else None

    def get_active_binding(self, conversation_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM session_bindings WHERE conversation_id = ? AND status = 'active'", (str(conversation_id),)
            ).fetchone()
            return self._binding_row_to_dict(row) if row is not None else None

    def is_conversation_active(self, conversation_id: str) -> bool:
        row = self.get_binding(conversation_id)
        return (row.get("status") == "active") if row is not None else (conversation_id == DEFAULT_CONVERSATION_ID)

    def list_active_bindings(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT b.*, COALESCE(c.latest_seq, 0) AS latest_seq FROM session_bindings b "
                "LEFT JOIN conversations c ON c.conversation_id = b.conversation_id "
                "WHERE b.status = 'active' ORDER BY b.last_active_at_ms DESC, b.created_at_ms ASC"
            ).fetchall()
            return [self._binding_row_to_dict(r) for r in rows]

    def list_all_bindings(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM session_bindings ORDER BY conversation_id ASC").fetchall()
            return [self._binding_row_to_dict(r) for r in rows]

    def _run_binding_tx(self, fn: Any) -> Any:
        with self._machine_bindings_lock():
            with self._lock:
                self._conn.execute("BEGIN IMMEDIATE")
                try:
                    res = fn()
                    self._flush_bindings_canonical_locked()
                    self._conn.execute("COMMIT")
                    return res
                except BaseException:
                    self._conn.execute("ROLLBACK")
                    raise

    def create_binding(
        self, *, conversation_id: str | None = None, title: str, adapter_kind: str = "",
        adapter_preset: str = "", cli_session_id: str = "", local_cwd: str = "",
        workspace_root: str = "", data_dir_override: str = "", workspace_key: str = "ws_fallback",
        workspace_status: str = "ready", terminal_meta: Mapping[str, Any] | None = None,
        reactivate_if_exists: bool = False,
    ) -> dict[str, Any]:
        """Atomically create (or reactivate) a session_bindings row under the 64-active cap."""
        clean_title = validate_agent_display_name(title)
        explicit_cid = validate_dm_conversation_id(conversation_id) if conversation_id is not None else None
        kind_s, preset_s, sid_s = str(adapter_kind or "").strip(), str(adapter_preset or "").strip(), str(cli_session_id or "").strip()
        cwd_clean = str(local_cwd or "").strip()
        ws_root, ws_ov = str(workspace_root or "").strip(), str(data_dir_override or "").strip()
        ws_key, ws_st = str(workspace_key or "ws_fallback"), str(workspace_status or "ready")
        cwd_label = sanitize_cwd_label(cwd_clean or ws_root)
        meta_json, now_ms = json.dumps(dict(terminal_meta or {}), ensure_ascii=False, separators=(",", ":")), self._now_ms()

        def _tx() -> dict[str, Any]:
            cid = explicit_cid
            if cid is None:
                for _ in range(16):
                    cand = generate_conversation_id()
                    if self._conn.execute("SELECT 1 FROM session_bindings WHERE conversation_id = ?", (cand,)).fetchone() is None:
                        cid = cand
                        break
                if cid is None:
                    raise CompanionConflictError("Unable to allocate conversation ID", code="conflict")
            existing = self._conn.execute("SELECT status FROM session_bindings WHERE conversation_id = ?", (cid,)).fetchone()
            if not (existing is not None and str(existing["status"]) == "active"):
                cnt = int(self._conn.execute("SELECT COUNT(*) AS cnt FROM session_bindings WHERE status = 'active'").fetchone()["cnt"])
                if cnt >= MAX_ACTIVE_CONVERSATIONS:
                    raise CompanionConflictError(f"Active conversation limit ({MAX_ACTIVE_CONVERSATIONS}) reached", code="conversation_limit_reached")
            if existing is not None and not reactivate_if_exists:
                raise CompanionConflictError("Conversation binding already exists", code="conversation_already_exists")
            if existing is None:
                self._conn.execute(
                    "INSERT INTO session_bindings (conversation_id, title, adapter_kind, adapter_preset,"
                    " cli_session_id, local_cwd, workspace_root, data_dir_override, workspace_key, workspace_status,"
                    " cwd_label, terminal_meta_json, status, created_at_ms, updated_at_ms, last_active_at_ms)"
                    " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'active', ?, ?, ?)",
                    (cid, clean_title, kind_s, preset_s, sid_s, cwd_clean, ws_root, ws_ov, ws_key, ws_st, cwd_label, meta_json, now_ms, now_ms, now_ms),
                )
            else:
                self._conn.execute(
                    "UPDATE session_bindings SET title = ?, adapter_kind = CASE WHEN ? != '' THEN ? ELSE adapter_kind END,"
                    " adapter_preset = CASE WHEN ? != '' THEN ? ELSE adapter_preset END,"
                    " cli_session_id = CASE WHEN ? != '' THEN ? ELSE cli_session_id END,"
                    " local_cwd = CASE WHEN ? != '' THEN ? ELSE local_cwd END,"
                    " workspace_root = ?, data_dir_override = ?, workspace_key = ?, workspace_status = ?,"
                    " cwd_label = CASE WHEN ? != '' THEN ? ELSE cwd_label END,"
                    " status = 'active', updated_at_ms = ?, last_active_at_ms = ? WHERE conversation_id = ?",
                    (clean_title, kind_s, kind_s, preset_s, preset_s, sid_s, sid_s, cwd_clean, cwd_clean,
                     ws_root, ws_ov, ws_key, ws_st, cwd_label, cwd_label, now_ms, now_ms, cid),
                )
            self._ensure_conversation_locked(cid, workspace_key=ws_key)
            row = self._conn.execute("SELECT * FROM session_bindings WHERE conversation_id = ?", (cid,)).fetchone()
            assert row is not None
            return self._binding_row_to_dict(row)
        return self._run_binding_tx(_tx)

    def update_binding_workspace(
        self, conversation_id: str, *, workspace_root: str, data_dir_override: str, local_cwd: str,
        workspace_key: str, workspace_status: str = "ready", title: str | None = None,
        adapter_kind: str = "", adapter_preset: str = "", cli_session_id: str = "",
    ) -> dict[str, Any]:
        cid, now_ms = validate_dm_conversation_id(conversation_id), self._now_ms()
        clean_title = validate_agent_display_name(title) if title is not None else None
        cwd_clean = str(local_cwd or "").strip()
        ws_root, ws_ov = str(workspace_root or "").strip(), str(data_dir_override or "").strip()
        ws_key, ws_st = str(workspace_key or "ws_fallback"), str(workspace_status or "ready")
        cwd_label = sanitize_cwd_label(cwd_clean or ws_root)
        kind_s, preset_s, sid_s = str(adapter_kind or "").strip(), str(adapter_preset or "").strip(), str(cli_session_id or "").strip()
        def _tx() -> dict[str, Any]:
            cur = self._conn.execute(
                "UPDATE session_bindings SET title = COALESCE(?, title),"
                " adapter_kind = CASE WHEN ? != '' THEN ? ELSE adapter_kind END,"
                " adapter_preset = CASE WHEN ? != '' THEN ? ELSE adapter_preset END,"
                " cli_session_id = CASE WHEN ? != '' THEN ? ELSE cli_session_id END,"
                " local_cwd = ?, workspace_root = ?, data_dir_override = ?, workspace_key = ?, workspace_status = ?,"
                " cwd_label = ?, updated_at_ms = ? WHERE conversation_id = ? AND status = 'active'",
                (clean_title, kind_s, kind_s, preset_s, preset_s, sid_s, sid_s,
                 cwd_clean, ws_root, ws_ov, ws_key, ws_st, cwd_label, now_ms, cid),
            )
            if cur.rowcount == 0:
                raise CompanionNotFoundError("Conversation not found", code="conversation_not_found")
            self._conn.execute("UPDATE conversations SET workspace_key = ? WHERE conversation_id = ?", (ws_key, cid))
            row = self._conn.execute("SELECT * FROM session_bindings WHERE conversation_id = ?", (cid,)).fetchone()
            assert row is not None
            return self._binding_row_to_dict(row)
        return self._run_binding_tx(_tx)

    def update_binding_title(self, conversation_id: str, title: str) -> dict[str, Any]:
        cid, clean_title, now_ms = validate_dm_conversation_id(conversation_id), validate_agent_display_name(title), self._now_ms()
        def _tx() -> dict[str, Any]:
            cur = self._conn.execute("UPDATE session_bindings SET title = ?, updated_at_ms = ? WHERE conversation_id = ? AND status = 'active'", (clean_title, now_ms, cid))
            if cur.rowcount == 0:
                raise CompanionNotFoundError("Conversation not found", code="conversation_not_found")
            row = self._conn.execute("SELECT * FROM session_bindings WHERE conversation_id = ?", (cid,)).fetchone()
            assert row is not None
            return self._binding_row_to_dict(row)
        return self._run_binding_tx(_tx)

    def update_binding_cwd(self, conversation_id: str, local_cwd: str) -> dict[str, Any]:
        cid, cwd_clean, now_ms = validate_dm_conversation_id(conversation_id), str(local_cwd or "").strip(), self._now_ms()
        cwd_label = sanitize_cwd_label(cwd_clean)
        def _tx() -> dict[str, Any]:
            cur = self._conn.execute(
                "UPDATE session_bindings SET local_cwd = ?, cwd_label = ?, updated_at_ms = ? WHERE conversation_id = ? AND status = 'active'",
                (cwd_clean, cwd_label, now_ms, cid),
            )
            if cur.rowcount == 0:
                raise CompanionNotFoundError("Conversation not found", code="conversation_not_found")
            row = self._conn.execute("SELECT * FROM session_bindings WHERE conversation_id = ?", (cid,)).fetchone()
            assert row is not None
            return self._binding_row_to_dict(row)
        return self._run_binding_tx(_tx)

    def clear_binding_cli_session_id(self, conversation_id: str | None = None) -> int:
        now_ms = self._now_ms()
        if conversation_id is not None:
            cid = validate_dm_conversation_id(conversation_id)
            return int(self._run_binding_tx(lambda: self._conn.execute(
                "UPDATE session_bindings SET cli_session_id = '', updated_at_ms = ? WHERE conversation_id = ? AND cli_session_id != ''",
                (now_ms, cid),
            ).rowcount))
        return int(self._run_binding_tx(lambda: self._conn.execute(
            "UPDATE session_bindings SET cli_session_id = '', updated_at_ms = ? WHERE cli_session_id != ''", (now_ms,),
        ).rowcount))

    def update_binding_cli_session_id(
        self, conversation_id: str, cli_session_id: str, *, adapter_preset: str = "", ignore_missing: bool = False,
    ) -> dict[str, Any] | None:
        cid, now_ms, preset_clean = validate_dm_conversation_id(conversation_id), self._now_ms(), str(adapter_preset or "").strip()
        def _tx() -> dict[str, Any] | None:
            cur = self._conn.execute(
                "UPDATE session_bindings SET cli_session_id = ?, adapter_preset = CASE WHEN ? != '' THEN ? ELSE adapter_preset END,"
                " updated_at_ms = ? WHERE conversation_id = ? AND status = 'active'",
                (str(cli_session_id or "").strip(), preset_clean, preset_clean, now_ms, cid),
            )
            if cur.rowcount == 0:
                if ignore_missing:
                    return None
                raise CompanionNotFoundError("Conversation not found", code="conversation_not_found")
            row = self._conn.execute("SELECT * FROM session_bindings WHERE conversation_id = ?", (cid,)).fetchone()
            return self._binding_row_to_dict(row) if row is not None else None
        return self._run_binding_tx(_tx)

    def unbind_binding(self, conversation_id: str) -> tuple[bool, bool]:
        """Idempotently mark a binding as unbound; returns (existed, was_active)."""
        cid, now_ms = validate_dm_conversation_id(conversation_id), self._now_ms()
        def _tx() -> tuple[bool, bool]:
            row = self._conn.execute("SELECT status FROM session_bindings WHERE conversation_id = ?", (cid,)).fetchone()
            if row is None:
                if cid == DEFAULT_CONVERSATION_ID:
                    self._conn.execute(
                        "INSERT INTO session_bindings (conversation_id, title, adapter_kind, adapter_preset,"
                        " cli_session_id, local_cwd, workspace_root, data_dir_override, workspace_key, workspace_status,"
                        " cwd_label, terminal_meta_json, status, created_at_ms, updated_at_ms, last_active_at_ms)"
                        " VALUES (?, ?, '', '', '', '', '', '', 'ws_fallback', 'ready', '', '{}', 'unbound', ?, ?, ?)",
                        (cid, DEFAULT_AGENT_DISPLAY_NAME, now_ms, now_ms, now_ms),
                    )
                    return True, True
                return False, False
            was_active = str(row["status"]) == "active"
            if was_active:
                self._conn.execute("UPDATE session_bindings SET status = 'unbound', updated_at_ms = ? WHERE conversation_id = ?", (now_ms, cid))
            return True, was_active
        return self._run_binding_tx(_tx)


__all__ = [
    "DEFAULT_CONVERSATION_ID", "MAX_ACTIVE_CONVERSATIONS", "MAX_CWD_LABEL_CHARS",
    "_CompanionBindingsMixin", "build_auto_binding_title", "generate_conversation_id",
    "sanitize_cwd_label", "serialize_binding_public", "validate_dm_conversation_id",
]

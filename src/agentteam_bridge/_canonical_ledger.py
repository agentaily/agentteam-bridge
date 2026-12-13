"""Workspace-scoped append-only JSONL chat ledger with torn-tail recovery (TD-485)."""
from __future__ import annotations

from dataclasses import dataclass
import errno
import json
import os
from pathlib import Path
import sqlite3
import stat
from typing import Any, Mapping

from ._canonical_json import canonical_file_lock
from ._workspace_paths import (
    assert_contained_nofollow,
    conv_id_to_ledger_filename,
    ledger_filename_to_conv_id,
)
from .config import CompanionError, CompanionForbiddenError, ensure_dir_0700

LEDGER_SCHEMA_VERSION: int = 1
LEDGER_OPS: frozenset[str] = frozenset(
    {
        "message_append",
        "message_delivery_state",
        "message_recall",
        "message_form_submit",
        "conversation_reset",
    }
)
_O_NOFOLLOW: int = getattr(os, "O_NOFOLLOW", 0)


@dataclass(frozen=True)
class LedgerReplayStats:
    records_applied: int
    torn_tail_skipped: int
    corrupt_lines: int


def _is_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def _is_nonempty_str(val: Any) -> bool:
    return isinstance(val, str) and bool(val.strip())


def _validate_record_shape(rec: Any) -> dict[str, Any]:
    if not isinstance(rec, Mapping):
        raise ValueError("Ledger record must be a JSON object")
    if not _is_int(rec.get("v")) or rec.get("v") != LEDGER_SCHEMA_VERSION:
        raise ValueError("Unsupported ledger record version")
    op = rec.get("op")
    if not isinstance(op, str) or op not in LEDGER_OPS:
        raise ValueError("Unknown ledger record op")
    if not _is_int(rec.get("tsMs")) or not _is_int(rec.get("resetGeneration")):
        raise ValueError("Ledger record missing tsMs or resetGeneration")
    if op == "message_append":
        env = rec.get("envelope")
        if not isinstance(env, Mapping):
            raise ValueError("message_append missing valid envelope")
        for req_s in ("msgId", "conversationId", "clientMsgId", "senderId", "senderRole", "deliveryState"):
            if not _is_nonempty_str(env.get(req_s)):
                raise ValueError(f"message_append envelope missing {req_s}")
        if not _is_int(env.get("seq")) or not _is_int(env.get("epoch")):
            raise ValueError("message_append envelope missing seq or epoch")
        if not isinstance(env.get("blocks"), list):
            raise ValueError("message_append envelope blocks must be a list")
        if env.get("updatedSeq") is not None and not _is_int(env.get("updatedSeq")):
            raise ValueError("message_append envelope updatedSeq must be int")
        if env.get("revision") is not None and not _is_int(env.get("revision")):
            raise ValueError("message_append envelope revision must be int")
        if env.get("meta") is not None and not isinstance(env.get("meta"), Mapping):
            raise ValueError("message_append envelope meta must be an object")
    elif op in ("message_delivery_state", "message_recall", "message_form_submit"):
        if not _is_nonempty_str(rec.get("msgId")) or not _is_int(rec.get("updatedSeq")):
            raise ValueError(f"{op} missing msgId or updatedSeq")
        if not _is_int(rec.get("revision")):
            raise ValueError(f"{op} missing revision")
        if rec.get("meta") is not None and not isinstance(rec.get("meta"), Mapping):
            raise ValueError(f"{op} meta must be an object")
        if op == "message_delivery_state" and not _is_nonempty_str(rec.get("deliveryState")):
            raise ValueError("message_delivery_state missing deliveryState")
        if op == "message_recall" and rec.get("deliveryState") != "recalled":
            raise ValueError("message_recall must have deliveryState == 'recalled'")
        if op in ("message_recall", "message_form_submit") and not isinstance(rec.get("blocks"), list):
            raise ValueError(f"{op} blocks must be a list")
    return dict(rec)


def build_message_append_record(
    *,
    ts_ms: int,
    reset_generation: int,
    request_sha256: str,
    envelope: Mapping[str, Any],
) -> dict[str, Any]:
    return {
        "v": LEDGER_SCHEMA_VERSION,
        "op": "message_append",
        "tsMs": int(ts_ms),
        "resetGeneration": int(reset_generation),
        "requestSha256": str(request_sha256 or ""),
        "envelope": dict(envelope),
    }


def build_delivery_state_record(
    *,
    ts_ms: int,
    reset_generation: int,
    env: Mapping[str, Any],
) -> dict[str, Any]:
    return {
        "v": LEDGER_SCHEMA_VERSION,
        "op": "message_delivery_state",
        "tsMs": int(ts_ms),
        "resetGeneration": int(reset_generation),
        "msgId": str(env["msgId"]),
        "updatedSeq": int(env["updatedSeq"]),
        "revision": int(env["revision"]),
        "deliveryState": str(env["deliveryState"]),
        "meta": dict(env.get("meta") or {}),
    }


def build_recall_record(
    *,
    ts_ms: int,
    reset_generation: int,
    env: Mapping[str, Any],
) -> dict[str, Any]:
    return {
        "v": LEDGER_SCHEMA_VERSION,
        "op": "message_recall",
        "tsMs": int(ts_ms),
        "resetGeneration": int(reset_generation),
        "msgId": str(env["msgId"]),
        "updatedSeq": int(env["updatedSeq"]),
        "revision": int(env["revision"]),
        "deliveryState": "recalled",
        "blocks": list(env["blocks"]),
        "meta": dict(env.get("meta") or {}),
    }


def build_form_submit_record(
    *,
    ts_ms: int,
    reset_generation: int,
    env: Mapping[str, Any],
) -> dict[str, Any]:
    return {
        "v": LEDGER_SCHEMA_VERSION,
        "op": "message_form_submit",
        "tsMs": int(ts_ms),
        "resetGeneration": int(reset_generation),
        "msgId": str(env["msgId"]),
        "updatedSeq": int(env["updatedSeq"]),
        "revision": int(env["revision"]),
        "blocks": list(env["blocks"]),
        "meta": dict(env.get("meta") or {}),
    }


def build_conversation_reset_record(*, ts_ms: int, reset_generation: int) -> dict[str, Any]:
    return {
        "v": LEDGER_SCHEMA_VERSION,
        "op": "conversation_reset",
        "tsMs": int(ts_ms),
        "resetGeneration": int(reset_generation),
    }


class WorkspaceLedgerStore:
    """Append-only per-conversation JSONL ledger under <ws_data_dir>/ledger/conversations/."""

    def __init__(self, ws_data_dir: Path, *, telemetry: Any = None) -> None:
        self._ws_data_dir = Path(ws_data_dir)
        self._conv_dir = self._ws_data_dir / "ledger" / "conversations"
        self._lock_path = self._ws_data_dir / ".locks" / "ledger.lock"
        self._telemetry = telemetry

    @property
    def ws_data_dir(self) -> Path:
        return self._ws_data_dir

    def ledger_path(self, conversation_id: str) -> Path:
        fname = conv_id_to_ledger_filename(conversation_id)
        return assert_contained_nofollow(
            self._conv_dir / fname,
            root=self._ws_data_dir,
            telemetry=self._telemetry,
            resource_kind="ledger",
        )

    def append_record(self, conversation_id: str, record: Mapping[str, Any]) -> None:
        clean = _validate_record_shape(record)
        payload = (json.dumps(clean, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
        with canonical_file_lock(self._lock_path, root=self._ws_data_dir):
            target = self.ledger_path(conversation_id)
            ensure_dir_0700(self._ws_data_dir)
            ensure_dir_0700(self._ws_data_dir / "ledger")
            ensure_dir_0700(self._conv_dir)
            target = self.ledger_path(conversation_id)
            try:
                fd = os.open(
                    str(target),
                    os.O_WRONLY | os.O_CREAT | os.O_APPEND | _O_NOFOLLOW,
                    0o600,
                )
            except OSError as exc:
                if exc.errno == errno.ELOOP:
                    raise CompanionForbiddenError("Symlink ledger file is forbidden", code="symlink_forbidden") from exc
                raise
            try:
                if os.name == "posix":
                    os.fchmod(fd, 0o600)
                st = os.fstat(fd)
                if not stat.S_ISREG(st.st_mode):
                    raise CompanionForbiddenError("Ledger target must be a regular file", code="symlink_forbidden")
                view = memoryview(payload)
                written = 0
                while written < len(view):
                    n = os.write(fd, view[written:])
                    if n <= 0:
                        raise OSError("Short write appending ledger record")
                    written += n
                os.fsync(fd)
            finally:
                os.close(fd)

    def iter_records(
        self, conversation_id: str, *, strict: bool = False
    ) -> tuple[list[dict[str, Any]], LedgerReplayStats]:
        target = self.ledger_path(conversation_id)
        try:
            fd = os.open(str(target), os.O_RDONLY | _O_NOFOLLOW)
        except OSError as exc:
            if exc.errno == errno.ENOENT:
                return [], LedgerReplayStats(0, 0, 0)
            if exc.errno == errno.ELOOP:
                raise CompanionForbiddenError("Symlink ledger file is forbidden", code="symlink_forbidden") from exc
            raise
        with os.fdopen(fd, "rb") as fh:
            if not stat.S_ISREG(os.fstat(fh.fileno()).st_mode):
                raise CompanionForbiddenError("Ledger target must be a regular file", code="symlink_forbidden")
            raw_bytes = fh.read()
        raw_lines = raw_bytes.splitlines(keepends=True)
        records: list[dict[str, Any]] = []
        torn_tail = 0
        corrupt = 0
        total = len(raw_lines)
        for idx, raw_line in enumerate(raw_lines):
            is_last = idx == total - 1
            has_nl = raw_line.endswith(b"\n")
            stripped = raw_line.strip()
            if not stripped:
                continue
            try:
                parsed = json.loads(stripped.decode("utf-8"))
                rec = _validate_record_shape(parsed)
            except Exception as exc:
                if is_last and not has_nl and not strict:
                    torn_tail += 1
                    break
                if strict:
                    raise CompanionError(
                        "Corrupt canonical ledger line detected",
                        code="corrupt_canonical_ledger",
                        http_status=500,
                    ) from exc
                corrupt += 1
                continue
            records.append(rec)
        return records, LedgerReplayStats(len(records), torn_tail, corrupt)

    def list_conversation_ids(self) -> list[str]:
        if not os.path.lexists(self._conv_dir):
            return []
        conv_dir = assert_contained_nofollow(
            self._conv_dir, root=self._ws_data_dir, telemetry=self._telemetry, resource_kind="ledger"
        )
        if not conv_dir.is_dir():
            return []
        cids: list[str] = []
        for entry in sorted(conv_dir.iterdir(), key=lambda p: p.name):
            cid = ledger_filename_to_conv_id(entry.name)
            if cid is not None:
                cids.append(cid)
        return cids


def replay_ledger_into_conn(
    conn: sqlite3.Connection,
    ws_key: str,
    cid: str,
    records: list[dict[str, Any]],
) -> None:
    conn.execute(
        "INSERT OR IGNORE INTO conversations (conversation_id, workspace_key, latest_seq, max_epoch_ms,"
        " reset_generation, updated_at_ms) VALUES (?, ?, 0, 0, 0, 0)",
        (cid, ws_key),
    )
    for rec in records:
        op = rec["op"]
        ts_ms = int(rec["tsMs"])
        reset_gen = int(rec["resetGeneration"])
        if op == "message_append":
            env = rec["envelope"]
            seq = int(env["seq"])
            upd_seq = env.get("updatedSeq")
            eff_seq = max(seq, int(upd_seq)) if upd_seq is not None else seq
            epoch_ms = int(env["epoch"])
            conn.execute(
                "INSERT OR REPLACE INTO messages (msg_id, workspace_key, conversation_id, client_msg_id, seq,"
                " updated_seq, effective_seq, epoch_ms, revision, sender_id, sender_role, delivery_state,"
                " reply_to_msg_id, blocks_json, meta_json, request_sha256)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    str(env["msgId"]), ws_key, cid, str(env["clientMsgId"]), seq,
                    (int(upd_seq) if upd_seq is not None else None), eff_seq, epoch_ms,
                    int(env.get("revision", 1)), str(env["senderId"]), str(env["senderRole"]),
                    str(env["deliveryState"]), env.get("replyToMsgId"),
                    json.dumps(env["blocks"], ensure_ascii=False, separators=(",", ":")),
                    json.dumps(env.get("meta") or {}, ensure_ascii=False, separators=(",", ":")),
                    str(rec.get("requestSha256") or ""),
                ),
            )
            conn.execute(
                "UPDATE conversations SET workspace_key = ?, latest_seq = MAX(latest_seq, ?),"
                " max_epoch_ms = MAX(max_epoch_ms, ?), reset_generation = MAX(reset_generation, ?),"
                " updated_at_ms = MAX(updated_at_ms, ?) WHERE conversation_id = ?",
                (ws_key, eff_seq, epoch_ms, reset_gen, ts_ms, cid),
            )
        elif op == "message_delivery_state":
            upd = int(rec["updatedSeq"])
            conn.execute(
                "UPDATE messages SET updated_seq = ?, effective_seq = MAX(seq, ?), revision = ?,"
                " delivery_state = ?, meta_json = ? WHERE conversation_id = ? AND msg_id = ?",
                (
                    upd, upd, int(rec.get("revision", 2)), str(rec["deliveryState"]),
                    json.dumps(rec.get("meta") or {}, ensure_ascii=False, separators=(",", ":")),
                    cid, str(rec["msgId"]),
                ),
            )
            conn.execute(
                "UPDATE conversations SET latest_seq = MAX(latest_seq, ?), max_epoch_ms = MAX(max_epoch_ms, ?),"
                " updated_at_ms = MAX(updated_at_ms, ?) WHERE conversation_id = ?",
                (upd, ts_ms, ts_ms, cid),
            )
        elif op in ("message_recall", "message_form_submit"):
            upd = int(rec["updatedSeq"])
            blocks_s = json.dumps(rec.get("blocks") or [], ensure_ascii=False, separators=(",", ":"))
            meta_s = json.dumps(rec.get("meta") or {}, ensure_ascii=False, separators=(",", ":"))
            if op == "message_recall":
                conn.execute(
                    "UPDATE messages SET updated_seq = ?, effective_seq = MAX(seq, ?), revision = ?,"
                    " delivery_state = 'recalled', blocks_json = ?, meta_json = ? WHERE conversation_id = ? AND msg_id = ?",
                    (upd, upd, int(rec.get("revision", 2)), blocks_s, meta_s, cid, str(rec["msgId"])),
                )
            else:
                conn.execute(
                    "UPDATE messages SET updated_seq = ?, effective_seq = MAX(seq, ?), revision = ?,"
                    " blocks_json = ?, meta_json = ? WHERE conversation_id = ? AND msg_id = ?",
                    (upd, upd, int(rec.get("revision", 2)), blocks_s, meta_s, cid, str(rec["msgId"])),
                )
            conn.execute(
                "UPDATE conversations SET latest_seq = MAX(latest_seq, ?), max_epoch_ms = MAX(max_epoch_ms, ?),"
                " updated_at_ms = MAX(updated_at_ms, ?) WHERE conversation_id = ?",
                (upd, ts_ms, ts_ms, cid),
            )
        elif op == "conversation_reset":
            conn.execute("DELETE FROM messages WHERE conversation_id = ?", (cid,))
            conn.execute(
                "UPDATE conversations SET latest_seq = 0, reset_generation = ?, max_epoch_ms = MAX(max_epoch_ms, ?),"
                " updated_at_ms = MAX(updated_at_ms, ?) WHERE conversation_id = ?",
                (reset_gen, ts_ms, ts_ms, cid),
            )


__all__ = [
    "LEDGER_OPS",
    "LEDGER_SCHEMA_VERSION",
    "LedgerReplayStats",
    "WorkspaceLedgerStore",
    "build_conversation_reset_record",
    "build_delivery_state_record",
    "build_form_submit_record",
    "build_message_append_record",
    "build_recall_record",
    "replay_ledger_into_conn",
]

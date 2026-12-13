"""Pure Python 3.11+ stdlib TD-075 v1 message envelope, sync, merge, and guard validators.

Zero external imports; 100% semantically and byte-isomorphic with the TD-075 v1 contract.
"""
from __future__ import annotations

import copy
import hashlib
import json
import re
from typing import Any, Mapping, Sequence
from urllib.parse import unquote

from ._protocol_blocks import (
    DEFAULT_MODULE_BY_BLOCK_TYPE,
    DEFAULT_UNKNOWN_BLOCK_FALLBACK,
    INBOUND_ALLOWED_BLOCK_TYPES,
    MAX_FALLBACK_TEXT_CHARS,
    MAX_FORM_OPTIONS,
    MAX_FORM_QUESTIONS,
    MAX_MARKDOWN_TEXT_BYTES,
    MAX_QUOTED_SNIPPET_CHARS,
    RECALLED_PLACEHOLDER_TEXT,
    REFRESHABLE_SIGNED_URL_FIELDS,
    STANDARD_BLOCK_TYPES,
    STANDARD_BLOCK_TYPE_SET,
    SYSTEM_MINIAPP_ALLOWED_ROUTES,
    SYSTEM_MINIAPP_ID,
    VALID_BLOCK_STATUSES,
    ProtocolValidationError,
    build_recalled_placeholder_block,
    decode_blocks_lenient,
    is_finite_number,
    is_strict_int,
    normalize_block,
    synthesize_fallback_text,
    validate_aigc_badge,
    validate_card_action,
    validate_form_answer,
    validate_form_question,
    validate_msg_id,
)

SCHEMA_VERSION: int = 1
PROTOCOL_VERSION_V2: str = "2"
TRACK_A_VERSIONS: frozenset[str] = frozenset({"2"})
TRACK_B_VERSIONS: frozenset[str] = frozenset({"1", "2"})

MAX_ENVELOPE_BYTES: int = 64 * 1024
MAX_JSON_BODY_BYTES: int = 256 * 1024
MAX_BLOCKS_PER_MESSAGE: int = 32
MAX_META_KEYS: int = 16
MAX_META_BYTES: int = 2 * 1024
MAX_SYNC_HINT_BYTES: int = 256
DEFAULT_SYNC_LIMIT: int = 40
MAX_SYNC_LIMIT: int = 100
MAX_SYNC_PAGE_BYTES: int = 2 * 1024 * 1024

SENDER_ROLES: frozenset[str] = frozenset({"user", "assistant", "system"})
DELIVERY_STATE_RANK: dict[str, int] = {
    "failed": 0,
    "sending": 1,
    "sent": 2,
    "streaming": 3,
    "delivered": 4,
    "recalled": 5,
}
DELIVERY_STATES: frozenset[str] = frozenset(DELIVERY_STATE_RANK.keys())

_SENDER_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9:._@-]{0,63}$")
_SEGMENT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._@-]{0,127}$")
_ALLOWED_INBOUND_KEYS: frozenset[str] = frozenset(
    {"schemaVersion", "clientMsgId", "replyToMsgId", "blocks", "cardAction", "meta"}
)
_ALLOWED_ENVELOPE_KEYS: frozenset[str] = frozenset(
    {
        "schemaVersion",
        "msgId",
        "clientMsgId",
        "conversationId",
        "seq",
        "epoch",
        "senderId",
        "senderRole",
        "deliveryState",
        "blocks",
        "replyToMsgId",
        "updatedSeq",
        "revision",
        "meta",
    }
)

_PII_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("cn_mobile", re.compile(r"(?<!\d)1[3-9]\d{9}(?!\d)")),
    (
        "cn_resident_id",
        re.compile(
            r"(?<!\d)[1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx](?!\d)"
        ),
    ),
    (
        "api_key",
        re.compile(
            r"\b(?:sk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{16,}"
            r"|LTAI[A-Za-z0-9]{12,24}|(?:AKIA|ASIA)[0-9A-Z]{16}"
            r"|AKID[A-Za-z0-9]{16,40}|(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,})\b"
        ),
    ),
    (
        "bearer_or_jwt_or_pem",
        re.compile(
            r"(?:(?i:\bBearer\s+[A-Za-z0-9._~+/=-]{16,}\b)"
            r"|-----BEGIN\s+(?:[A-Z0-9 ]+\s+)?PRIVATE KEY-----"
            r"|\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b)"
        ),
    ),
)


def _decode_multi(raw: str, rounds: int = 3) -> str:
    cur = raw
    for _ in range(rounds):
        nxt = unquote(cur)
        if nxt == cur:
            break
        cur = nxt
    return cur


def contains_pii_or_secret(text: str | None) -> bool:
    """Return True if text matches built-in PII or secret patterns."""
    if not text:
        return False
    s = str(text)
    return any(pat.search(s) for _, pat in _PII_SECRET_PATTERNS)


def is_safe_segment(raw: Any) -> bool:
    """Validate a single conversation/path segment without colons, traversal, or vault."""
    if not isinstance(raw, str) or not raw or raw != raw.strip():
        return False
    if ":" in raw or any(ord(ch) < 32 or ord(ch) == 127 or ch.isspace() for ch in raw):
        return False
    dec = _decode_multi(raw)
    for cand in (raw, dec):
        low = cand.lower()
        if "\x00" in cand or ".." in cand or "/" in cand or "\\" in cand or ":" in cand or "vault" in low:
            return False
    return bool(_SEGMENT_RE.fullmatch(raw))


def parse_conversation_id(conversation_id: Any) -> tuple[str, tuple[str, ...]]:
    """Parse and validate strict 3-template conversationId."""
    if not isinstance(conversation_id, str) or not conversation_id or len(conversation_id) > 128:
        raise ProtocolValidationError("Invalid conversationId length or type", code="invalid_conversation_id")
    if conversation_id != conversation_id.strip():
        raise ProtocolValidationError("Whitespace forbidden in conversationId", code="invalid_conversation_id")
    parts = conversation_id.split(":")
    prefix = parts[0]
    if prefix in ("dm", "grp"):
        if len(parts) != 2 or not is_safe_segment(parts[1]):
            raise ProtocolValidationError(f"Invalid {prefix} conversationId", code="invalid_conversation_id")
        return prefix, (parts[1],)
    if prefix == "cloud":
        if len(parts) != 4 or not all(is_safe_segment(seg) for seg in parts[1:]):
            raise ProtocolValidationError("Invalid cloud conversationId", code="invalid_conversation_id")
        return "cloud", (parts[1], parts[2], parts[3])
    raise ProtocolValidationError("Unsupported conversationId template", code="invalid_conversation_id")


def validate_conversation_id(
    conversation_id: Any,
    *,
    allowed_prefixes: Sequence[str] = ("dm", "grp", "cloud"),
) -> str:
    prefix, _ = parse_conversation_id(conversation_id)
    if prefix not in allowed_prefixes:
        raise ProtocolValidationError(
            f"conversationId prefix {prefix!r} is forbidden on this endpoint",
            code="forbidden_conversation_prefix",
            http_status=403,
        )
    return str(conversation_id)


def validate_client_msg_id(raw: Any) -> str:
    return validate_msg_id(raw, field_name="clientMsgId")


def validate_sender_id(raw: Any) -> str:
    if not isinstance(raw, str) or not _SENDER_ID_RE.fullmatch(raw):
        raise ProtocolValidationError("Invalid senderId", code="invalid_request")
    return raw


def derive_reply_client_msg_id(user_client_msg_id: str) -> str:
    """Derive independent assistant clientMsgId without reusing user clientMsgId."""
    clean = validate_client_msg_id(user_client_msg_id)
    candidate = f"reply:{clean}"
    if len(candidate) <= 96:
        return candidate
    digest = hashlib.sha256(clean.encode("utf-8")).hexdigest()[:16]
    return f"reply:{digest}"


def derive_step_reply_client_msg_id(user_client_msg_id: str, step_tag: int | str) -> str:
    """Derive deterministic idempotent assistant clientMsgId for incremental step or residual tail."""
    clean = validate_client_msg_id(user_client_msg_id)
    if isinstance(step_tag, int) and not isinstance(step_tag, bool):
        suffix = f"s{step_tag}" if step_tag >= 0 else f"sx{abs(step_tag)}"
    else:
        raw_tag = (
            "".join(ch for ch in str(step_tag).strip().lower() if ch.isalnum() or ch in ("_", "-"))[:16]
            or "final"
        )
        suffix = raw_tag
    candidate = f"reply:{clean}:{suffix}"
    if len(candidate) <= 96:
        return candidate
    digest = hashlib.sha256(clean.encode("utf-8")).hexdigest()[:16]
    return f"reply:{digest}:{suffix}"[:96]


def _validate_meta(raw: Any) -> dict[str, Any]:
    if raw is None:
        return {}
    if not isinstance(raw, Mapping):
        raise ProtocolValidationError("meta must be an object")
    if len(raw) > MAX_META_KEYS:
        raise ProtocolValidationError(f"meta exceeds maximum {MAX_META_KEYS} keys")
    for key in raw.keys():
        if str(key).strip().lower() in ("buildidentity", "build_identity"):
            raise ProtocolValidationError("meta forbids duplicating BuildIdentity")
    meta = dict(raw)
    encoded = json.dumps(meta, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if len(encoded) > MAX_META_BYTES:
        raise ProtocolValidationError(f"meta exceeds {MAX_META_BYTES} bytes", http_status=413)
    return meta


def validate_inbound_message_request(raw: Any) -> dict[str, Any]:
    """Validate POST .../messages request enforcing inbound 4-block whitelist & pure cardAction."""
    if not isinstance(raw, Mapping):
        raise ProtocolValidationError("Request body must be an object")
    forged = set(raw.keys()) - _ALLOWED_INBOUND_KEYS
    if forged:
        raise ProtocolValidationError(
            f"Forbidden inbound fields: {sorted(forged)}",
            code="invalid_request",
            http_status=400,
        )
    sv = raw.get("schemaVersion", SCHEMA_VERSION)
    if not is_strict_int(sv) or sv != SCHEMA_VERSION:
        raise ProtocolValidationError("Unsupported schemaVersion")
    cmid = validate_client_msg_id(raw.get("clientMsgId"))
    reply_to_raw = raw.get("replyToMsgId")
    reply_to_msg_id = (
        validate_msg_id(reply_to_raw, field_name="replyToMsgId")
        if reply_to_raw is not None
        else None
    )
    card_action_raw = raw.get("cardAction")
    card_action = validate_card_action(card_action_raw) if card_action_raw is not None else None
    raw_blocks = raw.get("blocks")
    if not isinstance(raw_blocks, Sequence) or isinstance(raw_blocks, (str, bytes)):
        raise ProtocolValidationError("blocks must be an array")
    if len(raw_blocks) > MAX_BLOCKS_PER_MESSAGE:
        raise ProtocolValidationError(f"blocks exceeds maximum {MAX_BLOCKS_PER_MESSAGE}")
    if len(raw_blocks) == 0:
        if card_action is None:
            raise ProtocolValidationError("blocks must be non-empty unless cardAction is provided")
        summary = f"[操作] {card_action['label']}"
        blocks = [
            normalize_block(
                {"type": "markdown_text", "fallbackText": summary, "payload": {"text": summary, "format": "plain"}},
                inbound=True,
            )
        ]
    else:
        blocks = [normalize_block(b, inbound=True) for b in raw_blocks]
    meta = _validate_meta(raw.get("meta"))
    out: dict[str, Any] = {
        "schemaVersion": SCHEMA_VERSION,
        "clientMsgId": cmid,
        "blocks": blocks,
        "meta": meta,
    }
    if reply_to_msg_id is not None:
        out["replyToMsgId"] = reply_to_msg_id
    if card_action is not None:
        out["cardAction"] = card_action
    return out


def validate_and_normalize_envelope(raw: Any) -> dict[str, Any]:
    """Validate and normalize a persisted/outbound MessageEnvelope v1."""
    if not isinstance(raw, Mapping):
        raise ProtocolValidationError("Envelope must be an object")
    extra_keys = set(raw.keys()) - _ALLOWED_ENVELOPE_KEYS
    if extra_keys:
        raise ProtocolValidationError(f"Undeclared envelope keys: {sorted(extra_keys)}")
    if not is_strict_int(raw.get("schemaVersion")) or raw["schemaVersion"] != SCHEMA_VERSION:
        raise ProtocolValidationError("schemaVersion must equal 1")
    msg_id = validate_msg_id(raw.get("msgId"), field_name="msgId")
    client_msg_id = validate_client_msg_id(raw.get("clientMsgId"))
    conv_id = validate_conversation_id(raw.get("conversationId"))
    seq, epoch = raw.get("seq"), raw.get("epoch")
    if not is_strict_int(seq) or seq < 1:
        raise ProtocolValidationError("seq must be integer >= 1")
    if not is_strict_int(epoch) or epoch < 1:
        raise ProtocolValidationError("epoch must be integer >= 1")
    sender_id = validate_sender_id(raw.get("senderId"))
    sender_role = str(raw.get("senderRole") or "")
    if sender_role not in SENDER_ROLES:
        raise ProtocolValidationError("Invalid senderRole")
    delivery_state = str(raw.get("deliveryState") or "")
    if delivery_state not in DELIVERY_STATES:
        raise ProtocolValidationError("Invalid deliveryState")
    raw_blocks = raw.get("blocks")
    if not isinstance(raw_blocks, Sequence) or isinstance(raw_blocks, (str, bytes)):
        raise ProtocolValidationError("blocks must be an array")
    if not (1 <= len(raw_blocks) <= MAX_BLOCKS_PER_MESSAGE):
        raise ProtocolValidationError(f"blocks length must be 1..{MAX_BLOCKS_PER_MESSAGE}")
    blocks = [normalize_block(b, inbound=False) for b in raw_blocks]

    out: dict[str, Any] = {
        "schemaVersion": SCHEMA_VERSION,
        "msgId": msg_id,
        "clientMsgId": client_msg_id,
        "conversationId": conv_id,
        "seq": seq,
        "epoch": epoch,
        "senderId": sender_id,
        "senderRole": sender_role,
        "deliveryState": delivery_state,
        "blocks": blocks,
    }
    if "replyToMsgId" in raw and raw["replyToMsgId"] is not None:
        out["replyToMsgId"] = validate_msg_id(raw["replyToMsgId"], field_name="replyToMsgId")
    if "updatedSeq" in raw and raw["updatedSeq"] is not None:
        up = raw["updatedSeq"]
        if not is_strict_int(up) or up < seq:
            raise ProtocolValidationError("updatedSeq must be integer >= seq")
        out["updatedSeq"] = up
    rev = raw.get("revision", 1)
    if not is_strict_int(rev) or rev < 1:
        raise ProtocolValidationError("revision must be integer >= 1")
    out["revision"] = rev
    meta = _validate_meta(raw.get("meta"))
    if meta:
        out["meta"] = meta
    if sender_role == "assistant" and meta.get("replyToClientMsgId") == client_msg_id:
        raise ProtocolValidationError("Assistant reply must not reuse user clientMsgId")
    if delivery_state == "recalled":
        if (
            len(blocks) != 1
            or blocks[0]["blockId"] != "blk_recalled"
            or blocks[0]["type"] != "markdown_text"
            or blocks[0]["fallbackText"] != RECALLED_PLACEHOLDER_TEXT
            or blocks[0]["payload"].get("text") != RECALLED_PLACEHOLDER_TEXT
            or blocks[0]["payload"].get("format") != "plain"
        ):
            raise ProtocolValidationError(
                "Recalled envelope must contain only the canonical recalled placeholder block"
            )

    encoded = json.dumps(out, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if len(encoded) > MAX_ENVELOPE_BYTES:
        raise ProtocolValidationError(
            "Envelope exceeds 64 KiB budget",
            code="payload_too_large",
            http_status=413,
        )
    return out


def compute_request_sha256(payload: Any) -> str:
    canonical = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def effective_seq_of(envelope: Mapping[str, Any]) -> int:
    seq = int(envelope.get("seq") or 0)
    updated = envelope.get("updatedSeq")
    return max(seq, int(updated)) if updated is not None else seq


def next_monotonic_epoch_ms(prev_max_epoch_ms: int, wall_now_ms: int) -> int:
    """Compute strictly monotonic positive epoch ms inside write lock."""
    return max(1, int(wall_now_ms), int(prev_max_epoch_ms) + 1)


def build_sync_response(
    *,
    conversation_id: str,
    items: Sequence[Mapping[str, Any]],
    after_seq: int,
    latest_seq: int,
    has_more: bool,
    server_epoch_ms: int,
) -> dict[str, Any]:
    """Assemble /sync response enforcing cursorReset & syncCursor dual formula."""
    validate_conversation_id(conversation_id)
    cursor_reset = after_seq > latest_seq
    item_list = [dict(it) for it in items]
    if cursor_reset and latest_seq == 0:
        item_list = []
        has_more = False
        sync_cursor = "0"
    elif not item_list:
        has_more = False
        sync_cursor = str(latest_seq)
    elif has_more:
        sync_cursor = str(effective_seq_of(item_list[-1]))
    else:
        sync_cursor = str(latest_seq)
    return {
        "ok": True,
        "schemaVersion": SCHEMA_VERSION,
        "conversationId": conversation_id,
        "items": item_list,
        "latestSeq": int(latest_seq),
        "hasMore": bool(has_more),
        "syncCursor": sync_cursor,
        "cursorReset": bool(cursor_reset),
        "serverEpoch": int(server_epoch_ms),
    }


def build_history_response(
    *,
    conversation_id: str,
    items: Sequence[Mapping[str, Any]],
    latest_seq: int,
    has_more: bool,
    server_epoch_ms: int,
) -> dict[str, Any]:
    """Assemble /history response."""
    validate_conversation_id(conversation_id)
    item_list = [dict(it) for it in items]
    next_before = int(item_list[0]["seq"]) if (has_more and item_list) else None
    return {
        "ok": True,
        "schemaVersion": SCHEMA_VERSION,
        "conversationId": conversation_id,
        "items": item_list,
        "latestSeq": int(latest_seq),
        "hasMore": bool(has_more),
        "nextBeforeSeq": next_before,
        "syncCursor": str(int(latest_seq)),
        "serverEpoch": int(server_epoch_ms),
    }


def _version_tuple(msg: Mapping[str, Any]) -> tuple[int, int, int]:
    eff = effective_seq_of(msg)
    rev = int(msg.get("revision") or 1)
    rank = DELIVERY_STATE_RANK.get(str(msg.get("deliveryState") or ""), -1)
    return (eff, rev, rank)


def _refresh_signed_urls_in_place(local_msg: dict[str, Any], incoming_msg: Mapping[str, Any]) -> dict[str, Any]:
    merged = copy.deepcopy(local_msg)
    in_by_block = {
        str(b.get("blockId") or ""): b
        for b in (incoming_msg.get("blocks") or [])
        if isinstance(b, Mapping) and b.get("blockId")
    }
    for blk in merged.get("blocks") or []:
        if not isinstance(blk, dict):
            continue
        refresh_keys = REFRESHABLE_SIGNED_URL_FIELDS.get(str(blk.get("type") or ""))
        if not refresh_keys:
            continue
        in_blk = in_by_block.get(str(blk.get("blockId") or ""))
        if not in_blk or not isinstance(in_blk.get("payload"), Mapping) or not isinstance(blk.get("payload"), dict):
            continue
        for key in refresh_keys:
            new_val = in_blk["payload"].get(key)
            if isinstance(new_val, str) and new_val.strip():
                blk["payload"][key] = new_val
    return merged


def merge_messages(
    local_state: Mapping[str, Any],
    incoming_batch: Sequence[Mapping[str, Any]],
    *,
    cursor_reset: bool = False,
    sync_cursor: str | int | None = None,
) -> dict[str, Any]:
    """Deterministic 5-step client merge algorithm."""
    watermark = int(local_state.get("watermark") or 0)
    by_msg_id: dict[str, dict[str, Any]] = {
        str(k): copy.deepcopy(dict(v)) for k, v in (local_state.get("byMsgId") or {}).items()
    }
    pending: dict[str, dict[str, Any]] = {
        str(k): copy.deepcopy(dict(v)) for k, v in (local_state.get("pendingByClientMsgId") or {}).items()
    }

    if cursor_reset:
        pending = {
            cid: msg
            for cid, msg in pending.items()
            if str(msg.get("deliveryState") or "") in ("sending", "failed")
        }
        by_msg_id = {}
        watermark = int(sync_cursor) if sync_cursor is not None else 0

    for raw_in in incoming_batch:
        incoming = copy.deepcopy(dict(raw_in))
        msg_id = str(incoming.get("msgId") or "").strip()
        cmid = str(incoming.get("clientMsgId") or "").strip()
        if str(incoming.get("senderRole") or "") == "user" and cmid and cmid in pending:
            pending.pop(cmid, None)
        if not msg_id:
            if cmid:
                pending[cmid] = incoming
            continue
        existing = by_msg_id.get(msg_id)
        if existing is None:
            by_msg_id[msg_id] = incoming
        else:
            in_ver, loc_ver = _version_tuple(incoming), _version_tuple(existing)
            if in_ver > loc_ver:
                by_msg_id[msg_id] = incoming
            elif in_ver == loc_ver:
                by_msg_id[msg_id] = _refresh_signed_urls_in_place(existing, incoming)

    combined = list(by_msg_id.values()) + list(pending.values())
    combined.sort(
        key=lambda m: (
            0 if int(m.get("seq") or 0) > 0 else 1,
            int(m.get("seq") or 0),
            int(m.get("epoch") or 0),
            str(m.get("msgId") or m.get("clientMsgId") or ""),
        )
    )

    if sync_cursor is not None:
        cur_int = int(sync_cursor)
        watermark = cur_int if cursor_reset else max(watermark, cur_int)

    return {
        "watermark": watermark,
        "byMsgId": by_msg_id,
        "pendingByClientMsgId": pending,
        "ordered": combined,
    }


def validate_sync_hint(raw: Any) -> dict[str, Any]:
    """Validate 0-PII sync_hint frame (<= 256B, zero body)."""
    if not isinstance(raw, Mapping):
        raise ProtocolValidationError("sync_hint must be an object")
    if set(raw.keys()) != {"type", "conversationId", "latestSeq", "serverEpoch"}:
        raise ProtocolValidationError(
            "sync_hint must contain only type, conversationId, latestSeq, serverEpoch"
        )
    if raw.get("type") != "sync_hint":
        raise ProtocolValidationError("sync_hint.type must equal 'sync_hint'")
    conv_id = validate_conversation_id(raw.get("conversationId"))
    if contains_pii_or_secret(conv_id):
        raise ProtocolValidationError("sync_hint must contain zero PII or secrets")
    latest_seq, server_epoch = raw.get("latestSeq"), raw.get("serverEpoch")
    if not is_strict_int(latest_seq) or latest_seq < 0:
        raise ProtocolValidationError("sync_hint.latestSeq must be integer >= 0")
    if not is_strict_int(server_epoch) or server_epoch < 1:
        raise ProtocolValidationError("sync_hint.serverEpoch must be integer >= 1")
    out = {
        "type": "sync_hint",
        "conversationId": conv_id,
        "latestSeq": latest_seq,
        "serverEpoch": server_epoch,
    }
    if len(json.dumps(out, ensure_ascii=False, separators=(",", ":")).encode("utf-8")) > MAX_SYNC_HINT_BYTES:
        raise ProtocolValidationError(
            "sync_hint exceeds 256 bytes budget",
            code="payload_too_large",
            http_status=413,
        )
    return out


def check_protocol_version_header(
    header_value: str | None,
    *,
    track: str = "v1",
    is_high_risk_write: bool = False,
) -> str:
    """Validate X-Akong-Protocol-Version header (Track A v1={'2'}, Track B legacy={'1','2'})."""
    clean = str(header_value or "").strip()
    if track == "v1":
        if not clean:
            if is_high_risk_write:
                raise ProtocolValidationError(
                    "X-Akong-Protocol-Version: 2 is required for high-risk writes",
                    code="protocol_version_unsupported",
                    http_status=426,
                )
            return PROTOCOL_VERSION_V2
        if clean not in TRACK_A_VERSIONS:
            raise ProtocolValidationError(
                f"Unsupported X-Akong-Protocol-Version: {clean!r}",
                code="protocol_version_unsupported",
                http_status=426,
            )
        return clean

    if track == "legacy":
        if not clean:
            if is_high_risk_write:
                raise ProtocolValidationError(
                    "Explicit X-Akong-Protocol-Version required for high-risk writes",
                    code="protocol_version_unsupported",
                    http_status=426,
                )
            return "1"
        if clean not in TRACK_B_VERSIONS:
            raise ProtocolValidationError(
                f"Unsupported X-Akong-Protocol-Version: {clean!r}",
                code="protocol_version_unsupported",
                http_status=426,
            )
        return clean

    raise ProtocolValidationError(f"Unknown protocol track: {track!r}")


__all__ = [
    "DEFAULT_MODULE_BY_BLOCK_TYPE",
    "DEFAULT_SYNC_LIMIT",
    "DEFAULT_UNKNOWN_BLOCK_FALLBACK",
    "DELIVERY_STATES",
    "DELIVERY_STATE_RANK",
    "INBOUND_ALLOWED_BLOCK_TYPES",
    "MAX_BLOCKS_PER_MESSAGE",
    "MAX_ENVELOPE_BYTES",
    "MAX_FALLBACK_TEXT_CHARS",
    "MAX_FORM_OPTIONS",
    "MAX_FORM_QUESTIONS",
    "MAX_JSON_BODY_BYTES",
    "MAX_MARKDOWN_TEXT_BYTES",
    "MAX_META_BYTES",
    "MAX_META_KEYS",
    "MAX_QUOTED_SNIPPET_CHARS",
    "MAX_SYNC_HINT_BYTES",
    "MAX_SYNC_LIMIT",
    "MAX_SYNC_PAGE_BYTES",
    "PROTOCOL_VERSION_V2",
    "RECALLED_PLACEHOLDER_TEXT",
    "REFRESHABLE_SIGNED_URL_FIELDS",
    "SCHEMA_VERSION",
    "SENDER_ROLES",
    "STANDARD_BLOCK_TYPES",
    "STANDARD_BLOCK_TYPE_SET",
    "SYSTEM_MINIAPP_ALLOWED_ROUTES",
    "SYSTEM_MINIAPP_ID",
    "VALID_BLOCK_STATUSES",
    "ProtocolValidationError",
    "build_history_response",
    "build_recalled_placeholder_block",
    "build_sync_response",
    "check_protocol_version_header",
    "compute_request_sha256",
    "contains_pii_or_secret",
    "decode_blocks_lenient",
    "derive_reply_client_msg_id",
    "derive_step_reply_client_msg_id",
    "effective_seq_of",
    "is_finite_number",
    "is_safe_segment",
    "is_strict_int",
    "merge_messages",
    "next_monotonic_epoch_ms",
    "normalize_block",
    "parse_conversation_id",
    "synthesize_fallback_text",
    "validate_aigc_badge",
    "validate_and_normalize_envelope",
    "validate_card_action",
    "validate_client_msg_id",
    "validate_conversation_id",
    "validate_form_answer",
    "validate_form_question",
    "validate_inbound_message_request",
    "validate_msg_id",
    "validate_sender_id",
    "validate_sync_hint",
]

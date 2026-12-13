"""Document card protocol v1 constants and payload validator (TD-294)."""
from __future__ import annotations

import re
from typing import Any, Callable

MAX_DOCUMENT_BYTES: int = 2 * 1024 * 1024
MAX_DOCUMENT_TITLE_CHARS: int = 120
MAX_DOCUMENT_SUBTITLE_CHARS: int = 200
MAX_DOCUMENT_VERSION_CHARS: int = 32
MAX_DOCUMENT_BADGE_CHARS: int = 32
DOCUMENT_TYPES: frozenset[str] = frozenset(
    {"report", "spec", "research", "test_plan", "adr", "minutes", "note"}
)
DOC_ID_RE: re.Pattern[str] = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
DOCUMENT_CARD_ID_RE: re.Pattern[str] = re.compile(r"^[A-Za-z0-9][A-Za-z0-9:._-]{0,63}$")
DOCUMENT_CONTENT_HASH_RE: re.Pattern[str] = re.compile(r"^sha256:[0-9a-f]{64}$")
DOCUMENT_UPDATED_AT_RE: re.Pattern[str] = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z$"
)
DOCUMENT_ALLOWED_PAYLOAD_KEYS: frozenset[str] = frozenset(
    {
        "cardId",
        "docId",
        "title",
        "url",
        "subtitle",
        "docType",
        "version",
        "badge",
        "contentHash",
        "sizeBytes",
        "updatedAt",
        "readOnly",
    }
)
MINIAPP_FORBIDDEN_MD_TYPES: frozenset[str] = frozenset({"markdown", "md", "text/markdown"})


def has_ascii_ctrl(text: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in text)


def validate_document_card_payload(
    data: dict[str, Any],
    *,
    error_cls: type[Exception],
    is_strict_int_fn: Callable[[Any], bool],
    require_bool_fn: Callable[[Any, str], bool],
) -> dict[str, Any]:
    extra = set(data.keys()) - DOCUMENT_ALLOWED_PAYLOAD_KEYS
    if extra:
        raise error_cls(f"document_card forbids undeclared payload keys: {sorted(extra)}")
    card_id, doc_id, raw_title, raw_url = (
        data.get("cardId"),
        data.get("docId"),
        data.get("title"),
        data.get("url"),
    )
    if not isinstance(card_id, str) or not DOCUMENT_CARD_ID_RE.fullmatch(card_id):
        raise error_cls("document_card requires valid cardId")
    if not isinstance(doc_id, str) or ".." in doc_id or not DOC_ID_RE.fullmatch(doc_id):
        raise error_cls("document_card requires valid docId")
    if (
        not isinstance(raw_title, str)
        or has_ascii_ctrl(raw_title)
        or not (1 <= len(raw_title.strip()) <= MAX_DOCUMENT_TITLE_CHARS)
    ):
        raise error_cls("document_card requires valid title")
    if not isinstance(raw_url, str) or raw_url != f"/api/v1/documents/{doc_id}":
        raise error_cls("document_card.url must equal /api/v1/documents/<docId>")
    doc_type = "report" if ("docType" not in data or data["docType"] is None) else data["docType"]
    if not isinstance(doc_type, str) or doc_type not in DOCUMENT_TYPES:
        raise error_cls("document_card invalid docType")
    read_only = (
        True
        if ("readOnly" not in data or data["readOnly"] is None)
        else require_bool_fn(data["readOnly"], "document_card.readOnly")
    )
    out: dict[str, Any] = {
        "cardId": card_id,
        "docId": doc_id,
        "title": raw_title.strip(),
        "docType": doc_type,
        "url": raw_url,
        "readOnly": read_only,
    }
    if "subtitle" in data and data["subtitle"] is not None:
        sub = data["subtitle"]
        if not isinstance(sub, str) or has_ascii_ctrl(sub) or len(sub) > MAX_DOCUMENT_SUBTITLE_CHARS:
            raise error_cls("document_card invalid subtitle")
        out["subtitle"] = sub
    for fname, cap in (("version", MAX_DOCUMENT_VERSION_CHARS), ("badge", MAX_DOCUMENT_BADGE_CHARS)):
        if fname in data and data[fname] is not None:
            val = data[fname]
            if (
                not isinstance(val, str)
                or has_ascii_ctrl(val)
                or not (1 <= len(val.strip()) <= cap)
                or len(val) > cap
            ):
                raise error_cls(f"document_card invalid {fname}")
            out[fname] = val.strip()
    if "contentHash" in data and data["contentHash"] is not None:
        ch = data["contentHash"]
        if not isinstance(ch, str) or not DOCUMENT_CONTENT_HASH_RE.fullmatch(ch):
            raise error_cls("document_card invalid contentHash")
        out["contentHash"] = ch
    if "sizeBytes" in data and data["sizeBytes"] is not None:
        sb = data["sizeBytes"]
        if not is_strict_int_fn(sb) or not (0 <= sb <= MAX_DOCUMENT_BYTES):
            raise error_cls("document_card invalid sizeBytes")
        out["sizeBytes"] = sb
    if "updatedAt" in data and data["updatedAt"] is not None:
        ua = data["updatedAt"]
        if not isinstance(ua, str) or not DOCUMENT_UPDATED_AT_RE.fullmatch(ua):
            raise error_cls("document_card invalid updatedAt")
        out["updatedAt"] = ua
    return out

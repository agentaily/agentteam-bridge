"""Block-level schemas, inline substructure validators, and lenient decoder (TD-075 v1).

Pure Python 3.11+ stdlib only, zero external imports, 100% isomorphic with the
message-protocol v1 contract.
"""
from __future__ import annotations

import math
import re
from typing import Any, Callable, Mapping, Sequence
from urllib.parse import unquote
import uuid

from ._protocol_document import (
    DOC_ID_RE,
    DOCUMENT_CARD_ID_RE,
    DOCUMENT_CONTENT_HASH_RE,
    DOCUMENT_TYPES,
    DOCUMENT_UPDATED_AT_RE,
    MAX_DOCUMENT_BADGE_CHARS,
    MAX_DOCUMENT_BYTES,
    MAX_DOCUMENT_SUBTITLE_CHARS,
    MAX_DOCUMENT_TITLE_CHARS,
    MAX_DOCUMENT_VERSION_CHARS,
    MINIAPP_FORBIDDEN_MD_TYPES,
    validate_document_card_payload,
)
from ._protocol_media import (
    API_MEDIA_ROUTE_RE as _API_MEDIA_ROUTE_RE,
    AUDIO_BLOCK_MIME_ALLOWLIST,
    DANGEROUS_SCHEME_RE as _DANGEROUS_SCHEME_RE,
    VOICE_STATES as _VOICE_STATES,
    validate_audio_payload,
    validate_media_payload,
    validate_safe_media_ref_or_url,
    validate_voice_payload,
)

MAX_MARKDOWN_TEXT_BYTES: int = 32 * 1024
MAX_FALLBACK_TEXT_CHARS: int = 500
MAX_FORM_QUESTIONS: int = 8
MAX_FORM_OPTIONS: int = 8
MAX_QUOTED_SNIPPET_CHARS: int = 240
MAX_BLOCK_ID_LEN: int = 96
MAX_BLOCK_TYPE_LEN: int = 64
MAX_MODULE_ID_LEN: int = 64

DEFAULT_UNKNOWN_BLOCK_FALLBACK: str = "当前版本暂不支持此内容，请更新后查看"
RECALLED_PLACEHOLDER_TEXT: str = "此消息已撤回"
SYSTEM_MINIAPP_ID: str = "system"
SYSTEM_MINIAPP_ALLOWED_ROUTES: frozenset[str] = frozenset({"pair_scanner", "account_settings"})

VALID_BLOCK_STATUSES: frozenset[str] = frozenset(
    {"pending", "submitted", "approved", "rejected", "blocked", "expired", "ready"}
)
STANDARD_BLOCK_TYPES: tuple[str, ...] = (
    "markdown_text",
    "media",
    "voice",
    "audio",
    "form_card",
    "order_card",
    "miniapp_card",
    "chart",
    "fact_card",
    "quoted_ref",
    "attached_skill",
    "ephemeral_secret_card",
    "document_card",
)
STANDARD_BLOCK_TYPE_SET: frozenset[str] = frozenset(STANDARD_BLOCK_TYPES)
INBOUND_ALLOWED_BLOCK_TYPES: frozenset[str] = frozenset(
    {"markdown_text", "media", "quoted_ref", "attached_skill"}
)
ALLOWED_INBOUND_BLOCK_KEYS: frozenset[str] = frozenset(
    {"blockId", "type", "moduleId", "revision", "status", "fallbackText", "payload"}
)
DEFAULT_MODULE_BY_BLOCK_TYPE: dict[str, str] = {
    "markdown_text": "core",
    "media": "media",
    "voice": "voice",
    "audio": "media",
    "form_card": "form-card",
    "order_card": "commerce",
    "miniapp_card": "miniapp",
    "chart": "chart",
    "fact_card": "core",
    "quoted_ref": "core",
    "attached_skill": "skills",
    "ephemeral_secret_card": "ephemeral",
    "document_card": "documents",
}
REFRESHABLE_SIGNED_URL_FIELDS: dict[str, tuple[str, ...]] = {
    "media": ("url", "posterUrl"),
    "quoted_ref": ("mediaUrl",),
    "voice": ("audioUrl", "firstChunkUrl", "timingsUrl"),
    "audio": ("url",),
    "fact_card": ("imageUrl",),
}

_MSG_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9:._-]{0,95}$")
_COMMAND_RE = re.compile(r"^/[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_EPHEMERAL_ID_RE = re.compile(r"^eph_[0-9a-f]{24}$")
_EPHEMERAL_NONCE_RE = re.compile(r"^[0-9a-f]{32}$")
_SAFE_EPHEMERAL_KEY_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,95}$")
_SAFE_AAD_SEGMENT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")
_MIME_HINT_RE = re.compile(r"^[a-z0-9][a-z0-9.+-]{0,63}/[a-z0-9][a-z0-9.+-]{0,63}$")
_EPHEMERAL_ALLOWED_PAYLOAD_KEYS: frozenset[str] = frozenset(
    {
        "cardId",
        "title",
        "ephemeralId",
        "deviceKeyId",
        "ephemeralNonceId",
        "aadContext",
        "mimeTypeHint",
        "expiresAtMs",
        "securityLabel",
    }
)
_HTML_IMG_RE = re.compile(r"<\s*img\b|!\[[^\]]*\]\(", re.IGNORECASE)

_FORM_KINDS: frozenset[str] = frozenset(
    {"single", "multi", "text", "number", "toggle", "slider", "date", "time", "datetime"}
)
_FORM_MODES: frozenset[str] = frozenset({"multi_tab", "choice", "approval", "confirm"})
_ORDER_STATUSES: frozenset[str] = frozenset(
    {"pending_payment", "paid", "cancelled", "refund_pending", "refunded", "refund_manual_required"}
)
_CHART_KINDS: frozenset[str] = frozenset({"line", "bar", "hbar", "donut"})
_FACT_SUBTYPES: frozenset[str] = frozenset({"fact", "booking", "ledger", "memory"})
_ACTION_STYLES: frozenset[str] = frozenset({"primary", "secondary", "danger"})


class ProtocolValidationError(ValueError):
    """Structured fail-closed protocol validation error."""

    def __init__(
        self,
        message: str,
        *,
        code: str = "invalid_request",
        http_status: int = 400,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.http_status = int(http_status)


def is_strict_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def is_finite_number(val: Any) -> bool:
    return isinstance(val, (int, float)) and not isinstance(val, bool) and math.isfinite(val)


def _require_bool(val: Any, field_name: str) -> bool:
    if not isinstance(val, bool):
        raise ProtocolValidationError(f"{field_name} must be boolean")
    return val


def _validate_scalar_value(val: Any, field_name: str) -> str | int | float | bool:
    if isinstance(val, bool) or isinstance(val, str) or is_strict_int(val):
        return val
    if isinstance(val, float):
        if not math.isfinite(val):
            raise ProtocolValidationError(f"{field_name} must be finite")
        return val
    raise ProtocolValidationError(f"Invalid {field_name} type")


def _validate_safe_media_ref_or_url(
    raw: Any,
    field_name: str,
    *,
    require_media_ref: bool = False,
) -> str:
    return validate_safe_media_ref_or_url(
        raw, field_name, error_cls=ProtocolValidationError, require_media_ref=require_media_ref
    )


def validate_msg_id(raw: Any, *, field_name: str = "msgId") -> str:
    if not isinstance(raw, str) or not _MSG_ID_RE.fullmatch(raw):
        raise ProtocolValidationError(f"Invalid {field_name}", code="invalid_request")
    return raw


def synthesize_fallback_text(block_type: str, payload: Mapping[str, Any] | None = None) -> str:
    data = payload if isinstance(payload, Mapping) else {}
    if block_type == "document_card":
        title = str(data.get("title") or "").strip()
        return (f"[文档] {title}" if title else "[文档]")[:MAX_FALLBACK_TEXT_CHARS]
    parts: list[str] = []
    for key in ("title", "label", "summary", "subtitle", "text", "snippet", "caption", "body"):
        val = str(data.get(key) or "").strip()
        if val and val not in parts:
            parts.append(val)
        if len(parts) >= 2:
            break
    if parts:
        return " · ".join(parts)[:MAX_FALLBACK_TEXT_CHARS]
    clean_type = str(block_type or "block").strip() or "block"
    return f"[{clean_type}]"[:MAX_FALLBACK_TEXT_CHARS]


def validate_card_action(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, Mapping):
        raise ProtocolValidationError("CardAction must be an object")
    aid = str(raw.get("id") or "").strip()
    label = str(raw.get("label") or "").strip()
    action = str(raw.get("action") or "").strip()
    if not aid or not label or not action:
        raise ProtocolValidationError("CardAction requires non-empty id, label, action")
    style = str(raw.get("style") or "secondary").strip()
    if style not in _ACTION_STYLES:
        raise ProtocolValidationError(f"Unsupported CardAction style: {style!r}")
    disabled = (
        _require_bool(raw["disabled"], "CardAction.disabled")
        if "disabled" in raw and raw["disabled"] is not None
        else False
    )
    out: dict[str, Any] = {
        "id": aid,
        "label": label,
        "action": action,
        "style": style,
        "disabled": disabled,
    }
    if "subtitle" in raw and raw["subtitle"] is not None:
        out["subtitle"] = str(raw["subtitle"])
    if "payload" in raw and raw["payload"] is not None:
        if not isinstance(raw["payload"], Mapping):
            raise ProtocolValidationError("CardAction.payload must be an object")
        out["payload"] = dict(raw["payload"])
    if "recommended" in raw and raw["recommended"] is not None:
        out["recommended"] = _require_bool(raw["recommended"], "CardAction.recommended")
    return out


def validate_form_question(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, Mapping):
        raise ProtocolValidationError("FormQuestionItem must be an object")
    forbidden_img_keys = {"image", "imageUrl", "imageRef", "media", "mediaUrl", "mediaRef"}
    if any(k in raw for k in forbidden_img_keys):
        raise ProtocolValidationError("FormQuestionItem forbids image fields")
    qid = str(raw.get("id") or "").strip()
    question = str(raw.get("question") or "").strip()
    kind = str(raw.get("kind") or "").strip()
    if not qid or not question or kind not in _FORM_KINDS:
        raise ProtocolValidationError("Invalid FormQuestionItem id/question/kind")
    if _HTML_IMG_RE.search(question):
        raise ProtocolValidationError("FormQuestionItem forbids embedded image tags")
    out: dict[str, Any] = {"id": qid, "question": question, "kind": kind}
    if "header" in raw and raw["header"] is not None:
        hdr = str(raw["header"])
        if _HTML_IMG_RE.search(hdr):
            raise ProtocolValidationError("FormQuestionItem.header forbids embedded images")
        out["header"] = hdr
    if "options" in raw and raw["options"] is not None:
        if not isinstance(raw["options"], Sequence) or isinstance(raw["options"], (str, bytes)):
            raise ProtocolValidationError("FormQuestionItem.options must be an array")
        if len(raw["options"]) > MAX_FORM_OPTIONS:
            raise ProtocolValidationError(f"FormQuestionItem.options exceeds {MAX_FORM_OPTIONS}")
        opts = []
        for opt in raw["options"]:
            if not isinstance(opt, Mapping) or any(k in opt for k in forbidden_img_keys):
                raise ProtocolValidationError("Invalid FormOptionItem")
            oid = str(opt.get("id") or "").strip()
            olabel = str(opt.get("label") or "").strip()
            if not oid or not olabel or _HTML_IMG_RE.search(olabel):
                raise ProtocolValidationError("Invalid FormOptionItem id/label")
            item: dict[str, Any] = {"id": oid, "label": olabel}
            if "subtitle" in opt and opt["subtitle"] is not None:
                sub = str(opt["subtitle"])
                if _HTML_IMG_RE.search(sub):
                    raise ProtocolValidationError("FormOptionItem.subtitle forbids embedded images")
                item["subtitle"] = sub
            if "recommended" in opt and opt["recommended"] is not None:
                item["recommended"] = _require_bool(opt["recommended"], "FormOptionItem.recommended")
            if "disabled" in opt and opt["disabled"] is not None:
                item["disabled"] = _require_bool(opt["disabled"], "FormOptionItem.disabled")
            opts.append(item)
        out["options"] = opts
    min_val, max_val, step_val = raw.get("min"), raw.get("max"), raw.get("step")
    if min_val is not None:
        if not is_finite_number(min_val):
            raise ProtocolValidationError("FormQuestionItem.min must be finite number")
        out["min"] = min_val
    if max_val is not None:
        if not is_finite_number(max_val):
            raise ProtocolValidationError("FormQuestionItem.max must be finite number")
        out["max"] = max_val
    if min_val is not None and max_val is not None and min_val > max_val:
        raise ProtocolValidationError("FormQuestionItem min > max")
    if step_val is not None:
        if not is_finite_number(step_val) or step_val <= 0:
            raise ProtocolValidationError("FormQuestionItem.step must be > 0")
        out["step"] = step_val
    for key in ("isMultiSelect", "allowOther"):
        if key in raw and raw[key] is not None:
            out[key] = _require_bool(raw[key], f"FormQuestionItem.{key}")
    if "placeholder" in raw and raw["placeholder"] is not None:
        ph = str(raw["placeholder"])
        if _HTML_IMG_RE.search(ph):
            raise ProtocolValidationError("FormQuestionItem.placeholder forbids embedded images")
        out["placeholder"] = ph
    if "unit" in raw and raw["unit"] is not None:
        out["unit"] = str(raw["unit"])
    if "defaultValue" in raw and raw["defaultValue"] is not None:
        out["defaultValue"] = _validate_scalar_value(raw["defaultValue"], "FormQuestionItem.defaultValue")
    if "visibleWhen" in raw and raw["visibleWhen"] is not None:
        vw = raw["visibleWhen"]
        if not isinstance(vw, Mapping) or not str(vw.get("questionId") or "").strip():
            raise ProtocolValidationError("Invalid FormQuestionItem.visibleWhen")
        out["visibleWhen"] = dict(vw)
    return out


def validate_form_answer(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, Mapping):
        raise ProtocolValidationError("FormAnswerItem must be an object")
    qid = str(raw.get("questionId") or raw.get("id") or "").strip()
    if not qid:
        raise ProtocolValidationError("FormAnswerItem requires questionId")
    if not any(raw.get(k) is not None for k in ("selectedOptions", "value", "customText")):
        raise ProtocolValidationError("FormAnswerItem requires selectedOptions, value, or customText")
    out: dict[str, Any] = {"questionId": qid}
    if raw.get("question") is not None:
        out["question"] = str(raw["question"])
    if raw.get("kind") is not None:
        out["kind"] = str(raw["kind"])
    if raw.get("selectedOptions") is not None:
        if not isinstance(raw["selectedOptions"], Sequence) or isinstance(raw["selectedOptions"], (str, bytes)):
            raise ProtocolValidationError("selectedOptions must be an array")
        out["selectedOptions"] = [str(x) for x in raw["selectedOptions"]]
    if raw.get("value") is not None:
        out["value"] = _validate_scalar_value(raw["value"], "FormAnswerItem.value")
    if raw.get("customText") is not None:
        out["customText"] = str(raw["customText"])
    return out


def validate_aigc_badge(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, Mapping):
        raise ProtocolValidationError("AigcBadge must be an object")
    is_ai = _require_bool(raw.get("isAiGenerated"), "AigcBadge.isAiGenerated")
    label = str(raw.get("label") or "").strip()
    standard = str(raw.get("standard") or "").strip()
    if not label or standard != "GB-45438-2025":
        raise ProtocolValidationError("AigcBadge requires non-empty label and standard='GB-45438-2025'")
    out: dict[str, Any] = {"isAiGenerated": is_ai, "label": label, "standard": standard}
    if "hasImplicitWatermark" in raw and raw["hasImplicitWatermark"] is not None:
        out["hasImplicitWatermark"] = _require_bool(
            raw["hasImplicitWatermark"], "AigcBadge.hasImplicitWatermark"
        )
    if "provider" in raw and raw["provider"] is not None:
        out["provider"] = str(raw["provider"])
    return out


def _validate_label_values(raw: Any, field_name: str) -> list[dict[str, str]]:
    if not isinstance(raw, Sequence) or isinstance(raw, (str, bytes)):
        raise ProtocolValidationError(f"{field_name} must be an array")
    out = []
    for item in raw:
        if not isinstance(item, Mapping) or not str(item.get("label") or "").strip() or "value" not in item:
            raise ProtocolValidationError(f"Invalid {field_name} entry")
        out.append({"label": str(item["label"]), "value": str(item["value"])})
    return out


def _validate_ephemeral_payload(data: dict[str, Any]) -> dict[str, Any]:
    extra_keys = set(data.keys()) - _EPHEMERAL_ALLOWED_PAYLOAD_KEYS
    if extra_keys:
        raise ProtocolValidationError(
            f"ephemeral_secret_card forbids undeclared payload keys: {sorted(extra_keys)}"
        )
    fields: dict[str, str] = {}
    for fname in ("cardId", "title", "ephemeralId", "deviceKeyId", "ephemeralNonceId"):
        val = data.get(fname)
        if not isinstance(val, str):
            raise ProtocolValidationError(f"ephemeral_secret_card.{fname} must be a string")
        fields[fname] = val.strip()
    if not fields["cardId"] or not _SAFE_EPHEMERAL_KEY_RE.fullmatch(fields["cardId"]):
        raise ProtocolValidationError("ephemeral_secret_card requires valid cardId")
    if not fields["title"] or len(fields["title"]) > 200:
        raise ProtocolValidationError("ephemeral_secret_card requires non-empty title <= 200 chars")
    if not _EPHEMERAL_ID_RE.fullmatch(fields["ephemeralId"]):
        raise ProtocolValidationError("ephemeral_secret_card requires ephemeralId matching eph_<24hex>")
    if not fields["deviceKeyId"] or not _SAFE_EPHEMERAL_KEY_RE.fullmatch(fields["deviceKeyId"]):
        raise ProtocolValidationError("ephemeral_secret_card requires valid deviceKeyId")
    if not _EPHEMERAL_NONCE_RE.fullmatch(fields["ephemeralNonceId"]):
        raise ProtocolValidationError("ephemeral_secret_card requires 32-char lowercase hex nonce")
    aad = data.get("aadContext")
    if not isinstance(aad, Mapping) or set(aad.keys()) != {"tenantId", "agentId"}:
        raise ProtocolValidationError("ephemeral_secret_card.aadContext must contain exact tenantId/agentId")
    raw_t, raw_a = aad.get("tenantId"), aad.get("agentId")
    if not isinstance(raw_t, str) or not isinstance(raw_a, str):
        raise ProtocolValidationError("ephemeral_secret_card.aadContext tenantId and agentId must be strings")
    aad_t, aad_a = raw_t.strip(), raw_a.strip()
    if not _SAFE_AAD_SEGMENT_RE.fullmatch(aad_t) or not _SAFE_AAD_SEGMENT_RE.fullmatch(aad_a):
        raise ProtocolValidationError("ephemeral_secret_card.aadContext invalid tenantId or agentId")
    raw_mime = data.get("mimeTypeHint")
    if not isinstance(raw_mime, str) or not _MIME_HINT_RE.fullmatch(raw_mime.strip().lower()):
        raise ProtocolValidationError("ephemeral_secret_card requires valid mimeTypeHint")
    expires_at_ms = data.get("expiresAtMs")
    if not is_strict_int(expires_at_ms) or expires_at_ms < 1:
        raise ProtocolValidationError("ephemeral_secret_card.expiresAtMs must be integer >= 1")
    out: dict[str, Any] = {
        "cardId": fields["cardId"],
        "title": fields["title"],
        "ephemeralId": fields["ephemeralId"],
        "deviceKeyId": fields["deviceKeyId"],
        "ephemeralNonceId": fields["ephemeralNonceId"],
        "aadContext": {"tenantId": aad_t, "agentId": aad_a},
        "mimeTypeHint": raw_mime.strip().lower(),
        "expiresAtMs": expires_at_ms,
    }
    if "securityLabel" in data and data["securityLabel"] is not None:
        raw_lbl = data["securityLabel"]
        if not isinstance(raw_lbl, str) or not (1 <= len(raw_lbl.strip()) <= 120):
            raise ProtocolValidationError("ephemeral_secret_card.securityLabel must be 1..120 chars")
        out["securityLabel"] = raw_lbl.strip()
    return out


def _validate_standard_payload(block_type: str, payload: Mapping[str, Any]) -> dict[str, Any]:
    data = dict(payload)
    if block_type == "markdown_text":
        text = data.get("text")
        if not isinstance(text, str):
            raise ProtocolValidationError("markdown_text.payload.text must be string")
        if len(text.encode("utf-8")) > MAX_MARKDOWN_TEXT_BYTES:
            raise ProtocolValidationError("markdown_text.payload.text exceeds 32 KiB", http_status=413)
        fmt = str(data.get("format") or "markdown")
        if fmt not in ("markdown", "plain"):
            raise ProtocolValidationError("Invalid markdown_text format")
        out: dict[str, Any] = {"text": text, "format": fmt}
        if "isCompactDivider" in data and data["isCompactDivider"] is not None:
            out["isCompactDivider"] = _require_bool(
                data["isCompactDivider"], "markdown_text.isCompactDivider"
            )
        return out

    if block_type == "media":
        return validate_media_payload(
            data,
            error_cls=ProtocolValidationError,
            is_strict_int_fn=is_strict_int,
            is_finite_number_fn=is_finite_number,
            require_bool_fn=_require_bool,
            validate_aigc_badge_fn=validate_aigc_badge,
        )

    if block_type == "voice":
        return validate_voice_payload(
            data,
            error_cls=ProtocolValidationError,
            is_strict_int_fn=is_strict_int,
            is_finite_number_fn=is_finite_number,
            require_bool_fn=_require_bool,
        )

    if block_type == "audio":
        return validate_audio_payload(
            data,
            error_cls=ProtocolValidationError,
            is_strict_int_fn=is_strict_int,
            is_finite_number_fn=is_finite_number,
        )

    if block_type == "form_card":
        if not str(data.get("cardId") or "").strip() or not str(data.get("title") or "").strip():
            raise ProtocolValidationError("form_card requires cardId and title")
        if str(data.get("formMode") or "") not in _FORM_MODES:
            raise ProtocolValidationError("form_card requires valid formMode")
        if "questions" in data and data["questions"] is not None:
            qs = data["questions"]
            if not isinstance(qs, Sequence) or isinstance(qs, (str, bytes)) or len(qs) > MAX_FORM_QUESTIONS:
                raise ProtocolValidationError(f"form_card.questions must be array <= {MAX_FORM_QUESTIONS}")
            data["questions"] = [validate_form_question(q) for q in qs]
        if "answers" in data and data["answers"] is not None:
            data["answers"] = [validate_form_answer(a) for a in data["answers"]]
        if "actions" in data and data["actions"] is not None:
            data["actions"] = [validate_card_action(a) for a in data["actions"]]
        if "draftSha256" in data and data["draftSha256"] is not None:
            if not _SHA256_HEX_RE.fullmatch(str(data["draftSha256"])):
                raise ProtocolValidationError("form_card.draftSha256 must be 64-char hex")
        return data

    if block_type == "order_card":
        for req in ("cardId", "orderId", "title"):
            if not str(data.get(req) or "").strip():
                raise ProtocolValidationError(f"order_card requires {req}")
        if str(data.get("orderStatus") or "") not in _ORDER_STATUSES:
            raise ProtocolValidationError("order_card invalid orderStatus")
        if not is_strict_int(data.get("amountFen")) or data["amountFen"] < 0:
            raise ProtocolValidationError("order_card.amountFen must be non-negative integer")
        if "requiresConsent" in data and data["requiresConsent"] is not None:
            data["requiresConsent"] = _require_bool(data["requiresConsent"], "order_card.requiresConsent")
        data["fields"] = _validate_label_values(data.get("fields"), "order_card.fields")
        if "actions" in data and data["actions"] is not None:
            data["actions"] = [validate_card_action(a) for a in data["actions"]]
        return data

    if block_type == "miniapp_card":
        if "miniappId" in data:
            raise ProtocolValidationError("miniapp_card forbids top-level miniappId (put inside params.miniappId)")
        for req in ("cardId", "appId", "appName", "route", "title"):
            if not str(data.get(req) or "").strip():
                raise ProtocolValidationError(f"miniapp_card requires {req}")
        if _DANGEROUS_SCHEME_RE.search(str(data["route"])):
            raise ProtocolValidationError("miniapp_card dangerous route scheme blocked", http_status=403)
        params = data.get("params")
        if not isinstance(params, Mapping):
            raise ProtocolValidationError("miniapp_card.params must be an object")
        if "contentType" in params and str(params.get("contentType") or "").strip().lower() in MINIAPP_FORBIDDEN_MD_TYPES:
            raise ProtocolValidationError(
                "miniapp_card forbids markdown contentType (use document_card instead)",
                code="miniapp_markdown_forbidden",
                http_status=400,
            )
        app_id_str = str(data["appId"]).strip()
        route_str = str(data["route"]).strip()
        if app_id_str == SYSTEM_MINIAPP_ID and route_str not in SYSTEM_MINIAPP_ALLOWED_ROUTES:
            raise ProtocolValidationError(
                f"miniapp_card with appId={SYSTEM_MINIAPP_ID!r} forbids route {route_str!r}",
                code="invalid_request",
                http_status=400,
            )
        if app_id_str == "miniapp" and not str(params.get("miniappId") or "").strip():
            raise ProtocolValidationError("miniapp_card with appId='miniapp' requires params.miniappId")
        data["params"] = dict(params)
        return data

    if block_type == "chart":
        if not str(data.get("chartId") or "").strip() or not str(data.get("title") or "").strip():
            raise ProtocolValidationError("chart requires chartId and title")
        if str(data.get("kind") or "") not in _CHART_KINDS:
            raise ProtocolValidationError("chart invalid kind")
        series = data.get("series")
        if not isinstance(series, Sequence) or isinstance(series, (str, bytes)) or not series:
            raise ProtocolValidationError("chart.series must be non-empty array")
        for s in series:
            if not isinstance(s, Mapping) or not str(s.get("id") or "").strip() or not str(s.get("name") or "").strip():
                raise ProtocolValidationError("Invalid chart series")
            pts = s.get("points")
            if not isinstance(pts, Sequence) or isinstance(pts, (str, bytes)) or not pts:
                raise ProtocolValidationError("chart series.points must be non-empty array")
            for p in pts:
                if not isinstance(p, Mapping) or not str(p.get("label") or "").strip() or not is_finite_number(p.get("value")):
                    raise ProtocolValidationError("chart point requires label and finite numeric value")
                if "highlight" in p and p["highlight"] is not None:
                    _require_bool(p["highlight"], "chart.point.highlight")
        if "threshold" in data and data["threshold"] is not None:
            th = data["threshold"]
            if not isinstance(th, Mapping) or not is_finite_number(th.get("value")):
                raise ProtocolValidationError("ChartThreshold requires finite numeric value")
        return data

    if block_type == "fact_card":
        if not str(data.get("cardId") or "").strip() or not str(data.get("title") or "").strip():
            raise ProtocolValidationError("fact_card requires cardId and title")
        if "subtype" in data and data["subtype"] is not None and str(data["subtype"]) not in _FACT_SUBTYPES:
            raise ProtocolValidationError("fact_card invalid subtype")
        if "canSaveImage" in data and data["canSaveImage"] is not None:
            data["canSaveImage"] = _require_bool(data["canSaveImage"], "fact_card.canSaveImage")
        data["fields"] = _validate_label_values(data.get("fields"), "fact_card.fields")
        if "actions" in data and data["actions"] is not None:
            data["actions"] = [validate_card_action(a) for a in data["actions"]]
        return data

    if block_type == "quoted_ref":
        validate_msg_id(data.get("sourceMsgId"), field_name="quoted_ref.sourceMsgId")
        if not str(data.get("senderName") or "").strip():
            raise ProtocolValidationError("quoted_ref requires senderName")
        snippet = data.get("snippet")
        if not isinstance(snippet, str) or len(snippet) > MAX_QUOTED_SNIPPET_CHARS:
            raise ProtocolValidationError(f"quoted_ref.snippet must be string <= {MAX_QUOTED_SNIPPET_CHARS} chars")
        if "mediaRef" in data and data["mediaRef"] is not None:
            data["mediaRef"] = _validate_safe_media_ref_or_url(
                data["mediaRef"], "quoted_ref.mediaRef", require_media_ref=True
            )
        if "mediaUrl" in data and data["mediaUrl"] is not None:
            data["mediaUrl"] = _validate_safe_media_ref_or_url(data["mediaUrl"], "quoted_ref.mediaUrl")
        if "mediaKind" in data and data["mediaKind"] is not None and str(data["mediaKind"]) not in ("image", "video"):
            raise ProtocolValidationError("quoted_ref.mediaKind must be image or video")
        if "mediaIndex" in data and data["mediaIndex"] is not None:
            if not is_strict_int(data["mediaIndex"]) or data["mediaIndex"] < 0:
                raise ProtocolValidationError("quoted_ref.mediaIndex must be integer >= 0")
        return data

    if block_type == "attached_skill":
        if not str(data.get("skillId") or "").strip() or not str(data.get("title") or "").strip():
            raise ProtocolValidationError("attached_skill requires skillId and title")
        if not _COMMAND_RE.fullmatch(str(data.get("command") or "")):
            raise ProtocolValidationError("attached_skill.command must match /<slug>")
        if str(data.get("source") or "") not in ("builtin", "custom"):
            raise ProtocolValidationError("attached_skill.source must be builtin or custom")
        return data

    if block_type == "ephemeral_secret_card":
        return _validate_ephemeral_payload(data)

    if block_type == "document_card":
        return validate_document_card_payload(
            data,
            error_cls=ProtocolValidationError,
            is_strict_int_fn=is_strict_int,
            require_bool_fn=_require_bool,
        )

    return data


def normalize_block(
    raw: Any,
    *,
    inbound: bool = False,
    default_status: str = "ready",
) -> dict[str, Any]:
    """Validate and normalize a single block."""
    if not isinstance(raw, Mapping):
        raise ProtocolValidationError("Block must be an object")
    if inbound:
        extra = set(raw.keys()) - ALLOWED_INBOUND_BLOCK_KEYS
        if extra:
            raise ProtocolValidationError(f"Undeclared inbound block keys: {sorted(extra)}")
    btype = str(raw.get("type") or "").strip()
    if not btype or len(btype) > MAX_BLOCK_TYPE_LEN:
        raise ProtocolValidationError(f"Block type must be 1..{MAX_BLOCK_TYPE_LEN} chars")
    if inbound and btype not in INBOUND_ALLOWED_BLOCK_TYPES:
        status = 400 if btype == "document_card" else (403 if btype in STANDARD_BLOCK_TYPE_SET else 400)
        raise ProtocolValidationError(
            f"Inbound block type {btype!r} is forbidden",
            code="forbidden_inbound_block",
            http_status=status,
        )
    payload = raw.get("payload")
    if not isinstance(payload, Mapping):
        raise ProtocolValidationError(f"Block {btype!r} requires object payload")
    validated_payload = (
        _validate_standard_payload(btype, payload) if btype in STANDARD_BLOCK_TYPE_SET else dict(payload)
    )

    block_id = str(raw.get("blockId") or "").strip() or f"blk_{uuid.uuid4().hex[:10]}"
    if len(block_id) > MAX_BLOCK_ID_LEN:
        raise ProtocolValidationError(f"blockId exceeds {MAX_BLOCK_ID_LEN} chars")
    module_id = str(raw.get("moduleId") or "").strip() or DEFAULT_MODULE_BY_BLOCK_TYPE.get(btype, "core")
    if len(module_id) > MAX_MODULE_ID_LEN:
        raise ProtocolValidationError(f"moduleId exceeds {MAX_MODULE_ID_LEN} chars")
    rev_raw = raw.get("revision", 1)
    if not is_strict_int(rev_raw) or rev_raw < 1:
        raise ProtocolValidationError("Block.revision must be integer >= 1")
    status = str(raw.get("status") or default_status).strip().lower()
    if status not in VALID_BLOCK_STATUSES:
        raise ProtocolValidationError(f"Invalid block status: {status!r}")
    fb = str(raw.get("fallbackText") or "").strip()
    fb = synthesize_fallback_text(btype, validated_payload) if not fb else fb[:MAX_FALLBACK_TEXT_CHARS]
    return {
        "blockId": block_id,
        "type": btype,
        "moduleId": module_id,
        "revision": rev_raw,
        "status": status,
        "fallbackText": fb,
        "payload": validated_payload,
    }


def _emit_unknown_safe(on_unknown: Callable[[dict[str, Any]], None] | None, event: dict[str, Any]) -> None:
    if on_unknown is None:
        return
    try:
        on_unknown(event)
    except Exception:
        pass


def decode_blocks_lenient(
    raw_blocks: Sequence[Any],
    *,
    on_unknown: Callable[[dict[str, Any]], None] | None = None,
) -> list[dict[str, Any]]:
    """Forward-compatible block decoder: never crashes on unknown types or broken payloads."""
    out: list[dict[str, Any]] = []
    for idx, item in enumerate(raw_blocks):
        if not isinstance(item, Mapping):
            bid = f"blk_unknown_{idx}"
            _emit_unknown_safe(on_unknown, {"event": "protocol_unknown_block", "rawType": "non_object", "blockId": bid})
            out.append({"blockId": bid, "rawType": "non_object", "fallbackText": DEFAULT_UNKNOWN_BLOCK_FALLBACK, "degraded": True})
            continue
        raw_type = str(item.get("type") or "unknown").strip() or "unknown"
        bid = str(item.get("blockId") or "").strip() or f"blk_unknown_{idx}"
        raw_fb = str(item.get("fallbackText") or "").strip()
        safe_fb = raw_fb[:MAX_FALLBACK_TEXT_CHARS] if raw_fb else DEFAULT_UNKNOWN_BLOCK_FALLBACK
        if raw_type not in STANDARD_BLOCK_TYPE_SET:
            _emit_unknown_safe(on_unknown, {"event": "protocol_unknown_block", "rawType": raw_type, "blockId": bid})
            out.append({"blockId": bid, "rawType": raw_type, "fallbackText": safe_fb, "degraded": True})
            continue
        try:
            out.append(normalize_block(item, inbound=False))
        except ProtocolValidationError:
            _emit_unknown_safe(on_unknown, {"event": "protocol_unknown_block", "rawType": raw_type, "blockId": bid})
            out.append({"blockId": bid, "rawType": raw_type, "fallbackText": safe_fb, "degraded": True})
    return out


def build_recalled_placeholder_block(*, revision: int = 2) -> dict[str, Any]:
    """Build the canonical single placeholder block for recalled messages."""
    return {
        "blockId": "blk_recalled",
        "type": "markdown_text",
        "moduleId": "core",
        "revision": max(1, int(revision)),
        "status": "ready",
        "fallbackText": RECALLED_PLACEHOLDER_TEXT,
        "payload": {"text": RECALLED_PLACEHOLDER_TEXT, "format": "plain"},
    }

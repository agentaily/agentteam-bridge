"""Media, voice, and audio block payload validators (split from _protocol_blocks.py)."""
from __future__ import annotations

import re
from typing import Any, Callable, Mapping
from urllib.parse import unquote

AUDIO_BLOCK_MIME_ALLOWLIST: frozenset[str] = frozenset(
    {"audio/mpeg", "audio/mp4", "audio/wav", "audio/aac", "audio/ogg"}
)
VOICE_STATES: frozenset[str] = frozenset({"pending", "chunk_ready", "ready", "failed", "disabled"})
DANGEROUS_SCHEME_RE: re.Pattern[str] = re.compile(
    r"^\s*(?:javascript|data|vbscript|file):", re.IGNORECASE
)
API_MEDIA_ROUTE_RE: re.Pattern[str] = re.compile(
    r"^/api/v[12]/(?:tenants/[A-Za-z0-9_-]+/)?media/[A-Za-z0-9._-]+(?:[?#].*)?$"
)


def validate_safe_media_ref_or_url(
    raw: Any,
    field_name: str,
    *,
    error_cls: type[ValueError],
    require_media_ref: bool = False,
) -> str:
    if not isinstance(raw, str) or not raw.strip():
        raise error_cls(f"{field_name} must be non-empty string")
    val = raw.strip()
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in val) or "\\" in val:
        raise error_cls(f"{field_name} contains forbidden characters")
    if DANGEROUS_SCHEME_RE.search(val):
        raise error_cls(f"{field_name} uses forbidden URI scheme", http_status=403)  # type: ignore[call-arg]
    dec = unquote(unquote(val)).lower()
    if "\x00" in dec or ".." in dec or "vault" in dec:
        raise error_cls(
            f"{field_name} contains forbidden traversal or vault token",
            http_status=403,  # type: ignore[call-arg]
        )
    if val.startswith("media://"):
        rest = val[len("media://") :].strip()
        if not rest or rest.startswith("/"):
            raise error_cls(f"Invalid media:// ref in {field_name}")
        return val
    if require_media_ref and not API_MEDIA_ROUTE_RE.fullmatch(val):
        raise error_cls(
            f"{field_name} must be a valid media:// ref or signed API media path"
        )
    if val.startswith("https://") or val.startswith("http://") or API_MEDIA_ROUTE_RE.fullmatch(val):
        return val
    raise error_cls(
        f"{field_name} forbids raw local path or unsupported URI",
        http_status=403,  # type: ignore[call-arg]
    )


def validate_media_payload(
    data: dict[str, Any],
    *,
    error_cls: type[ValueError],
    is_strict_int_fn: Callable[[Any], bool],
    is_finite_number_fn: Callable[[Any], bool],
    require_bool_fn: Callable[[Any, str], bool],
    validate_aigc_badge_fn: Callable[[Any], dict[str, Any]],
) -> dict[str, Any]:
    kind = str(data.get("mediaKind") or "")
    if kind not in ("image", "video"):
        raise error_cls("media requires valid mediaKind")
    data["mediaRef"] = validate_safe_media_ref_or_url(
        data.get("mediaRef"), "media.mediaRef", error_cls=error_cls, require_media_ref=True
    )
    for ukey in ("url", "posterUrl"):
        if ukey in data and data[ukey] is not None:
            data[ukey] = validate_safe_media_ref_or_url(data[ukey], f"media.{ukey}", error_cls=error_cls)
    for dim in ("width", "height"):
        if dim in data and data[dim] is not None:
            if not is_strict_int_fn(data[dim]) or data[dim] < 1:
                raise error_cls(f"media.{dim} must be integer >= 1")
    if "durationSec" in data and data["durationSec"] is not None:
        if not is_finite_number_fn(data["durationSec"]) or data["durationSec"] < 0:
            raise error_cls("media.durationSec must be finite number >= 0")
    if "canSave" in data and data["canSave"] is not None:
        data["canSave"] = require_bool_fn(data["canSave"], "media.canSave")
    if "aigcBadge" in data and data["aigcBadge"] is not None:
        data["aigcBadge"] = validate_aigc_badge_fn(data["aigcBadge"])
    return data


def validate_voice_payload(
    data: dict[str, Any],
    *,
    error_cls: type[ValueError],
    is_strict_int_fn: Callable[[Any], bool],
    is_finite_number_fn: Callable[[Any], bool],
    require_bool_fn: Callable[[Any, str], bool],
) -> dict[str, Any]:
    if str(data.get("state") or "") not in VOICE_STATES:
        raise error_cls("voice requires valid state")
    if "noVoice" in data and data["noVoice"] is not None:
        data["noVoice"] = require_bool_fn(data["noVoice"], "voice.noVoice")
    for ukey in ("audioUrl", "firstChunkUrl", "timingsUrl"):
        if ukey in data and data[ukey] is not None:
            data[ukey] = validate_safe_media_ref_or_url(data[ukey], f"voice.{ukey}", error_cls=error_cls)
    if "mediaRef" in data and data["mediaRef"] is not None:
        data["mediaRef"] = validate_safe_media_ref_or_url(
            data["mediaRef"], "voice.mediaRef", error_cls=error_cls, require_media_ref=True
        )
    if "mimeType" in data and data["mimeType"] is not None:
        mime = str(data["mimeType"]).strip().lower()
        if mime not in AUDIO_BLOCK_MIME_ALLOWLIST:
            raise error_cls(f"voice.mimeType {mime!r} not in allowlist")
        data["mimeType"] = mime
    if "durationSec" in data and data["durationSec"] is not None:
        if not is_finite_number_fn(data["durationSec"]) or data["durationSec"] < 0:
            raise error_cls("voice.durationSec must be finite number >= 0")
    if "sizeBytes" in data and data["sizeBytes"] is not None:
        if not is_strict_int_fn(data["sizeBytes"]) or data["sizeBytes"] < 1:
            raise error_cls("voice.sizeBytes must be integer >= 1")
    return data


def validate_audio_payload(
    data: dict[str, Any],
    *,
    error_cls: type[ValueError],
    is_strict_int_fn: Callable[[Any], bool],
    is_finite_number_fn: Callable[[Any], bool],
) -> dict[str, Any]:
    aid = str(data.get("id") or "").strip()
    title = str(data.get("title") or "").strip()
    if not aid or len(aid) > 96 or not title or len(title) > 200:
        raise error_cls("audio requires valid id and title")
    data["url"] = validate_safe_media_ref_or_url(data.get("url"), "audio.url", error_cls=error_cls)
    if "mediaRef" in data and data["mediaRef"] is not None:
        data["mediaRef"] = validate_safe_media_ref_or_url(
            data["mediaRef"], "audio.mediaRef", error_cls=error_cls, require_media_ref=True
        )
    if "subtitle" in data and data["subtitle"] is not None:
        if not isinstance(data["subtitle"], str) or len(data["subtitle"]) > 200:
            raise error_cls("audio.subtitle must be string <= 200 chars")
    if not is_finite_number_fn(data.get("durationSec")) or data["durationSec"] < 0:
        raise error_cls("audio.durationSec must be finite number >= 0")
    mime = str(data.get("mimeType") or "").strip().lower()
    if mime not in AUDIO_BLOCK_MIME_ALLOWLIST:
        raise error_cls(f"audio.mimeType {mime!r} not in allowlist")
    data["mimeType"] = mime
    if not is_strict_int_fn(data.get("sizeBytes")) or data["sizeBytes"] < 1:
        raise error_cls("audio.sizeBytes must be integer >= 1")
    return data


__all__ = [
    "API_MEDIA_ROUTE_RE",
    "AUDIO_BLOCK_MIME_ALLOWLIST",
    "DANGEROUS_SCHEME_RE",
    "VOICE_STATES",
    "validate_audio_payload",
    "validate_media_payload",
    "validate_safe_media_ref_or_url",
    "validate_voice_payload",
]

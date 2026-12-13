"""Pure-domain L0 zero-IO incremental agent_response step buffer and exact result deduplication."""
from __future__ import annotations

from typing import Any, Mapping, Sequence


def _normalize_newlines(text: str) -> str:
    return text.replace("\r\n", "\n").replace("\r", "\n")


def _ws_fold(text: str) -> str:
    return " ".join(text.split())


def _is_ws(ch: str) -> bool:
    return ch in (" ", "\t", "\n")


def _strip_ws_normalized_prefix(text: str, prefix: str) -> str | None:
    """Linear O(N) whitespace-normalized prefix stripper (zero backtracking regex)."""
    n = len(text)
    m = len(prefix)
    i = 0
    j = 0
    while j < m:
        if _is_ws(prefix[j]):
            while j < m and _is_ws(prefix[j]):
                j += 1
            while i < n and _is_ws(text[i]):
                i += 1
            continue
        if i < n and text[i] == prefix[j]:
            i += 1
            j += 1
            continue
        return None
    return text[i:].lstrip(" \t\n")


class AgentResponseStepBuffer:
    """Per-turn incremental accumulator for stream-json agent_response step_update frames."""

    def __init__(self) -> None:
        self._buffers: dict[int, list[str]] = {}
        self._finalized: set[int] = set()
        self._next_synthetic_index: int = 0
        self._open_synthetic_index: int | None = None

    def _resolve_step_index(self, step_update: Mapping[str, Any]) -> tuple[int, bool]:
        raw_idx = step_update.get("step_index")
        if isinstance(raw_idx, int) and not isinstance(raw_idx, bool):
            return raw_idx, False
        if self._open_synthetic_index is not None:
            return self._open_synthetic_index, True
        idx = self._next_synthetic_index
        self._next_synthetic_index -= 1
        self._open_synthetic_index = idx
        return idx, True

    def feed_step_update(self, step_update: Mapping[str, Any]) -> tuple[int, str] | None:
        """Consume one step_update mapping; return (step_index, clean_text) exactly once on DONE."""
        if not isinstance(step_update, Mapping):
            return None
        step_type = str(step_update.get("step_type") or "").strip().lower()
        if step_type != "agent_response":
            return None

        step_index, is_synthetic = self._resolve_step_index(step_update)
        if step_index in self._finalized:
            return None

        text_delta = step_update.get("text_delta")
        if isinstance(text_delta, str) and text_delta:
            self._buffers.setdefault(step_index, []).append(text_delta)

        state = str(step_update.get("state") or "").strip().upper()
        if state != "DONE":
            return None

        self._finalized.add(step_index)
        chunks = self._buffers.pop(step_index, [])
        if is_synthetic and self._open_synthetic_index == step_index:
            self._open_synthetic_index = None

        raw_text: str | None = None
        for key in ("text", "response", "content"):
            candidate = step_update.get(key)
            if isinstance(candidate, str) and candidate:
                raw_text = candidate
                break
        if raw_text is None:
            raw_text = "".join(chunks)

        clean = raw_text.strip()
        if not clean:
            return None
        return step_index, clean


def deduplicate_result_text(result_text: str, delivered_segments: Sequence[str]) -> str:
    """Strip already-delivered incremental segments from final result text without dropping new text."""
    raw_result = str(result_text or "")
    if not delivered_segments:
        return raw_result.strip()

    norm_segs = [_normalize_newlines(str(seg or "")).strip() for seg in delivered_segments]
    norm_segs = [seg for seg in norm_segs if seg]
    if not norm_segs:
        return raw_result.strip()

    rem = _normalize_newlines(raw_result).strip()
    if not rem:
        return ""

    folded_delivered: set[str] | None = None
    for norm_seg in norm_segs:
        if not rem:
            break
        if rem.startswith(norm_seg):
            rem = rem[len(norm_seg) :].lstrip(" \t\n")
            continue
        stripped = _strip_ws_normalized_prefix(rem, norm_seg)
        if stripped is not None:
            rem = stripped
            continue
        if folded_delivered is None:
            folded_delivered = {_ws_fold(s) for s in norm_segs}
        if _ws_fold(rem) in folded_delivered:
            return ""
        break

    return rem.strip()


def deduplicate_result_blocks(
    result_blocks: Sequence[Mapping[str, Any]],
    delivered_segments: Sequence[str],
) -> list[dict[str, Any]]:
    """Filter out markdown_text blocks already fully covered by delivered_segments; preserve rich blocks."""
    if not result_blocks:
        return []
    if not delivered_segments:
        return [dict(b) for b in result_blocks]

    out: list[dict[str, Any]] = []
    for blk in result_blocks:
        btype = str(blk.get("type") or "").strip().lower()
        if btype != "markdown_text":
            out.append(dict(blk))
            continue
        payload = blk.get("payload")
        if not isinstance(payload, Mapping) or not isinstance(payload.get("text"), str):
            out.append(dict(blk))
            continue
        residual = deduplicate_result_text(payload["text"], delivered_segments)
        if not residual:
            continue
        new_blk = dict(blk)
        new_payload = dict(payload)
        new_payload["text"] = residual
        new_blk["payload"] = new_payload
        if isinstance(new_blk.get("fallbackText"), str):
            new_blk["fallbackText"] = residual
        out.append(new_blk)
    return out


__all__ = [
    "AgentResponseStepBuffer",
    "deduplicate_result_blocks",
    "deduplicate_result_text",
]

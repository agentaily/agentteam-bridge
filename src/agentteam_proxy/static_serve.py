"""Zero-process static directory mini-app server with anti-traversal, symlink, dotfile, and SPA guards."""
from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
import hashlib
import json
import mimetypes
import os
from pathlib import Path
import time
from typing import Any
from urllib.parse import unquote

from .registry import MiniAppSpec

_MAX_DECODE_ROUNDS = 6

_MIME_OVERRIDES: dict[str, str] = {
    ".html": "text/html; charset=utf-8",
    ".htm": "text/html; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".mjs": "application/javascript; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".json": "application/json; charset=utf-8",
    ".svg": "image/svg+xml",
    ".wasm": "application/wasm",
    ".txt": "text/plain; charset=utf-8",
    ".xml": "application/xml; charset=utf-8",
    ".ico": "image/x-icon",
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".webp": "image/webp",
    ".gif": "image/gif",
    ".woff2": "font/woff2",
    ".woff": "font/woff",
    ".map": "application/json; charset=utf-8",
}


@dataclass(frozen=True)
class StaticResponse:
    status: int
    headers: tuple[tuple[str, str], ...]
    body: bytes


def _json_error_response(
    status: int,
    code: str,
    message: str,
    *,
    retryable: bool = False,
    extra_headers: tuple[tuple[str, str], ...] = (),
) -> StaticResponse:
    payload = json.dumps(
        {
            "ok": False,
            "error": {
                "code": code,
                "message": message,
                "retryable": retryable,
            },
        },
        ensure_ascii=False,
    ).encode("utf-8")
    headers: tuple[tuple[str, str], ...] = (
        ("Content-Type", "application/json; charset=utf-8"),
        ("Content-Length", str(len(payload))),
        ("X-Content-Type-Options", "nosniff"),
        ("Referrer-Policy", "no-referrer"),
        *extra_headers,
    )
    return StaticResponse(status=status, headers=headers, body=payload)


def _header_ci(headers: Mapping[str, str] | None, name: str) -> str:
    if not headers:
        return ""
    target = name.lower()
    for k, v in headers.items():
        if k.lower() == target:
            return v
    return ""


def _etag_matches(if_none_match: str, etag: str) -> bool:
    raw = if_none_match.strip()
    if not raw:
        return False
    if raw == "*":
        return True
    target_norm = etag.strip()
    if target_norm.startswith("W/"):
        target_norm = target_norm[2:].strip()
    for token in raw.split(","):
        cand = token.strip()
        if cand.startswith("W/"):
            cand = cand[2:].strip()
        if cand == target_norm:
            return True
    return False


def _guess_content_type(file_path: Path) -> str:
    ext = file_path.suffix.lower()
    if ext in _MIME_OVERRIDES:
        return _MIME_OVERRIDES[ext]
    guessed, _ = mimetypes.guess_type(str(file_path))
    if not guessed:
        return "application/octet-stream"
    if guessed.startswith("text/") and "charset=" not in guessed:
        return f"{guessed}; charset=utf-8"
    return guessed


def _status_bucket(status: int) -> str:
    return f"{status // 100}xx"


def _is_contained(root_real: Path, target_real: Path) -> bool:
    if not target_real.is_relative_to(root_real):
        return False
    try:
        common = os.path.commonpath([str(root_real), str(target_real)])
    except ValueError:
        return False
    return common == str(root_real)


def _has_dot_component(root_real: Path, target_real: Path) -> bool:
    try:
        rel = target_real.relative_to(root_real)
    except ValueError:
        return True
    return any(part.startswith(".") for part in rel.parts)


class StaticAppServer:
    """Serves static local directories with strict path confinement and conditional caching."""

    def __init__(
        self,
        *,
        telemetry_cb: Callable[[str, Mapping[str, Any]], None] | None = None,
    ) -> None:
        self._telemetry_cb = telemetry_cb

    def _emit_telemetry(self, event_name: str, fields: Mapping[str, Any]) -> None:
        if self._telemetry_cb is None:
            return
        try:
            self._telemetry_cb(event_name, dict(fields))
        except Exception:
            pass

    def _blocked_path(self, reason_code: str) -> StaticResponse:
        self._emit_telemetry(
            "at_security_guard_blocked",
            {
                "guardLayer": "static_path",
                "reasonCode": reason_code,
                "httpStatus": 403,
            },
        )
        return _json_error_response(403, "forbidden_path", "Requested static path is forbidden")

    def _decode_and_split_segments(self, rel_path: str) -> list[str] | None:
        if not isinstance(rel_path, str):
            return None
        if "\x00" in rel_path or "\\" in rel_path:
            return None

        # Strip query/fragment after checking raw NUL/backslash injection.
        path_only = rel_path.split("?", 1)[0].split("#", 1)[0]

        current = path_only
        for _ in range(_MAX_DECODE_ROUNDS):
            if "\x00" in current or "\\" in current:
                return None
            for ch in current:
                code = ord(ch)
                if code < 0x20 or code == 0x7F:
                    return None
            parts = current.split("/")
            for seg in parts:
                if not seg:
                    continue
                if seg in (".", "..") or seg.startswith("."):
                    return None
            decoded = unquote(current)
            if decoded == current:
                break
            current = decoded
        else:
            # Exceeded maximum URL-decoding rounds: fail closed against multi-encoded traversal.
            return None

        # Final validation pass on stabilized decoded path.
        if "\x00" in current or "\\" in current:
            return None
        segments: list[str] = []
        for seg in current.split("/"):
            if not seg:
                continue
            if seg in (".", "..") or seg.startswith("."):
                return None
            segments.append(seg)
        return segments

    def _resolve_confined_file(self, root_real: Path, candidate: Path) -> tuple[Path | None, bool]:
        """Return (resolved_file, forbidden). Checks symlink escape, dual realpath, and dotfiles."""
        if candidate.is_symlink():
            target_real = Path(os.path.realpath(str(candidate)))
            if not _is_contained(root_real, target_real) or _has_dot_component(root_real, target_real):
                return None, True
            if target_real.is_file():
                return target_real, False
            return None, False

        if not candidate.exists():
            return None, False
        if not candidate.is_file():
            return None, False

        target_real = Path(os.path.realpath(str(candidate)))
        if not _is_contained(root_real, target_real) or _has_dot_component(root_real, target_real):
            return None, True
        return target_real, False

    def serve(
        self,
        spec: MiniAppSpec,
        rel_path: str,
        *,
        method: str = "GET",
        headers: Mapping[str, str] | None = None,
    ) -> StaticResponse:
        started = time.monotonic()
        verb = method.upper() if isinstance(method, str) else ""
        if verb not in ("GET", "HEAD"):
            return _json_error_response(
                405,
                "method_not_allowed",
                "Static mini-app only accepts GET and HEAD requests",
                extra_headers=(("Allow", "GET, HEAD"),),
            )

        if spec.mode != "static" or not spec.static_dir:
            return _json_error_response(404, "app_not_found", "Static mini-app directory not configured")

        root_real = Path(os.path.realpath(spec.static_dir))
        if not root_real.is_dir():
            return _json_error_response(404, "app_not_found", "Static mini-app directory unavailable")

        segments = self._decode_and_split_segments(rel_path)
        if segments is None:
            return self._blocked_path("traversal_or_dotfile")

        # Per-segment symlink escape guard before reaching leaf target.
        cursor = root_real
        for seg in segments:
            cursor = cursor / seg
            if cursor.is_symlink():
                step_real = Path(os.path.realpath(str(cursor)))
                if not _is_contained(root_real, step_real) or _has_dot_component(root_real, step_real):
                    return self._blocked_path("symlink_escape")

        if not segments:
            target_candidate = root_real / "index.html"
        elif cursor.is_dir():
            target_candidate = cursor / "index.html"
        else:
            target_candidate = cursor

        target_real, is_forbidden = self._resolve_confined_file(root_real, target_candidate)
        if is_forbidden:
            return self._blocked_path("realpath_escape")

        if target_real is None:
            # Precision SPA fallback: only GET/HEAD, extensionless route, Accept includes text/html.
            last_segment = segments[-1] if segments else ""
            has_extension = "." in last_segment
            accept_hdr = _header_ci(headers, "Accept").lower()
            if spec.spa_fallback and not has_extension and "text/html" in accept_hdr:
                fallback_candidate = root_real / "index.html"
                target_real, fb_forbidden = self._resolve_confined_file(root_real, fallback_candidate)
                if fb_forbidden:
                    return self._blocked_path("spa_fallback_escape")
            if target_real is None:
                latency_ms = int((time.monotonic() - started) * 1000)
                self._emit_telemetry(
                    "at_miniapp_proxy_req",
                    {
                        "mode": "static",
                        "plane": "lan",
                        "statusBucket": "4xx",
                        "latencyMs": latency_ms,
                        "isWebSocket": False,
                    },
                )
                return _json_error_response(404, "not_found", "Requested static asset was not found")

        try:
            raw_bytes = target_real.read_bytes()
        except OSError:
            return _json_error_response(404, "not_found", "Unable to read static asset")

        etag = f'"{hashlib.sha256(raw_bytes).hexdigest()[:32]}"'
        content_type = _guess_content_type(target_real)
        base_headers: tuple[tuple[str, str], ...] = (
            ("Content-Type", content_type),
            ("ETag", etag),
            ("Cache-Control", "no-cache"),
            ("X-Content-Type-Options", "nosniff"),
            ("Referrer-Policy", "no-referrer"),
        )

        if_none_match = _header_ci(headers, "If-None-Match")
        if _etag_matches(if_none_match, etag):
            latency_ms = int((time.monotonic() - started) * 1000)
            self._emit_telemetry(
                "at_miniapp_proxy_req",
                {
                    "mode": "static",
                    "plane": "lan",
                    "statusBucket": "3xx",
                    "latencyMs": latency_ms,
                    "isWebSocket": False,
                },
            )
            return StaticResponse(status=304, headers=base_headers, body=b"")

        resp_headers: tuple[tuple[str, str], ...] = (
            *base_headers,
            ("Content-Length", str(len(raw_bytes))),
        )
        body = b"" if verb == "HEAD" else raw_bytes
        latency_ms = int((time.monotonic() - started) * 1000)
        self._emit_telemetry(
            "at_miniapp_proxy_req",
            {
                "mode": "static",
                "plane": "lan",
                "statusBucket": _status_bucket(200),
                "latencyMs": latency_ms,
                "isWebSocket": False,
            },
        )
        return StaticResponse(status=200, headers=resp_headers, body=body)

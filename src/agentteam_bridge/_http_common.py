"""Shared HTTP server and RFC 6455 WebSocket helpers."""
from __future__ import annotations

import base64
import hashlib
from http.server import ThreadingHTTPServer
import json
import socket
import struct
from typing import Any, Mapping

from .config import (
    CompanionError,
    CompanionPayloadTooLargeError,
    CompanionValidationError,
    get_single_header,
)

WS_MAGIC_GUID: str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


class CompanionThreadingHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 128


def compute_ws_accept_key(sec_ws_key: str) -> str:
    digest = hashlib.sha1((sec_ws_key.strip() + WS_MAGIC_GUID).encode("ascii")).digest()
    return base64.b64encode(digest).decode("ascii")


def encode_ws_frame(opcode: int, payload: bytes) -> bytes:
    """Encode an unmasked server-to-client RFC 6455 frame."""
    header = bytearray()
    header.append(0x80 | (opcode & 0x0F))
    length = len(payload)
    if length < 126:
        header.append(length)
    elif length < 65536:
        header.append(126)
        header.extend(struct.pack("!H", length))
    else:
        header.append(127)
        header.extend(struct.pack("!Q", length))
    return bytes(header) + payload


def encode_ws_text_json(payload: Mapping[str, Any]) -> bytes:
    raw = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return encode_ws_frame(0x01, raw)


def read_ws_frame_sync(sock: socket.socket, *, max_payload_bytes: int = 65536) -> tuple[int, bytes] | None:
    """Read a single RFC 6455 frame from a blocking socket; return None on EOF."""
    def _recv_exact(n: int) -> bytes | None:
        buf = bytearray()
        while len(buf) < n:
            chunk = sock.recv(n - len(buf))
            if not chunk:
                return None
            buf.extend(chunk)
        return bytes(buf)

    head = _recv_exact(2)
    if head is None:
        return None
    b1, b2 = head[0], head[1]
    opcode = b1 & 0x0F
    masked = bool(b2 & 0x80)
    length = b2 & 0x7F
    if length == 126:
        ext = _recv_exact(2)
        if ext is None:
            return None
        length = struct.unpack("!H", ext)[0]
    elif length == 127:
        ext = _recv_exact(8)
        if ext is None:
            return None
        length = struct.unpack("!Q", ext)[0]
    if length > max_payload_bytes:
        raise CompanionPayloadTooLargeError("WebSocket frame too large", code="payload_too_large")
    mask = _recv_exact(4) if masked else b""
    if masked and mask is None:
        return None
    body = _recv_exact(length) if length > 0 else b""
    if body is None:
        return None
    if masked and length > 0:
        assert mask is not None
        out = bytearray(body)
        for i in range(length):
            out[i] ^= mask[i % 4]
        return opcode, bytes(out)
    return opcode, body


def read_bounded_body(rfile: Any, headers: Any, *, max_bytes: int) -> bytes:
    """Read request body bounded by max_bytes; fail-closed 413 if exceeded."""
    raw_cl = get_single_header(headers, "content-length")
    if raw_cl is None:
        return b""
    try:
        cl = int(raw_cl.strip())
    except ValueError as exc:
        raise CompanionValidationError("Invalid Content-Length header") from exc
    if cl < 0:
        raise CompanionValidationError("Negative Content-Length header")
    if cl > max_bytes:
        raise CompanionPayloadTooLargeError(
            f"Request body exceeds {max_bytes} bytes",
            code="payload_too_large",
        )
    if cl == 0:
        return b""
    data = rfile.read(cl)
    if len(data) > max_bytes:
        raise CompanionPayloadTooLargeError(
            f"Request body exceeds {max_bytes} bytes",
            code="payload_too_large",
        )
    return data


def parse_json_body(raw: bytes, *, allow_empty: bool = False) -> dict[str, Any]:
    if not raw or not raw.strip():
        if allow_empty:
            return {}
        raise CompanionValidationError("Request body must be valid JSON object")
    try:
        parsed = json.loads(raw.decode("utf-8"))
    except Exception as exc:
        raise CompanionValidationError("Invalid JSON request body") from exc
    if not isinstance(parsed, dict):
        raise CompanionValidationError("JSON request body must be an object")
    return parsed


def error_response_tuple(exc: Exception) -> tuple[int, list[tuple[str, str]], bytes]:
    if isinstance(exc, CompanionError):
        status = exc.http_status
        body = exc.to_error_body()
    elif hasattr(exc, "http_status") and hasattr(exc, "code"):
        status = int(getattr(exc, "http_status", 400))
        code = str(getattr(exc, "code", "invalid_request"))
        msg = str(getattr(exc, "public_message", str(exc)))
        body = {"ok": False, "error": {"code": code, "message": msg, "retryable": status >= 500}}
    else:
        status = 500
        body = {
            "ok": False,
            "error": {"code": "internal_error", "message": "Internal server error", "retryable": False},
        }
    raw = json.dumps(body, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return status, [("Content-Type", "application/json; charset=utf-8")], raw


def json_response_tuple(
    status: int,
    payload: Mapping[str, Any],
    *,
    extra_headers: list[tuple[str, str]] | None = None,
) -> tuple[int, list[tuple[str, str]], bytes]:
    raw = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    hdrs: list[tuple[str, str]] = [("Content-Type", "application/json; charset=utf-8")]
    if extra_headers:
        hdrs.extend(extra_headers)
    return status, hdrs, raw


def detect_lan_ip() -> str:
    """Best-effort non-loopback LAN IPv4 detection with safe fallback to 127.0.0.1."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("192.0.2.1", 80))
            ip = s.getsockname()[0]
            if ip and not ip.startswith("127."):
                return ip
    except OSError:
        pass
    return "127.0.0.1"

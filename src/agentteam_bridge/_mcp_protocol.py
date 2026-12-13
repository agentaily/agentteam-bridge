"""Pure stdlib JSON-RPC 2.0 MCP transport: Streamable HTTP (/mcp) & dual-frame stdio."""
from __future__ import annotations

from collections import OrderedDict
import hmac
import json
import re
import secrets
import sys
import threading
from typing import Any, BinaryIO, Callable, Mapping

from . import __version__
from ._http_common import error_response_tuple, json_response_tuple
from .config import (
    CompanionAuthError,
    CompanionError,
    CompanionForbiddenError,
    CompanionValidationError,
    check_duplicate_sensitive_headers,
    get_single_header,
)
from .protocol_v1 import MAX_JSON_BODY_BYTES

SUPPORTED_PROTOCOL_VERSIONS: tuple[str, ...] = ("2025-03-26", "2024-11-05")
DEFAULT_PROTOCOL_VERSION: str = "2025-03-26"
MAX_MCP_SESSIONS: int = 64

_PROXY_FORBIDDEN_HEADERS: tuple[str, ...] = ("x-forwarded-for", "x-forwarded-host", "forwarded")
_MCP_SINGLE_HEADERS: tuple[str, ...] = (
    "host",
    "origin",
    "authorization",
    "x-agentteam-local-token",
    "content-length",
    "mcp-session-id",
    "mcp-protocol-version",
)
_ALLOWED_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "localhost", "::1"})
_ORIGIN_RE: re.Pattern[str] = re.compile(r"^http://(127\.0\.0\.1|localhost|\[::1\])(?::(\d{1,5}))?$")
_HOST_IPV6_RE: re.Pattern[str] = re.compile(r"^\[([^\]]+)\](?::(\d{1,5}))?$")


def _parse_host_header(raw_host: str) -> tuple[str, int | None] | None:
    text = raw_host.strip()
    if not text or any(ord(c) <= 0x20 or ord(c) == 0x7F for c in text):
        return None
    if text.startswith("["):
        m = _HOST_IPV6_RE.fullmatch(text)
        if m is None:
            return None
        host = m.group(1).lower()
        port_str = m.group(2)
    else:
        if text.count(":") > 1:
            return None
        if ":" in text:
            host_part, port_str = text.rsplit(":", 1)
            host = host_part.lower()
            if not port_str.isdigit():
                return None
        else:
            host = text.lower()
            port_str = None
    if not host:
        return None
    if port_str is not None:
        port = int(port_str)
        if not (1 <= port <= 65535):
            return None
        return host, port
    return host, None


def guard_mcp_http_request(
    headers: Any,
    *,
    bound_port: int,
    verify_token: Callable[[str | None], bool],
) -> None:
    """Enforce 4 fail-closed security layers before body read on /mcp."""
    # Layer 1: Reject duplicate sensitive headers and proxy forwarding headers
    check_duplicate_sensitive_headers(headers)
    for name in _MCP_SINGLE_HEADERS:
        get_single_header(headers, name)
    for hdr in _PROXY_FORBIDDEN_HEADERS:
        if get_single_header(headers, hdr) is not None:
            raise CompanionForbiddenError(
                "Proxy forwarding headers are forbidden on /mcp",
                code="proxy_headers_forbidden",
            )

    # Layer 2: Anti-DNS Rebinding strict Host check
    raw_host = get_single_header(headers, "host")
    parsed_host = _parse_host_header(raw_host) if raw_host else None
    if parsed_host is None:
        raise CompanionForbiddenError("Invalid or missing Host header", code="forbidden_host")
    host_name, host_port = parsed_host
    if host_name not in _ALLOWED_HOSTS:
        raise CompanionForbiddenError("Forbidden Host header for /mcp", code="forbidden_host")
    if host_port is not None and host_port != int(bound_port):
        raise CompanionForbiddenError("Host port mismatch for /mcp", code="forbidden_host")

    # Layer 3: Anti-CSRF Origin check (allow absent Origin for native clients)
    raw_origin = get_single_header(headers, "origin")
    if raw_origin is not None:
        m_org = _ORIGIN_RE.fullmatch(raw_origin.strip())
        if m_org is None:
            raise CompanionForbiddenError("Forbidden Origin header for /mcp", code="forbidden_origin")
        if m_org.group(2) is not None:
            org_port = int(m_org.group(2))
            if not (1 <= org_port <= 65535):
                raise CompanionForbiddenError("Forbidden Origin port for /mcp", code="forbidden_origin")

    # Layer 4: Local 0600 token auth (Bearer or X-AgentTeam-Local-Token; conflict rejects)
    x_tok_raw = get_single_header(headers, "x-agentteam-local-token")
    auth_raw = get_single_header(headers, "authorization")
    x_tok = x_tok_raw.strip() if x_tok_raw is not None else None
    bearer_tok: str | None = None
    if auth_raw is not None:
        parts = auth_raw.strip().split(None, 1)
        if len(parts) != 2 or parts[0].lower() != "bearer" or not parts[1].strip():
            raise CompanionAuthError("Invalid Authorization header", code="unauthorized")
        bearer_tok = parts[1].strip()
    if x_tok is not None and bearer_tok is not None and not hmac.compare_digest(x_tok, bearer_tok):
        raise CompanionAuthError("Conflicting authentication tokens", code="unauthorized")
    chosen = x_tok if x_tok is not None else bearer_tok
    if not chosen or not verify_token(chosen):
        raise CompanionAuthError("Invalid local control token", code="unauthorized")


class McpSessionStore:
    """Thread-safe bounded LRU session registry for Streamable HTTP /mcp."""

    def __init__(self, max_sessions: int = MAX_MCP_SESSIONS) -> None:
        self._max = max(1, int(max_sessions))
        self._lock = threading.Lock()
        self._sessions: OrderedDict[str, str] = OrderedDict()

    def create(self, protocol_version: str) -> str:
        sid = secrets.token_hex(16)
        with self._lock:
            self._sessions[sid] = protocol_version
            self._sessions.move_to_end(sid)
            while len(self._sessions) > self._max:
                self._sessions.popitem(last=False)
        return sid

    def touch(self, session_id: str) -> str | None:
        with self._lock:
            ver = self._sessions.get(session_id)
            if ver is not None:
                self._sessions.move_to_end(session_id)
            return ver

    def delete(self, session_id: str) -> bool:
        with self._lock:
            return self._sessions.pop(session_id, None) is not None


def _jsonrpc_error(req_id: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": int(code), "message": str(message)}}


def _jsonrpc_result(req_id: Any, result: Any) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _negotiate_protocol_version(params: Mapping[str, Any] | None) -> str:
    if isinstance(params, Mapping):
        req_ver = str(params.get("protocolVersion") or "").strip()
        if req_ver in SUPPORTED_PROTOCOL_VERSIONS:
            return req_ver
    return DEFAULT_PROTOCOL_VERSION


def handle_jsonrpc_message(
    raw_body: bytes,
    dispatcher: Any,
) -> tuple[dict[str, Any] | None, str | None]:
    """Process one JSON-RPC 2.0 message; returns (response_or_None, method_name)."""
    try:
        parsed = json.loads(raw_body.decode("utf-8"))
    except Exception:
        return _jsonrpc_error(None, -32700, "Parse error"), None

    if not isinstance(parsed, dict):
        return _jsonrpc_error(None, -32600, "Invalid Request"), None

    is_notification = "id" not in parsed
    req_id = parsed.get("id")
    method = parsed.get("method")
    if parsed.get("jsonrpc") != "2.0" or not isinstance(method, str) or not method.strip():
        return _jsonrpc_error(req_id if not is_notification else None, -32600, "Invalid Request"), None

    if is_notification:
        return None, method

    params = parsed.get("params")
    if params is not None and not isinstance(params, dict):
        return _jsonrpc_error(req_id, -32602, "params must be an object"), method

    if method == "initialize":
        negotiated = _negotiate_protocol_version(params)
        return (
            _jsonrpc_result(
                req_id,
                {
                    "protocolVersion": negotiated,
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {"name": "agentteam-bridge", "version": __version__},
                },
            ),
            method,
        )

    if method == "ping":
        return _jsonrpc_result(req_id, {}), method

    if method == "tools/list":
        return _jsonrpc_result(req_id, {"tools": dispatcher.list_tools()}), method

    if method == "tools/call":
        p_dict = params or {}
        tool_name = p_dict.get("name")
        arguments = p_dict.get("arguments", {})
        if not isinstance(tool_name, str) or not tool_name.strip():
            return _jsonrpc_error(req_id, -32602, "Tool name is required"), method
        if not isinstance(arguments, dict):
            return _jsonrpc_error(req_id, -32602, "Tool arguments must be an object"), method
        if not dispatcher.has_tool(tool_name):
            return _jsonrpc_error(req_id, -32602, f"Unknown tool: {tool_name}"), method
        tool_result = dispatcher.call_tool(tool_name, arguments)
        return _jsonrpc_result(req_id, tool_result), method

    return _jsonrpc_error(req_id, -32601, f"Method not found: {method}"), method


def handle_mcp_http(
    method: str,
    headers: Any,
    body: bytes,
    *,
    mcp_enabled: bool,
    sessions: McpSessionStore,
    dispatcher: Any,
) -> tuple[int, list[tuple[str, str]], bytes]:
    """Handle Streamable HTTP /mcp after 4-layer guard and bounded body read."""
    try:
        if not mcp_enabled:
            return json_response_tuple(
                404,
                {
                    "ok": False,
                    "error": {
                        "code": "mcp_disabled",
                        "message": "MCP HTTP endpoint is disabled; start with --mcp or run `agentteam config set-mcp --enable`",
                    },
                },
            )

        proto_hdr = get_single_header(headers, "mcp-protocol-version")
        if proto_hdr is not None and proto_hdr.strip() not in SUPPORTED_PROTOCOL_VERSIONS:
            return json_response_tuple(
                400,
                {
                    "ok": False,
                    "error": {
                        "code": "invalid_protocol_version",
                        "message": f"Unsupported MCP-Protocol-Version; supported: {', '.join(SUPPORTED_PROTOCOL_VERSIONS)}",
                    },
                },
            )

        upper = method.upper()
        if upper == "GET":
            return json_response_tuple(
                405,
                {"ok": False, "error": {"code": "method_not_allowed", "message": "GET /mcp SSE stream is not enabled"}},
                extra_headers=[("Allow", "POST, DELETE")],
            )

        if upper == "DELETE":
            sid = (get_single_header(headers, "mcp-session-id") or "").strip()
            if not sid or not sessions.delete(sid):
                return json_response_tuple(
                    404,
                    {"ok": False, "error": {"code": "session_not_found", "message": "MCP session not found"}},
                )
            return json_response_tuple(200, {"ok": True, "closed": True})

        if upper != "POST":
            return json_response_tuple(
                405,
                {"ok": False, "error": {"code": "method_not_allowed", "message": "Method not allowed on /mcp"}},
                extra_headers=[("Allow", "POST, DELETE")],
            )

        ctype = (get_single_header(headers, "content-type") or "").lower()
        if "application/json" not in ctype:
            return json_response_tuple(
                415,
                {"ok": False, "error": {"code": "unsupported_media_type", "message": "Content-Type must be application/json"}},
            )

        # Peek method before validating existing Mcp-Session-Id (initialize starts a new session)
        peek_method = ""
        try:
            peek_obj = json.loads(body.decode("utf-8"))
            if isinstance(peek_obj, dict) and isinstance(peek_obj.get("method"), str):
                peek_method = peek_obj["method"]
        except Exception:
            pass

        session_proto = proto_hdr.strip() if proto_hdr else DEFAULT_PROTOCOL_VERSION
        presented_sid = (get_single_header(headers, "mcp-session-id") or "").strip()
        if presented_sid and peek_method != "initialize":
            found_proto = sessions.touch(presented_sid)
            if found_proto is None:
                return json_response_tuple(
                    404,
                    {"ok": False, "error": {"code": "session_not_found", "message": "MCP session not found"}},
                )
            session_proto = found_proto

        resp_obj, rpc_method = handle_jsonrpc_message(body, dispatcher)
        if resp_obj is None:
            return 202, [("Cache-Control", "no-store")], b""

        extra_hdrs: list[tuple[str, str]] = []
        if rpc_method == "initialize" and "result" in resp_obj:
            negotiated = str(resp_obj["result"].get("protocolVersion") or DEFAULT_PROTOCOL_VERSION)
            new_sid = sessions.create(negotiated)
            extra_hdrs.append(("Mcp-Session-Id", new_sid))
            extra_hdrs.append(("MCP-Protocol-Version", negotiated))
        else:
            extra_hdrs.append(("MCP-Protocol-Version", session_proto))
            if presented_sid:
                extra_hdrs.append(("Mcp-Session-Id", presented_sid))
        return json_response_tuple(200, resp_obj, extra_headers=extra_hdrs)
    except (CompanionError, CompanionValidationError) as exc:
        return error_response_tuple(exc)


def _read_exact(stream: BinaryIO, n: int) -> bytes | None:
    chunks: list[bytes] = []
    remaining = n
    while remaining > 0:
        chunk = stream.read(remaining)
        if not chunk:
            return None
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def _read_stdio_frame(stdin_buf: BinaryIO) -> tuple[bytes, str] | None:
    """Read one JSON-RPC message in either NDJSON or Content-Length framing."""
    while True:
        first_line = stdin_buf.readline()
        if not first_line:
            return None
        stripped = first_line.strip()
        if not stripped:
            continue
        if stripped.startswith((b"{", b"[")):
            return stripped, "ndjson"

        # Content-Length (LSP) headers
        headers: dict[str, str] = {}
        line = first_line
        while True:
            if line in (b"\r\n", b"\n"):
                break
            decoded = line.decode("ascii", errors="replace")
            if ":" in decoded:
                k, _, v = decoded.partition(":")
                headers[k.strip().lower()] = v.strip()
            line = stdin_buf.readline()
            if not line:
                return None
        raw_len = headers.get("content-length", "")
        if not raw_len.isdigit():
            return b"", "lsp"
        length = int(raw_len)
        if length <= 0 or length > MAX_JSON_BODY_BYTES:
            return b"", "lsp"
        payload = _read_exact(stdin_buf, length)
        if payload is None:
            return None
        return payload, "lsp"


def _write_stdio_frame(stdout_buf: BinaryIO, obj: Mapping[str, Any], mode: str) -> None:
    raw = json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if mode == "ndjson":
        stdout_buf.write(raw + b"\n")
    else:
        stdout_buf.write(f"Content-Length: {len(raw)}\r\n\r\n".encode("ascii") + raw)
    stdout_buf.flush()


def run_stdio_loop(
    dispatcher: Any,
    *,
    stdin_buf: BinaryIO | None = None,
    stdout_buf: BinaryIO | None = None,
) -> int:
    """Run blocking pure-stdlib stdio JSON-RPC 2.0 loop supporting LSP and NDJSON frames."""
    in_stream = stdin_buf if stdin_buf is not None else sys.stdin.buffer
    out_stream = stdout_buf if stdout_buf is not None else sys.stdout.buffer
    while True:
        frame = _read_stdio_frame(in_stream)
        if frame is None:
            return 0
        payload, mode = frame
        resp_obj, _ = handle_jsonrpc_message(payload, dispatcher)
        if resp_obj is not None:
            _write_stdio_frame(out_stream, resp_obj, mode)


__all__ = [
    "DEFAULT_PROTOCOL_VERSION",
    "MAX_MCP_SESSIONS",
    "McpSessionStore",
    "SUPPORTED_PROTOCOL_VERSIONS",
    "guard_mcp_http_request",
    "handle_jsonrpc_message",
    "handle_mcp_http",
    "run_stdio_loop",
]

"""Strict loopback anti-SSRF HTTP/1.1, SSE, and RFC 6455 WebSocket reverse proxy engine."""
from __future__ import annotations

from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import nullcontext
from dataclasses import dataclass
import select
import socket
import threading
import time
from typing import Any

from .process_supervisor import ProcessSupervisor
from .registry import (
    DEFAULT_FORBIDDEN_PORTS,
    MiniAppError,
    MiniAppSpec,
    MiniAppValidationError,
    validate_loopback_upstream_url,
)

MAX_PROXY_REQUEST_BODY_BYTES = 25 * 1024 * 1024
_MAX_RESPONSE_HEADER_BYTES = 64 * 1024
_READ_CHUNK_BYTES = 8192

_HOP_BY_HOP_HEADERS: frozenset[str] = frozenset(
    {
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailer",
        "trailers",
        "transfer-encoding",
        "upgrade",
    }
)

_SENSITIVE_REQUEST_HEADERS: frozenset[str] = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "host",
        "content-length",
        "x-forwarded-for",
        "x-forwarded-proto",
        "x-forwarded-host",
    }
)


@dataclass(frozen=True)
class ProxiedHttpResponse:
    status: int
    reason: str
    headers: tuple[tuple[str, str], ...]
    body_iter: Iterator[bytes]
    close: Callable[[], None]


def _validate_token_no_crlf(value: str, label: str) -> str:
    if "\r" in value or "\n" in value or "\x00" in value:
        raise MiniAppValidationError(f"invalid {label} containing control characters")
    return value


def _sanitize_request_path(raw_path: str) -> str:
    if not raw_path:
        return "/"
    _validate_token_no_crlf(raw_path, "request path")
    if not raw_path.startswith("/"):
        return "/" + raw_path
    return raw_path


def _scrub_cookie_header(values: Sequence[str]) -> str:
    kept: list[str] = []
    for raw in values:
        for part in raw.split(";"):
            item = part.strip()
            if not item:
                continue
            name = item.split("=", 1)[0].strip()
            if name == "__at_local_sid":
                continue
            kept.append(item)
    return "; ".join(kept)


def _strip_set_cookie_domain(raw_value: str) -> str:
    parts = raw_value.split(";")
    if not parts:
        return raw_value
    kept = [parts[0].strip()]
    for attr in parts[1:]:
        trimmed = attr.strip()
        if not trimmed:
            continue
        attr_key = trimmed.split("=", 1)[0].strip().lower()
        if attr_key == "domain":
            continue
        kept.append(trimmed)
    return "; ".join(kept)


def _rewrite_same_upstream_location(location: str, host: str, port: int) -> str:
    origin = f"http://[{host}]:{port}" if host == "::1" else f"http://{host}:{port}"
    if location == origin:
        return "/"
    if location.startswith(origin + "/"):
        return location[len(origin) :]
    if location.startswith(origin + "?") or location.startswith(origin + "#"):
        return "/" + location[len(origin) :]
    return location


def _connection_header_tokens(headers: Sequence[tuple[str, str]]) -> set[str]:
    tokens: set[str] = set()
    for k, v in headers:
        if k.lower() == "connection":
            for item in v.split(","):
                tok = item.strip().lower()
                if tok:
                    tokens.add(tok)
    return tokens


def _format_host_header(host: str, port: int) -> str:
    return f"[{host}]:{port}" if host == "::1" else f"{host}:{port}"


def _dial_loopback_socket(host: str, port: int, timeout: float) -> socket.socket:
    """Connect directly to 127.0.0.1 or ::1 IP literal with 0 DNS lookup and 0 proxy usage."""
    if host == "127.0.0.1":
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        target: Any = ("127.0.0.1", port)
    elif host == "::1":
        sock = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
        target = ("::1", port, 0, 0)
    else:
        raise MiniAppValidationError("proxy dial target must be strict loopback literal")

    try:
        sock.settimeout(timeout)
        sock.connect(target)
        try:
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass
        return sock
    except OSError as exc:
        try:
            sock.close()
        except OSError:
            pass
        raise MiniAppError(
            "upstream mini-app is unavailable",
            code="upstream_unavailable",
            http_status=503,
            retryable=True,
        ) from exc


def _parse_http_response_head(raw_head: bytes) -> tuple[int, str, list[tuple[str, str]]]:
    text = raw_head.decode("iso-8859-1")
    lines = text.split("\r\n")
    if not lines:
        raise MiniAppError("invalid upstream HTTP response", code="upstream_unavailable", http_status=503, retryable=True)
    status_line = lines[0]
    parts = status_line.split(" ", 2)
    if len(parts) < 2 or not parts[0].startswith("HTTP/"):
        raise MiniAppError("malformed upstream status line", code="upstream_unavailable", http_status=503, retryable=True)
    try:
        status = int(parts[1])
    except ValueError as exc:
        raise MiniAppError("malformed upstream status code", code="upstream_unavailable", http_status=503, retryable=True) from exc
    reason = parts[2] if len(parts) >= 3 else ""

    headers: list[tuple[str, str]] = []
    for line in lines[1:]:
        if not line:
            continue
        if ":" not in line:
            continue
        k, v = line.split(":", 1)
        headers.append((k.strip(), v.strip()))
    return status, reason, headers


def _read_response_head_with_excess(sock: socket.socket) -> tuple[bytes, bytes]:
    """Read HTTP response headers up to CRLFCRLF, returning (raw_head, excess_body_bytes)."""
    buf = bytearray()
    while True:
        marker = buf.find(b"\r\n\r\n")
        if marker != -1:
            return bytes(buf[:marker]), bytes(buf[marker + 4 :])
        if len(buf) > _MAX_RESPONSE_HEADER_BYTES:
            raise MiniAppError("upstream response headers too large", code="upstream_unavailable", http_status=503)
        chunk = sock.recv(4096)
        if not chunk:
            raise MiniAppError("upstream closed before sending response headers", code="upstream_unavailable", http_status=503, retryable=True)
        buf.extend(chunk)


def _read_response_head_exact(sock: socket.socket) -> bytes:
    """Read HTTP response headers up to CRLFCRLF without consuming any post-header WS frame bytes."""
    buf = bytearray()
    while True:
        if len(buf) > _MAX_RESPONSE_HEADER_BYTES:
            raise MiniAppError("upstream WebSocket response headers too large", code="upstream_unavailable", http_status=503)
        ch = sock.recv(1)
        if not ch:
            raise MiniAppError("upstream closed before completing WebSocket handshake", code="upstream_unavailable", http_status=503, retryable=True)
        buf.extend(ch)
        if len(buf) >= 4 and buf[-4:] == b"\r\n\r\n":
            return bytes(buf[:-4])


class ReverseProxyEngine:
    """Loopback-only HTTP/1.1, SSE, and RFC 6455 WebSocket reverse proxy engine."""

    def __init__(
        self,
        *,
        supervisor: ProcessSupervisor | None = None,
        connect_timeout_sec: float = 3.0,
        idle_timeout_sec: float = 300.0,
        max_request_body_bytes: int = MAX_PROXY_REQUEST_BODY_BYTES,
        forbidden_ports: frozenset[int] = DEFAULT_FORBIDDEN_PORTS,
        clock: Callable[[], float] = time.time,
        telemetry_cb: Callable[[str, Mapping[str, Any]], None] | None = None,
    ) -> None:
        self._supervisor = supervisor
        self._connect_timeout_sec = float(connect_timeout_sec)
        self._idle_timeout_sec = float(idle_timeout_sec)
        self._max_request_body_bytes = int(max_request_body_bytes)
        self._forbidden_ports = frozenset(forbidden_ports)
        self._clock = clock
        self._telemetry_cb = telemetry_cb

    def _emit_telemetry(self, event_name: str, fields: Mapping[str, Any]) -> None:
        if self._telemetry_cb is None:
            return
        try:
            self._telemetry_cb(event_name, dict(fields))
        except Exception:
            pass

    def _validate_dial_target(self, spec: MiniAppSpec) -> tuple[str, int]:
        if spec.mode != "proxy" or not spec.upstream_url:
            self._emit_telemetry(
                "at_security_guard_blocked",
                {
                    "guardLayer": "proxy_ssrf",
                    "reasonCode": "non_proxy_spec",
                    "httpStatus": 400,
                },
            )
            raise MiniAppValidationError("spec is not a valid proxy mini-app")
        try:
            return validate_loopback_upstream_url(
                spec.upstream_url,
                forbidden_ports=self._forbidden_ports,
            )
        except MiniAppValidationError:
            self._emit_telemetry(
                "at_security_guard_blocked",
                {
                    "guardLayer": "proxy_ssrf",
                    "reasonCode": "forbidden_upstream_url",
                    "httpStatus": 400,
                },
            )
            raise

    def _build_http_upstream_headers(
        self,
        spec: MiniAppSpec,
        host: str,
        port: int,
        headers: Sequence[tuple[str, str]],
        *,
        method: str,
        body_len: int,
    ) -> list[tuple[str, str]]:
        conn_tokens = _connection_header_tokens(headers)
        cookie_values: list[str] = []
        out: list[tuple[str, str]] = [
            ("Host", _format_host_header(host, port)),
            ("Connection", "close"),
        ]

        for raw_k, raw_v in headers:
            k = _validate_token_no_crlf(str(raw_k).strip(), "header name")
            v = _validate_token_no_crlf(str(raw_v).strip(), "header value")
            low = k.lower()
            if not low:
                continue
            if low == "cookie":
                cookie_values.append(v)
                continue
            if low in _HOP_BY_HOP_HEADERS or low in conn_tokens:
                continue
            if low in _SENSITIVE_REQUEST_HEADERS or low.startswith("x-agentteam-"):
                continue
            out.append((k, v))

        clean_cookie = _scrub_cookie_header(cookie_values)
        if clean_cookie:
            out.append(("Cookie", clean_cookie))

        out.append(("X-Forwarded-Proto", "https"))
        out.append(("X-Forwarded-For", "127.0.0.1"))
        out.append(("X-AgentTeam-App-Id", spec.id))
        if body_len > 0 or method in ("POST", "PUT", "PATCH"):
            out.append(("Content-Length", str(body_len)))
        return out

    def _build_ws_upstream_headers(
        self,
        spec: MiniAppSpec,
        host: str,
        port: int,
        client_headers: Sequence[tuple[str, str]],
    ) -> list[tuple[str, str]]:
        cookie_values: list[str] = []
        out: list[tuple[str, str]] = [
            ("Host", _format_host_header(host, port)),
        ]
        has_upgrade = False
        has_connection = False

        for raw_k, raw_v in client_headers:
            k = _validate_token_no_crlf(str(raw_k).strip(), "header name")
            v = _validate_token_no_crlf(str(raw_v).strip(), "header value")
            low = k.lower()
            if not low:
                continue
            if low == "cookie":
                cookie_values.append(v)
                continue
            if low in _SENSITIVE_REQUEST_HEADERS or low.startswith("x-agentteam-"):
                continue
            if low in ("keep-alive", "proxy-authenticate", "te", "trailer", "trailers", "transfer-encoding"):
                continue
            if low == "upgrade":
                has_upgrade = True
            elif low == "connection":
                has_connection = True
            out.append((k, v))

        if not has_upgrade:
            out.append(("Upgrade", "websocket"))
        if not has_connection:
            out.append(("Connection", "Upgrade"))

        clean_cookie = _scrub_cookie_header(cookie_values)
        if clean_cookie:
            out.append(("Cookie", clean_cookie))

        out.append(("X-Forwarded-Proto", "https"))
        out.append(("X-Forwarded-For", "127.0.0.1"))
        out.append(("X-AgentTeam-App-Id", spec.id))
        return out

    def _rewrite_response_headers(
        self,
        status: int,
        raw_headers: Sequence[tuple[str, str]],
        host: str,
        port: int,
        *,
        is_websocket: bool = False,
    ) -> tuple[list[tuple[str, str]], bool, int | None]:
        conn_tokens = _connection_header_tokens(raw_headers)
        is_chunked = False
        content_length: int | None = None
        out: list[tuple[str, str]] = []

        for k, v in raw_headers:
            low = k.lower()
            if low == "transfer-encoding":
                if "chunked" in v.lower():
                    is_chunked = True
                continue
            if low == "content-length":
                try:
                    content_length = int(v.strip())
                except ValueError:
                    content_length = None
                out.append((k, v))
                continue
            if not is_websocket and (low in _HOP_BY_HOP_HEADERS or low in conn_tokens):
                continue
            if low == "set-cookie":
                out.append((k, _strip_set_cookie_domain(v)))
                continue
            if low == "location" and 300 <= status < 400:
                out.append((k, _rewrite_same_upstream_location(v, host, port)))
                continue
            out.append((k, v))

        return out, is_chunked, content_length

    def forward_http(
        self,
        spec: MiniAppSpec,
        *,
        method: str,
        stripped_path_and_query: str,
        headers: Sequence[tuple[str, str]],
        body: bytes = b"",
    ) -> ProxiedHttpResponse:
        started = time.monotonic()
        host, port = self._validate_dial_target(spec)

        verb = _validate_token_no_crlf(method.upper().strip(), "HTTP method")
        if not verb:
            raise MiniAppValidationError("HTTP method is required")
        req_path = _sanitize_request_path(stripped_path_and_query)

        if len(body) > self._max_request_body_bytes:
            raise MiniAppError(
                "Proxy request body exceeds 25 MiB limit",
                code="payload_too_large",
                http_status=413,
                retryable=False,
            )

        if self._supervisor is not None and spec.start_cmd is not None:
            self._supervisor.ensure_running(spec)

        if self._supervisor is not None:
            self._supervisor.track_http_begin(spec.id)

        close_lock = threading.Lock()
        closed_flag = False
        sock: socket.socket | None = None

        def _cleanup() -> None:
            nonlocal closed_flag, sock
            with close_lock:
                if closed_flag:
                    return
                closed_flag = True
                s = sock
                sock = None
            if s is not None:
                try:
                    s.close()
                except OSError:
                    pass
            if self._supervisor is not None:
                self._supervisor.track_http_end(spec.id)

        try:
            sock = _dial_loopback_socket(host, port, self._connect_timeout_sec)
            up_headers = self._build_http_upstream_headers(
                spec,
                host,
                port,
                headers,
                method=verb,
                body_len=len(body),
            )
            head_lines = [f"{verb} {req_path} HTTP/1.1"]
            for k, v in up_headers:
                head_lines.append(f"{k}: {v}")
            raw_req = ("\r\n".join(head_lines) + "\r\n\r\n").encode("iso-8859-1")
            sock.sendall(raw_req)
            if body:
                sock.sendall(body)

            sock.settimeout(self._idle_timeout_sec)
            while True:
                raw_head, excess = _read_response_head_with_excess(sock)
                status, reason, raw_resp_headers = _parse_http_response_head(raw_head)
                if status == 100:
                    continue
                break

            resp_headers, is_chunked, content_length = self._rewrite_response_headers(
                status,
                raw_resp_headers,
                host,
                port,
                is_websocket=False,
            )
            resp_headers_tuple = tuple(resp_headers)

            active_sock = sock
            assert active_sock is not None

            def _body_generator() -> Iterator[bytes]:
                try:
                    if verb == "HEAD" or status in (204, 304) or (100 <= status < 200):
                        return
                    if is_chunked:
                        yield from _iter_chunked_body(active_sock, excess)
                    elif content_length is not None:
                        yield from _iter_fixed_length_body(active_sock, excess, content_length)
                    else:
                        if excess:
                            yield excess
                        while True:
                            chunk = active_sock.recv(_READ_CHUNK_BYTES)
                            if not chunk:
                                break
                            yield chunk
                finally:
                    _cleanup()

            self._emit_telemetry(
                "at_miniapp_proxy_req",
                {
                    "mode": "proxy",
                    "plane": "lan",
                    "statusBucket": f"{status // 100}xx",
                    "latencyMs": int((time.monotonic() - started) * 1000),
                    "isWebSocket": False,
                },
            )
            return ProxiedHttpResponse(
                status=status,
                reason=reason,
                headers=resp_headers_tuple,
                body_iter=_body_generator(),
                close=_cleanup,
            )
        except BaseException:
            _cleanup()
            raise

    def open_upstream_websocket(
        self,
        spec: MiniAppSpec,
        *,
        stripped_path_and_query: str,
        client_headers: Sequence[tuple[str, str]],
    ) -> tuple[int, list[tuple[str, str]], socket.socket]:
        host, port = self._validate_dial_target(spec)
        req_path = _sanitize_request_path(stripped_path_and_query)

        if self._supervisor is not None and spec.start_cmd is not None:
            self._supervisor.ensure_running(spec)

        sock = _dial_loopback_socket(host, port, self._connect_timeout_sec)
        try:
            up_headers = self._build_ws_upstream_headers(spec, host, port, client_headers)
            lines = [f"GET {req_path} HTTP/1.1"]
            for k, v in up_headers:
                lines.append(f"{k}: {v}")
            raw_req = ("\r\n".join(lines) + "\r\n\r\n").encode("iso-8859-1")
            sock.sendall(raw_req)

            raw_head = _read_response_head_exact(sock)
            status, _reason, raw_resp_headers = _parse_http_response_head(raw_head)
            resp_headers, _, _ = self._rewrite_response_headers(
                status,
                raw_resp_headers,
                host,
                port,
                is_websocket=True,
            )
            sock.settimeout(self._idle_timeout_sec)
            return status, resp_headers, sock
        except BaseException:
            try:
                sock.close()
            except OSError:
                pass
            raise

    def tunnel_websocket(
        self,
        spec: MiniAppSpec,
        *,
        stripped_path_and_query: str,
        client_headers: Sequence[tuple[str, str]],
        client_sock: socket.socket,
    ) -> None:
        started = time.monotonic()
        self._validate_dial_target(spec)
        ws_guard = self._supervisor.track_ws(spec.id) if self._supervisor is not None else nullcontext()
        with ws_guard:
            status, resp_headers, upstream_sock = self.open_upstream_websocket(
                spec,
                stripped_path_and_query=stripped_path_and_query,
                client_headers=client_headers,
            )
            try:
                reason = "Switching Protocols" if status == 101 else "Upstream Response"
                head_lines = [f"HTTP/1.1 {status} {reason}"]
                for k, v in resp_headers:
                    head_lines.append(f"{k}: {v}")
                client_sock.sendall(("\r\n".join(head_lines) + "\r\n\r\n").encode("iso-8859-1"))
                if status != 101:
                    return
                _pump_bidirectional(client_sock, upstream_sock, idle_timeout_sec=self._idle_timeout_sec)
            finally:
                try:
                    upstream_sock.close()
                except OSError:
                    pass
                self._emit_telemetry(
                    "at_miniapp_proxy_req",
                    {
                        "mode": "proxy",
                        "plane": "lan",
                        "statusBucket": f"{status // 100}xx",
                        "latencyMs": int((time.monotonic() - started) * 1000),
                        "isWebSocket": True,
                    },
                )


def _iter_fixed_length_body(sock: socket.socket, excess: bytes, total: int) -> Iterator[bytes]:
    remaining = max(0, total)
    if excess and remaining > 0:
        piece = excess[:remaining]
        remaining -= len(piece)
        yield piece
    while remaining > 0:
        chunk = sock.recv(min(_READ_CHUNK_BYTES, remaining))
        if not chunk:
            break
        remaining -= len(chunk)
        yield chunk


def _iter_chunked_body(sock: socket.socket, excess: bytes) -> Iterator[bytes]:
    buf = bytearray(excess)

    def _read_more() -> bool:
        chunk = sock.recv(_READ_CHUNK_BYTES)
        if not chunk:
            return False
        buf.extend(chunk)
        return True

    while True:
        while b"\r\n" not in buf:
            if not _read_more():
                return
        crlf_idx = buf.find(b"\r\n")
        size_line = bytes(buf[:crlf_idx]).split(b";", 1)[0].strip()
        del buf[: crlf_idx + 2]
        if not size_line:
            continue
        try:
            chunk_size = int(size_line, 16)
        except ValueError:
            return
        if chunk_size == 0:
            return

        remaining = chunk_size
        while remaining > 0:
            if not buf:
                if not _read_more():
                    return
            take = min(remaining, len(buf))
            piece = bytes(buf[:take])
            del buf[:take]
            remaining -= take
            yield piece

        # Consume trailing CRLF after chunk data.
        while len(buf) < 2:
            if not _read_more():
                return
        del buf[:2]


def _pump_bidirectional(
    client_sock: socket.socket,
    upstream_sock: socket.socket,
    *,
    idle_timeout_sec: float,
) -> None:
    """Transparent full-duplex socket pump for RFC 6455 WebSocket frames."""
    last_io = time.monotonic()
    client_eof = False
    upstream_eof = False

    while not (client_eof and upstream_eof):
        rlist: list[socket.socket] = []
        if not client_eof:
            rlist.append(client_sock)
        if not upstream_eof:
            rlist.append(upstream_sock)
        if not rlist:
            break

        remaining = idle_timeout_sec - (time.monotonic() - last_io)
        if remaining <= 0:
            break
        wait_sec = min(1.0, remaining)
        try:
            readable, _, _ = select.select(rlist, [], [], wait_sec)
        except (OSError, ValueError):
            break

        if not readable:
            continue

        for src in readable:
            dst = upstream_sock if src is client_sock else client_sock
            try:
                data = src.recv(16384)
            except OSError:
                return
            if not data:
                if src is client_sock:
                    client_eof = True
                    try:
                        upstream_sock.shutdown(socket.SHUT_WR)
                    except OSError:
                        pass
                else:
                    upstream_eof = True
                    try:
                        client_sock.shutdown(socket.SHUT_WR)
                    except OSError:
                        pass
                continue
            last_io = time.monotonic()
            try:
                dst.sendall(data)
            except OSError:
                return

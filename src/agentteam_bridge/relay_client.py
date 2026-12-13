"""E2EE cloud relay client tunnel for AgentTeam companion nodes.

Maintains an outbound WebSocket connection to a cloud relay endpoint, performs
authenticated forward-secret X25519 rekey handshakes with paired mobile clients,
and multiplexes encrypted HTTP/SSE/WebSocket streams through injected dispatchers.
"""
from __future__ import annotations

import asyncio
import base64
from dataclasses import dataclass, field
from enum import Enum, IntEnum
import hashlib
import hmac
import json
import os
import ssl
import struct
import time
from typing import Any, AsyncIterator, Awaitable, Callable, Mapping, Sequence
from urllib.parse import urlsplit

from agentteam_e2ee.crypto import (
    E2EEError,
    E2EESession,
    FrameType,
    compute_rekey_client_mac,
    compute_rekey_node_mac,
    decode_key_b64,
    derive_session_keys,
    encode_key_b64,
    generate_x25519_keypair,
    resolve_crypto_backend,
    x25519_shared_secret,
)

_WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
_MAX_WS_PAYLOAD_BYTES = 1_048_640
_MAX_HTTP_REQ_BODY_BYTES = 25 * 1024 * 1024
_HTTP_CHUNK_BYTES = 64 * 1024
_RECONNECT_BACKOFF_SECONDS = (1.0, 2.0, 4.0, 8.0, 16.0, 30.0)


class RelayTunnelState(str, Enum):
    DISCONNECTED = "disconnected"
    CONNECTING = "connecting"
    HANDSHAKING = "handshaking"
    CONNECTED = "connected"
    RECONNECTING = "reconnecting"


class _WsOp(IntEnum):
    CONTINUATION = 0x0
    TEXT = 0x1
    BINARY = 0x2
    CLOSE = 0x8
    PING = 0x9
    PONG = 0xA


_CONTROL_OPS = frozenset({int(_WsOp.CLOSE), int(_WsOp.PING), int(_WsOp.PONG)})

HttpDispatchFn = Callable[
    [str, str, Sequence[tuple[str, str]], bytes],
    Awaitable[tuple[int, Sequence[tuple[str, str]], bytes | AsyncIterator[bytes]]],
]
WsDispatchFn = Callable[
    [str, Sequence[tuple[str, str]], Callable[[int, bytes], Awaitable[None]]],
    Awaitable[Callable[[int, bytes], Awaitable[None]]],
]


def _xor_mask(data: bytes, mask_key: bytes) -> bytes:
    n = len(data)
    if n == 0:
        return b""
    repeated = (mask_key * ((n + 3) // 4))[:n]
    return (int.from_bytes(data, "big") ^ int.from_bytes(repeated, "big")).to_bytes(n, "big")


def _encode_client_ws_frame(opcode: int, payload: bytes = b"") -> bytes:
    raw = bytes(payload)
    n = len(raw)
    b0 = 0x80 | (int(opcode) & 0x0F)
    if n < 126:
        head = bytes((b0, 0x80 | n))
    elif n <= 0xFFFF:
        head = struct.pack("!BBH", b0, 0x80 | 126, n)
    else:
        head = struct.pack("!BBQ", b0, 0x80 | 127, n)
    mask_key = os.urandom(4)
    return head + mask_key + _xor_mask(raw, mask_key)


async def _read_server_ws_frame(reader: asyncio.StreamReader) -> tuple[_WsOp, bytes]:
    async def read_one() -> tuple[bool, int, bytes]:
        hdr = await reader.readexactly(2)
        fin = bool(hdr[0] & 0x80)
        if hdr[0] & 0x70:
            raise ConnectionError("Non-zero WebSocket RSV bits")
        op = hdr[0] & 0x0F
        if hdr[1] & 0x80:
            raise ConnectionError("Server WebSocket frame must not be masked")
        ln = hdr[1] & 0x7F
        if ln == 126:
            ln = struct.unpack("!H", await reader.readexactly(2))[0]
        elif ln == 127:
            ln = struct.unpack("!Q", await reader.readexactly(8))[0]
        if ln > _MAX_WS_PAYLOAD_BYTES:
            raise ConnectionError("WebSocket frame exceeds maximum payload size")
        payload = await reader.readexactly(ln) if ln > 0 else b""
        return fin, op, payload

    fin, op, payload = await read_one()
    if fin:
        return _WsOp(op), payload
    if op in _CONTROL_OPS or op == int(_WsOp.CONTINUATION):
        raise ConnectionError("Invalid fragmented WebSocket frame")
    chunks = bytearray(payload)
    while True:
        c_fin, c_op, c_payload = await read_one()
        if c_op != int(_WsOp.CONTINUATION):
            raise ConnectionError("Expected CONTINUATION frame")
        if len(chunks) + len(c_payload) > _MAX_WS_PAYLOAD_BYTES:
            raise ConnectionError("Fragmented WebSocket frame exceeds size limit")
        chunks.extend(c_payload)
        if c_fin:
            return _WsOp(op), bytes(chunks)


@dataclass
class _PendingHttpStream:
    method: str
    path: str
    headers: list[tuple[str, str]]
    body: bytearray = field(default_factory=bytearray)


class RelayClient:
    """Outbound E2EE tunnel client connecting a companion node to a cloud relay."""

    def __init__(
        self,
        *,
        relay_url: str,
        node_id: str,
        relay_token: str,
        node_static_priv: bytes,
        node_static_pub: bytes,
        peer_pubkey_resolver: Callable[[str], bytes | None],
        http_dispatcher: HttpDispatchFn,
        ws_dispatcher: WsDispatchFn | None = None,
        backend: str = "auto",
        clock: Callable[[], float] = time.time,
        sleep_fn: Callable[[float], Awaitable[None]] = asyncio.sleep,
        telemetry_cb: Callable[[str, Mapping[str, Any]], None] | None = None,
        on_state_change: Callable[[str, str, str], None] | None = None,
    ) -> None:
        self._backend = resolve_crypto_backend(backend)
        self._relay_url = relay_url
        self._node_id = node_id
        self._relay_token = relay_token
        self._node_static_priv = bytes(node_static_priv)
        self._node_static_pub = bytes(node_static_pub)
        self._peer_pubkey_resolver = peer_pubkey_resolver
        self._http_dispatcher = http_dispatcher
        self._ws_dispatcher = ws_dispatcher
        self._clock = clock
        self._sleep_fn = sleep_fn
        self._telemetry_cb = telemetry_cb
        self._on_state_change = on_state_change

        self._state: str = RelayTunnelState.DISCONNECTED.value
        self._active_session_epoch: int = 0
        self._active_device_id: str | None = None
        self._session: E2EESession | None = None
        self._closed = False

        self._writer: asyncio.StreamWriter | None = None
        self._write_lock = asyncio.Lock()
        self._http_streams: dict[int, _PendingHttpStream] = {}
        self._ws_streams: dict[int, Callable[[int, bytes], Awaitable[None]]] = {}
        self._bg_tasks: set[asyncio.Task[Any]] = set()
        self._read_task: asyncio.Task[Any] | None = None

    @property
    def state(self) -> str:
        return self._state

    @property
    def active_session_epoch(self) -> int:
        return self._active_session_epoch

    @property
    def active_device_id(self) -> str | None:
        return self._active_device_id

    def _set_state(self, new_state: RelayTunnelState, reason: str = "") -> None:
        old = self._state
        new_val = new_state.value
        if old == new_val:
            return
        self._state = new_val
        if self._on_state_change is not None:
            try:
                self._on_state_change(old, new_val, reason)
            except Exception:
                pass
        if self._telemetry_cb is not None:
            try:
                self._telemetry_cb("at_relay_tunnel_state", {"state": new_val, "reason": reason})
            except Exception:
                pass

    async def _send_ws(self, opcode: _WsOp, payload: bytes = b"") -> None:
        writer = self._writer
        if writer is None or writer.is_closing():
            return
        async with self._write_lock:
            if writer.is_closing():
                return
            writer.write(_encode_client_ws_frame(opcode, payload))
            await writer.drain()

    async def _send_e2ee_frame(self, *, frame_type: FrameType, stream_id: int, plaintext: bytes) -> None:
        session = self._session
        if session is None:
            return
        wire = session.seal_frame(frame_type=frame_type, stream_id=stream_id, plaintext=plaintext)
        await self._send_ws(_WsOp.BINARY, wire)

    async def send_keepalive(self) -> None:
        """Send an encrypted PING_KEEPALIVE frame over the active E2EE session."""
        if self._session is None:
            return
        payload = json.dumps({"tsMs": int(self._clock() * 1000), "pong": False}, separators=(",", ":")).encode("utf-8")
        await self._send_e2ee_frame(frame_type=FrameType.PING_KEEPALIVE, stream_id=0, plaintext=payload)

    async def _connect_ws(self) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        parsed = urlsplit(self._relay_url)
        if parsed.scheme not in ("ws", "wss") or not parsed.hostname:
            raise ValueError(f"Invalid cloud relay WebSocket URL: {self._relay_url!r}")
        host = parsed.hostname
        port = parsed.port or (443 if parsed.scheme == "wss" else 80)
        path = parsed.path or "/ws/node"
        if parsed.query:
            path = f"{path}?{parsed.query}"
        ssl_ctx = ssl.create_default_context() if parsed.scheme == "wss" else None

        reader, writer = await asyncio.open_connection(host, port, ssl=ssl_ctx)
        try:
            ws_key = base64.b64encode(os.urandom(16)).decode("ascii")
            host_header = f"{host}:{port}" if parsed.port else host
            req = (
                f"GET {path} HTTP/1.1\r\n"
                f"Host: {host_header}\r\n"
                "Upgrade: websocket\r\n"
                "Connection: Upgrade\r\n"
                f"Sec-WebSocket-Key: {ws_key}\r\n"
                "Sec-WebSocket-Version: 13\r\n"
                f"Authorization: Bearer {self._relay_token}\r\n"
                f"X-AgentTeam-Node-Id: {self._node_id}\r\n\r\n"
            ).encode("ascii")
            writer.write(req)
            await writer.drain()

            raw_head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=10.0)
            lines = raw_head[:-4].decode("iso-8859-1").split("\r\n")
            status_parts = lines[0].split(" ", 2)
            status = int(status_parts[1]) if len(status_parts) >= 2 else 0
            if status != 101:
                raise ConnectionError(f"Cloud relay rejected WebSocket upgrade with HTTP {status}")
            hdrs: dict[str, str] = {}
            for line in lines[1:]:
                k, sep, v = line.partition(":")
                if sep:
                    hdrs[k.strip().lower()] = v.strip()
            expected_accept = base64.b64encode(
                hashlib.sha1((ws_key + _WS_GUID).encode("ascii")).digest()
            ).decode("ascii")
            if not hmac.compare_digest(hdrs.get("sec-websocket-accept", ""), expected_accept):
                raise ConnectionError("Invalid Sec-WebSocket-Accept from cloud relay")
            return reader, writer
        except Exception:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass
            raise

    async def _handle_control_text(self, text: str) -> None:
        try:
            msg = json.loads(text)
        except Exception:
            return
        if not isinstance(msg, dict):
            return
        msg_type = msg.get("type")
        if msg_type != "rekey_init":
            return
        if msg.get("nodeId") != self._node_id:
            return
        device_id = str(msg.get("deviceId") or "")
        session_epoch = msg.get("sessionEpoch")
        if not device_id or not isinstance(session_epoch, int) or isinstance(session_epoch, bool) or session_epoch < 1:
            return
        client_static_pub = self._peer_pubkey_resolver(device_id)
        if client_static_pub is None:
            return

        try:
            client_eph_pub = decode_key_b64(str(msg.get("clientEphPubB64", "")))
            presented_mac = decode_key_b64(str(msg.get("clientMacB64", "")))
            static_ss = x25519_shared_secret(
                self._node_static_priv, client_static_pub, backend=self._backend
            )
            expected_mac = compute_rekey_client_mac(
                static_ss=static_ss,
                node_id=self._node_id,
                session_epoch=session_epoch,
                client_eph_pub=client_eph_pub,
                client_static_pub=client_static_pub,
                node_static_pub=self._node_static_pub,
            )
            if not hmac.compare_digest(presented_mac, expected_mac):
                return

            node_eph_priv, node_eph_pub = generate_x25519_keypair(backend=self._backend)
            node_mac = compute_rekey_node_mac(
                static_ss=static_ss,
                node_id=self._node_id,
                session_epoch=session_epoch,
                client_eph_pub=client_eph_pub,
                node_eph_pub=node_eph_pub,
                client_static_pub=client_static_pub,
                node_static_pub=self._node_static_pub,
            )
            skeys = derive_session_keys(
                local_static_priv=self._node_static_priv,
                peer_static_pub=client_static_pub,
                local_eph_priv=node_eph_priv,
                peer_eph_pub=client_eph_pub,
                client_eph_pub=client_eph_pub,
                node_eph_pub=node_eph_pub,
                node_id=self._node_id,
                session_epoch=session_epoch,
                backend=self._backend,
            )
            self._session = E2EESession(
                role="node",
                node_id=self._node_id,
                session_epoch=session_epoch,
                key_c2p=skeys.key_c2p,
                key_p2c=skeys.key_p2c,
                backend=self._backend,
            )
            self._active_session_epoch = session_epoch
            self._active_device_id = device_id
            self._http_streams.clear()
            self._ws_streams.clear()
        except E2EEError:
            return

        ack = {
            "type": "rekey_ack",
            "nodeId": self._node_id,
            "deviceId": device_id,
            "sessionEpoch": session_epoch,
            "nodeEphPubB64": encode_key_b64(node_eph_pub),
            "nodeMacB64": encode_key_b64(node_mac),
        }
        await self._send_ws(_WsOp.TEXT, json.dumps(ack, separators=(",", ":")).encode("utf-8"))

    async def _send_stream_close(self, stream_id: int, code: str, message: str = "") -> None:
        payload = json.dumps({"code": code, "message": message}, separators=(",", ":")).encode("utf-8")
        await self._send_e2ee_frame(frame_type=FrameType.STREAM_CLOSE, stream_id=stream_id, plaintext=payload)

    async def close_ws_stream(self, stream_id: int, *, code: str = "closed", reason: str = "") -> None:
        """Remove an active virtual WS stream and send STREAM_CLOSE if session is active."""
        self._ws_streams.pop(stream_id, None)
        if self._session is not None:
            await self._send_stream_close(stream_id, code, reason)

    async def evict_device(self, device_id: str, *, reason: str = "revoked") -> bool:
        """Evict active E2EE session and virtual WS streams if currently bound to device_id."""
        if not device_id or self._active_device_id != device_id or self._session is None:
            return False
        revoked_bytes = json.dumps(
            {"type": "device_revoked", "deviceId": device_id, "reason": str(reason)},
            separators=(",", ":"),
        ).encode("utf-8")
        for sid in list(self._ws_streams.keys()):
            try:
                await self._send_e2ee_frame(
                    frame_type=FrameType.WS_DATA,
                    stream_id=sid,
                    plaintext=bytes((int(_WsOp.TEXT),)) + revoked_bytes,
                )
                await self._send_e2ee_frame(
                    frame_type=FrameType.WS_DATA,
                    stream_id=sid,
                    plaintext=bytes((int(_WsOp.CLOSE),)) + b"\x03\xf0",
                )
                await self._send_stream_close(sid, "device_revoked", str(reason))
            except Exception:
                pass
        self._ws_streams.clear()
        self._http_streams.clear()
        self._session = None
        self._active_device_id = None
        return True

    async def evict_all_sessions(self, *, reason: str = "revoked") -> bool:
        """Evict any active E2EE device session on this relay tunnel."""
        if self._active_device_id:
            return await self.evict_device(self._active_device_id, reason=reason)
        return False

    def _spawn_bg(self, coro: Awaitable[Any]) -> None:
        task = asyncio.create_task(coro)
        self._bg_tasks.add(task)
        task.add_done_callback(self._bg_tasks.discard)

    async def _dispatch_http_stream(self, stream_id: int, req: _PendingHttpStream) -> None:
        try:
            status, res_headers, res_body = await self._http_dispatcher(
                req.method, req.path, req.headers, bytes(req.body)
            )
            hdr_list = [[str(k), str(v)] for k, v in res_headers]
            if isinstance(res_body, (bytes, bytearray)):
                body_bytes = bytes(res_body)
                if not body_bytes:
                    head_json = json.dumps(
                        {"status": int(status), "headers": hdr_list, "endStream": True},
                        separators=(",", ":"),
                    ).encode("utf-8")
                    await self._send_e2ee_frame(
                        frame_type=FrameType.HTTP_RES_HEAD, stream_id=stream_id, plaintext=head_json
                    )
                    return

                head_json = json.dumps(
                    {"status": int(status), "headers": hdr_list, "endStream": False},
                    separators=(",", ":"),
                ).encode("utf-8")
                await self._send_e2ee_frame(
                    frame_type=FrameType.HTTP_RES_HEAD, stream_id=stream_id, plaintext=head_json
                )
                total = len(body_bytes)
                offset = 0
                while offset < total:
                    end = min(offset + _HTTP_CHUNK_BYTES, total)
                    flags = 0x01 if end >= total else 0x00
                    await self._send_e2ee_frame(
                        frame_type=FrameType.HTTP_RES_BODY,
                        stream_id=stream_id,
                        plaintext=bytes((flags,)) + body_bytes[offset:end],
                    )
                    offset = end
            else:
                head_json = json.dumps(
                    {"status": int(status), "headers": hdr_list, "endStream": False},
                    separators=(",", ":"),
                ).encode("utf-8")
                await self._send_e2ee_frame(
                    frame_type=FrameType.HTTP_RES_HEAD, stream_id=stream_id, plaintext=head_json
                )
                async for chunk in res_body:
                    if chunk:
                        await self._send_e2ee_frame(
                            frame_type=FrameType.HTTP_RES_BODY,
                            stream_id=stream_id,
                            plaintext=b"\x00" + bytes(chunk),
                        )
                await self._send_e2ee_frame(
                    frame_type=FrameType.HTTP_RES_BODY,
                    stream_id=stream_id,
                    plaintext=b"\x01",
                )
        except asyncio.CancelledError:
            raise
        except Exception:
            await self._send_stream_close(stream_id, "upstream_error", "HTTP dispatch failed")

    async def _open_ws_stream(
        self,
        stream_id: int,
        path: str,
        headers: list[tuple[str, str]],
    ) -> None:
        if self._ws_dispatcher is None:
            head_json = json.dumps(
                {"status": 501, "headers": [], "endStream": True},
                separators=(",", ":"),
            ).encode("utf-8")
            await self._send_e2ee_frame(
                frame_type=FrameType.HTTP_RES_HEAD, stream_id=stream_id, plaintext=head_json
            )
            return

        async def send_cb(opcode: int, payload: bytes) -> None:
            await self._send_e2ee_frame(
                frame_type=FrameType.WS_DATA,
                stream_id=stream_id,
                plaintext=bytes((int(opcode) & 0xFF,)) + bytes(payload),
            )

        setattr(send_cb, "stream_id", stream_id)

        try:
            on_client_frame = await self._ws_dispatcher(path, headers, send_cb)
        except Exception:
            await self._send_stream_close(stream_id, "upstream_error", "WebSocket upstream failed")
            return

        self._ws_streams[stream_id] = on_client_frame
        head_json = json.dumps(
            {
                "status": 101,
                "headers": [["upgrade", "websocket"], ["connection", "Upgrade"]],
                "endStream": False,
            },
            separators=(",", ":"),
        ).encode("utf-8")
        await self._send_e2ee_frame(
            frame_type=FrameType.HTTP_RES_HEAD, stream_id=stream_id, plaintext=head_json
        )

    async def _handle_e2ee_binary(self, wire_frame: bytes) -> None:
        session = self._session
        if session is None:
            return
        try:
            hdr, pt = session.open_frame(wire_frame)
        except E2EEError:
            return

        ft = FrameType(hdr.frame_type)
        sid = hdr.stream_id
        if ft == FrameType.PING_KEEPALIVE:
            try:
                ping = json.loads(pt.decode("utf-8"))
            except Exception:
                return
            if isinstance(ping, dict) and not ping.get("pong"):
                pong = json.dumps(
                    {"tsMs": int(self._clock() * 1000), "pong": True},
                    separators=(",", ":"),
                ).encode("utf-8")
                await self._send_e2ee_frame(frame_type=FrameType.PING_KEEPALIVE, stream_id=0, plaintext=pong)
            return

        if ft == FrameType.HTTP_REQ_HEAD:
            try:
                meta = json.loads(pt.decode("utf-8"))
            except Exception:
                await self._send_stream_close(sid, "upstream_error", "Invalid HTTP_REQ_HEAD JSON")
                return
            method = str(meta.get("method") or "GET").upper()
            path = str(meta.get("path") or "/")
            raw_hdrs = meta.get("headers") or []
            headers: list[tuple[str, str]] = [
                (str(pair[0]), str(pair[1]))
                for pair in raw_hdrs
                if isinstance(pair, (list, tuple)) and len(pair) == 2
            ]
            end_stream = bool(meta.get("endStream", False))
            is_ws_upgrade = any(k.lower() == "upgrade" and v.lower() == "websocket" for k, v in headers)
            if is_ws_upgrade:
                await self._open_ws_stream(sid, path, headers)
                return
            req = _PendingHttpStream(method=method, path=path, headers=headers)
            if end_stream:
                self._spawn_bg(self._dispatch_http_stream(sid, req))
            else:
                self._http_streams[sid] = req
            return

        if ft == FrameType.HTTP_REQ_BODY:
            if not pt:
                return
            req = self._http_streams.get(sid)
            if req is None:
                return
            flags = pt[0]
            chunk = pt[1:]
            if len(req.body) + len(chunk) > _MAX_HTTP_REQ_BODY_BYTES:
                self._http_streams.pop(sid, None)
                await self._send_stream_close(sid, "payload_too_large", "Request body exceeds 25 MiB")
                return
            req.body.extend(chunk)
            if flags & 0x01:
                self._http_streams.pop(sid, None)
                self._spawn_bg(self._dispatch_http_stream(sid, req))
            return

        if ft == FrameType.WS_DATA:
            if not pt:
                return
            ws_handler = self._ws_streams.get(sid)
            if ws_handler is None:
                return
            ws_opcode = pt[0]
            ws_payload = pt[1:]
            try:
                await ws_handler(ws_opcode, ws_payload)
            except Exception:
                self._ws_streams.pop(sid, None)
                await self._send_stream_close(sid, "upstream_error", "WebSocket handler error")
                return
            if ws_opcode == int(_WsOp.CLOSE):
                self._ws_streams.pop(sid, None)
            return

        if ft == FrameType.STREAM_CLOSE:
            self._http_streams.pop(sid, None)
            ws_handler = self._ws_streams.pop(sid, None)
            if ws_handler is not None:
                try:
                    await ws_handler(int(_WsOp.CLOSE), b"")
                except Exception:
                    pass

    async def run_once(self) -> None:
        """Run a single connection lifecycle against the cloud relay until close or disconnect."""
        if self._closed:
            return
        self._set_state(RelayTunnelState.CONNECTING, "dialing")
        reader, writer = await self._connect_ws()
        self._writer = writer
        self._set_state(RelayTunnelState.CONNECTED, "ws_upgraded")
        self._read_task = asyncio.current_task()
        try:
            while not self._closed:
                op, payload = await _read_server_ws_frame(reader)
                if op == _WsOp.PING:
                    await self._send_ws(_WsOp.PONG, payload)
                elif op == _WsOp.PONG:
                    continue
                elif op == _WsOp.CLOSE:
                    await self._send_ws(_WsOp.CLOSE, b"")
                    break
                elif op == _WsOp.TEXT:
                    await self._handle_control_text(payload.decode("utf-8", errors="replace"))
                elif op == _WsOp.BINARY:
                    await self._handle_e2ee_binary(payload)
        except (asyncio.IncompleteReadError, ConnectionError, asyncio.CancelledError):
            pass
        finally:
            self._read_task = None
            for task in list(self._bg_tasks):
                task.cancel()
            if self._bg_tasks:
                await asyncio.gather(*self._bg_tasks, return_exceptions=True)
            self._bg_tasks.clear()
            self._http_streams.clear()
            for ws_handler in list(self._ws_streams.values()):
                try:
                    await ws_handler(int(_WsOp.CLOSE), b"")
                except Exception:
                    pass
            self._ws_streams.clear()
            self._session = None
            self._active_device_id = None
            self._writer = None
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass
            self._set_state(RelayTunnelState.DISCONNECTED, "closed" if self._closed else "disconnected")

    async def run_forever(self) -> None:
        """Self-healing reconnect loop with exponential backoff (1 -> 2 -> 4 -> 8 -> 16 -> 30s)."""
        backoff_idx = 0
        while not self._closed:
            connected_once = False
            orig_cb = self._on_state_change

            def _track(old: str, new: str, reason: str) -> None:
                nonlocal connected_once
                if new == RelayTunnelState.CONNECTED.value:
                    connected_once = True
                if orig_cb is not None:
                    orig_cb(old, new, reason)

            self._on_state_change = _track
            try:
                await self.run_once()
            except Exception:
                pass
            finally:
                self._on_state_change = orig_cb

            if self._closed:
                break
            if connected_once:
                backoff_idx = 0
            delay = _RECONNECT_BACKOFF_SECONDS[min(backoff_idx, len(_RECONNECT_BACKOFF_SECONDS) - 1)]
            backoff_idx = min(backoff_idx + 1, len(_RECONNECT_BACKOFF_SECONDS) - 1)
            self._set_state(RelayTunnelState.RECONNECTING, f"backoff_{int(delay)}s")
            try:
                await self._sleep_fn(delay)
            except asyncio.CancelledError:
                break

    async def close(self) -> None:
        """Close the relay tunnel cleanly and release all stream state."""
        self._closed = True
        writer = self._writer
        if writer is not None and not writer.is_closing():
            try:
                await self._send_ws(_WsOp.CLOSE, b"")
            except Exception:
                pass
            try:
                writer.close()
            except Exception:
                pass
        if self._read_task is not None and not self._read_task.done():
            self._read_task.cancel()
        for task in list(self._bg_tasks):
            task.cancel()

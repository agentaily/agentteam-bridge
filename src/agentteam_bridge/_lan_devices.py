"""Per-device WebSocket connection registry and self-revocation handler for LanServer."""
from __future__ import annotations

import inspect
import json
import socket
import threading
from typing import Any, Callable, Mapping

from ._http_common import encode_ws_frame, encode_ws_text_json, json_response_tuple
from .store import CompanionStore

_WS_CLOSE_POLICY_VIOLATION = b"\x03\xf0"  # RFC 6455 close code 1008


class _WsClientConn:
    __slots__ = ("device_id", "sock", "lock")

    def __init__(self, device_id: str, sock: socket.socket) -> None:
        self.device_id = str(device_id)
        self.sock = sock
        self.lock = threading.Lock()


class _VirtualWsConn:
    __slots__ = ("device_id", "stream_id", "send_text_fn", "close_fn")

    def __init__(
        self,
        device_id: str,
        stream_id: str,
        send_text_fn: Callable[[str], None],
        close_fn: Callable[[str], None],
    ) -> None:
        self.device_id = str(device_id)
        self.stream_id = str(stream_id)
        self.send_text_fn = send_text_fn
        self.close_fn = close_fn


class WsClientRegistry:
    """Thread-safe registry tracking LAN TCP and Relay virtual WebSocket clients per device."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._lan_clients: list[_WsClientConn] = []
        self._virtual_clients: dict[str, _VirtualWsConn] = {}

    def register_lan(self, device_id: str, sock: socket.socket) -> _WsClientConn:
        conn = _WsClientConn(device_id, sock)
        with self._lock:
            self._lan_clients.append(conn)
        return conn

    def unregister_lan(self, conn: _WsClientConn) -> None:
        with self._lock:
            if conn in self._lan_clients:
                self._lan_clients.remove(conn)

    def register_virtual(
        self,
        device_id: str,
        stream_id: str,
        send_text_fn: Callable[[str], None],
        close_fn: Callable[[str], None],
    ) -> None:
        vconn = _VirtualWsConn(device_id, stream_id, send_text_fn, close_fn)
        with self._lock:
            self._virtual_clients[vconn.stream_id] = vconn

    def unregister_virtual(self, stream_id: str) -> None:
        with self._lock:
            self._virtual_clients.pop(str(stream_id), None)

    def active_count_for_device(self, device_id: str) -> int:
        target = str(device_id)
        with self._lock:
            lan_cnt = sum(1 for c in self._lan_clients if c.device_id == target)
            virt_cnt = sum(1 for v in self._virtual_clients.values() if v.device_id == target)
            return lan_cnt + virt_cnt

    def broadcast_json(self, payload: Mapping[str, Any]) -> int:
        lan_frame = encode_ws_text_json(payload)
        text_json = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
        with self._lock:
            lan_snapshot = list(self._lan_clients)
            virt_snapshot = list(self._virtual_clients.values())

        sent = 0
        dead_lan: list[_WsClientConn] = []
        for client in lan_snapshot:
            try:
                with client.lock:
                    client.sock.sendall(lan_frame)
                sent += 1
            except OSError:
                dead_lan.append(client)

        dead_virt: list[str] = []
        for vconn in virt_snapshot:
            try:
                vconn.send_text_fn(text_json)
                sent += 1
            except Exception:
                dead_virt.append(vconn.stream_id)

        if dead_lan or dead_virt:
            with self._lock:
                for client in dead_lan:
                    if client in self._lan_clients:
                        self._lan_clients.remove(client)
                for sid in dead_virt:
                    self._virtual_clients.pop(sid, None)
        return sent

    @staticmethod
    def _terminate_lan(client: _WsClientConn, revoked_frame: bytes, close_frame: bytes) -> None:
        try:
            with client.lock:
                client.sock.sendall(revoked_frame)
                client.sock.sendall(close_frame)
        except OSError:
            pass
        try:
            client.sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        try:
            client.sock.close()
        except OSError:
            pass

    @staticmethod
    def _terminate_virtual(vconn: _VirtualWsConn, revoked_json: str, reason: str) -> None:
        try:
            vconn.send_text_fn(revoked_json)
        except Exception:
            pass
        try:
            vconn.close_fn(reason)
        except Exception:
            pass

    def disconnect_device(self, device_id: str, *, reason: str = "revoked") -> int:
        target = str(device_id)
        with self._lock:
            matched_lan = [c for c in self._lan_clients if c.device_id == target]
            if matched_lan:
                self._lan_clients = [c for c in self._lan_clients if c.device_id != target]
            matched_virt = [v for v in self._virtual_clients.values() if v.device_id == target]
            for v in matched_virt:
                self._virtual_clients.pop(v.stream_id, None)

        if not matched_lan and not matched_virt:
            return 0

        event = {"type": "device_revoked", "deviceId": target, "reason": str(reason)}
        revoked_frame = encode_ws_text_json(event)
        close_frame = encode_ws_frame(0x08, _WS_CLOSE_POLICY_VIOLATION)
        revoked_json = json.dumps(event, ensure_ascii=False, separators=(",", ":"))

        for client in matched_lan:
            self._terminate_lan(client, revoked_frame, close_frame)
        for vconn in matched_virt:
            self._terminate_virtual(vconn, revoked_json, str(reason))
        return len(matched_lan) + len(matched_virt)

    def disconnect_all(self, *, reason: str = "revoked") -> int:
        with self._lock:
            device_ids = {c.device_id for c in self._lan_clients} | {
                v.device_id for v in self._virtual_clients.values()
            }
        total = 0
        for did in sorted(device_ids):
            total += self.disconnect_device(did, reason=reason)
        return total

    def close_all_sockets(self) -> None:
        with self._lock:
            lan_snapshot = list(self._lan_clients)
            self._lan_clients.clear()
            self._virtual_clients.clear()
        for client in lan_snapshot:
            try:
                client.sock.close()
            except OSError:
                pass


def has_active_paired_devices(store: CompanionStore) -> bool:
    """Return True if at least one paired device remains active."""
    return any(d.get("status") == "active" for d in store.list_paired_devices())


def reset_adapter_session(adapter: Any, conversation_id: str | None = None) -> None:
    """Reset adapter session, tolerating legacy 0-arg reset_session() implementations."""
    if adapter is None or not hasattr(adapter, "reset_session"):
        return
    fn = adapter.reset_session
    if conversation_id is None:
        fn()
        return
    try:
        sig = inspect.signature(fn)
        accepts_arg = any(
            p.kind in (
                inspect.Parameter.POSITIONAL_ONLY,
                inspect.Parameter.POSITIONAL_OR_KEYWORD,
                inspect.Parameter.VAR_POSITIONAL,
            )
            for p in sig.parameters.values()
        )
    except (TypeError, ValueError):
        accepts_arg = False
    if accepts_arg:
        fn(conversation_id)
    else:
        fn()


def handle_device_self_revoke(
    store: CompanionStore,
    ws_registry: WsClientRegistry,
    device_id: str,
    *,
    relay_bridge: Any = None,
    adapter: Any = None,
    defer_relay_sec: float = 0.05,
) -> tuple[int, list[tuple[str, str]], bytes]:
    """Revoke authenticated caller device, evict active WS streams, and schedule Relay disconnect."""
    store.revoke_device(device_id)
    ws_registry.disconnect_device(device_id, reason="revoked")
    if relay_bridge is not None and hasattr(relay_bridge, "disconnect_device"):
        try:
            relay_bridge.disconnect_device(device_id, defer_sec=defer_relay_sec)
        except Exception:
            pass
    if adapter is not None and not has_active_paired_devices(store):
        reset_adapter_session(adapter)
        store.clear_binding_cli_session_id(None)
    return json_response_tuple(
        200,
        {
            "ok": True,
            "deviceId": str(device_id),
            "revoked": True,
        },
    )


__all__ = [
    "WsClientRegistry",
    "handle_device_self_revoke",
    "has_active_paired_devices",
    "reset_adapter_session",
]

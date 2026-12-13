"""Background RelayClient runner bridging E2EE virtual HTTP and WebSocket streams to LanServer."""
from __future__ import annotations

import asyncio
import base64
import threading
import time
from typing import Any, Awaitable, Callable, Sequence
from urllib.parse import urlsplit
import uuid

from .config import ConfigStore, check_duplicate_sensitive_headers
from .lan_server import LanServer
from .relay_client import RelayClient
from .store import CompanionStore
from .telemetry import ZeroPIITelemetry


class CompanionRelayRunner:
    """Runs RelayClient in a dedicated daemon event-loop thread and bridges LanServer HTTP/WS."""

    def __init__(
        self,
        *,
        config_store: ConfigStore,
        store: CompanionStore,
        lan_server: LanServer,
        telemetry: ZeroPIITelemetry | None = None,
        relay_url: str = "",
        relay_token: str = "",
        relay_client_factory: Callable[..., RelayClient] | None = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._config_store = config_store
        self._store = store
        self._lan_server = lan_server
        self._telemetry = telemetry
        self._explicit_relay_url = str(relay_url or "").strip()
        self._explicit_relay_token = str(relay_token or "").strip()
        self._relay_client_factory = relay_client_factory
        self._clock = clock

        self._lock = threading.Lock()
        self._state: str = "disabled"
        self._loop: asyncio.AbstractEventLoop | None = None
        self._thread: threading.Thread | None = None
        self._client: RelayClient | None = None
        self._run_task: asyncio.Task[Any] | None = None
        self._ready_event = threading.Event()
        self._registered_virtual_ids: set[str] = set()

    def _resolve_relay_credentials(self) -> tuple[str, str]:
        url = self._explicit_relay_url
        token = self._explicit_relay_token
        if not url or not token:
            try:
                cfg = self._config_store.load()
                if not url:
                    url = str(cfg.relay_url or "").strip()
                if not token:
                    token = str(cfg.relay_token or "").strip()
            except Exception:
                pass
        return url, token

    @property
    def state(self) -> str:
        with self._lock:
            return self._state

    @property
    def is_connected(self) -> bool:
        return self.state == "connected"

    @property
    def active_device_id(self) -> str | None:
        client = self._client
        return client.active_device_id if client is not None else None

    def _peer_pubkey_resolver(self, device_id: str) -> bytes | None:
        dev = self._store.get_active_device(device_id)
        if dev is None:
            return None
        raw_b64 = str(dev.get("x25519_pubkey_b64") or "").strip()
        if not raw_b64:
            return None
        try:
            return base64.b64decode(raw_b64.encode("ascii"), validate=True)
        except Exception:
            return None

    def _on_state_change(self, _old: str, new_state: str, _reason: str) -> None:
        with self._lock:
            self._state = str(new_state)
        self._lan_server.set_relay_connected(new_state == "connected")

    async def _dispatch_http(
        self,
        method: str,
        path: str,
        headers: Sequence[tuple[str, str]],
        body: bytes,
    ) -> tuple[int, Sequence[tuple[str, str]], bytes]:
        return await asyncio.to_thread(
            self._lan_server.dispatch_virtual_request,
            method,
            path,
            headers,
            body,
        )

    async def _dispatch_ws(
        self,
        path: str,
        headers: Sequence[tuple[str, str]],
        send_cb: Callable[[int, bytes], Awaitable[None]],
    ) -> Callable[[int, bytes], Awaitable[None]]:
        split = urlsplit(path)
        if split.path != "/api/v1/ws":
            raise ValueError(f"Unsupported virtual WebSocket path: {split.path!r}")
        check_duplicate_sensitive_headers(headers)
        device_id, _ = self._lan_server.authenticate_bearer(headers)

        loop = asyncio.get_running_loop()
        v_sid = f"relay_ws_{uuid.uuid4().hex[:12]}"
        numeric_sid = getattr(send_cb, "stream_id", None)

        def _send_text(text: str) -> None:
            if loop.is_closed():
                return
            fut = asyncio.run_coroutine_threadsafe(send_cb(1, text.encode("utf-8")), loop)
            if threading.current_thread() is not self._thread:
                fut.result(timeout=2.0)

        def _close_virtual(reason: str) -> None:
            with self._lock:
                self._registered_virtual_ids.discard(v_sid)
            if loop.is_closed():
                return

            async def _do_close() -> None:
                client = self._client
                if client is not None and isinstance(numeric_sid, int):
                    try:
                        await client.close_ws_stream(numeric_sid, code="device_revoked", reason=reason)
                    except Exception:
                        pass
                else:
                    try:
                        await send_cb(0x08, b"\x03\xf0")
                    except Exception:
                        pass

            fut = asyncio.run_coroutine_threadsafe(_do_close(), loop)
            if threading.current_thread() is not self._thread:
                try:
                    fut.result(timeout=2.0)
                except Exception:
                    pass

        self._lan_server.ws_registry.register_virtual(device_id, v_sid, _send_text, _close_virtual)
        with self._lock:
            self._registered_virtual_ids.add(v_sid)

        async def _on_client_frame(opcode: int, payload: bytes) -> None:
            if opcode == 0x09:
                await send_cb(0x0A, payload)
            elif opcode == 0x08:
                with self._lock:
                    self._registered_virtual_ids.discard(v_sid)
                self._lan_server.ws_registry.unregister_virtual(v_sid)

        return _on_client_frame

    def _cleanup_virtual_ws(self) -> None:
        with self._lock:
            vids = list(self._registered_virtual_ids)
            self._registered_virtual_ids.clear()
        for vid in vids:
            self._lan_server.ws_registry.unregister_virtual(vid)

    def _run_thread(self, relay_url: str, relay_token: str) -> None:
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        self._loop = loop
        try:
            cfg = self._config_store.load()
            node_priv = base64.b64decode(cfg.node_x25519_priv_b64.encode("ascii"), validate=True)
            node_pub = base64.b64decode(cfg.node_x25519_pub_b64.encode("ascii"), validate=True)
            factory = self._relay_client_factory or RelayClient
            telemetry_cb = self._telemetry.emit if self._telemetry is not None else None
            self._client = factory(
                relay_url=relay_url,
                node_id=cfg.node_id,
                relay_token=relay_token,
                node_static_priv=node_priv,
                node_static_pub=node_pub,
                peer_pubkey_resolver=self._peer_pubkey_resolver,
                http_dispatcher=self._dispatch_http,
                ws_dispatcher=self._dispatch_ws,
                clock=self._clock,
                telemetry_cb=telemetry_cb,
                on_state_change=self._on_state_change,
            )

            async def _main() -> None:
                assert self._client is not None
                self._run_task = asyncio.current_task()
                self._ready_event.set()
                await self._client.run_forever()

            loop.run_until_complete(_main())
        except Exception:
            self._ready_event.set()
        finally:
            self._cleanup_virtual_ws()
            self._lan_server.set_relay_connected(False)
            with self._lock:
                if self._state != "disabled":
                    self._state = "disconnected"
            try:
                pending = asyncio.all_tasks(loop)
                for task in pending:
                    task.cancel()
                if pending:
                    loop.run_until_complete(asyncio.gather(*pending, return_exceptions=True))
            except Exception:
                pass
            loop.close()
            self._loop = None
            self._run_task = None

    def start(self) -> bool:
        url, token = self._resolve_relay_credentials()
        if not url or not token:
            with self._lock:
                self._state = "disabled"
            self._lan_server.set_relay_connected(False)
            return False
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return True
            self._state = "disconnected"
        self._ready_event.clear()
        self._thread = threading.Thread(
            target=self._run_thread,
            args=(url, token),
            name="agentteam-relay-runner",
            daemon=True,
        )
        self._thread.start()
        self._ready_event.wait(timeout=5.0)
        return True

    def stop(self, timeout: float = 5.0) -> None:
        loop = self._loop
        client = self._client
        if loop is not None and not loop.is_closed() and loop.is_running():
            async def _shutdown() -> None:
                if client is not None:
                    await client.close()
                if self._run_task is not None and not self._run_task.done():
                    self._run_task.cancel()

            try:
                asyncio.run_coroutine_threadsafe(_shutdown(), loop).result(timeout=min(3.0, timeout))
            except Exception:
                pass
        thread = self._thread
        if thread is not None and thread.is_alive():
            thread.join(timeout=timeout)
        self._thread = None
        self._client = None
        self._cleanup_virtual_ws()
        self._lan_server.set_relay_connected(False)

    def disconnect_device(self, device_id: str, *, defer_sec: float = 0.0) -> bool:
        loop = self._loop
        client = self._client
        if loop is None or client is None or loop.is_closed() or not loop.is_running():
            return False
        if defer_sec > 0.0:
            was_active = client.active_device_id == device_id

            async def _deferred() -> None:
                await asyncio.sleep(float(defer_sec))
                await client.evict_device(device_id, reason="revoked")

            asyncio.run_coroutine_threadsafe(_deferred(), loop)
            return was_active
        fut = asyncio.run_coroutine_threadsafe(client.evict_device(device_id, reason="revoked"), loop)
        try:
            return bool(fut.result(timeout=3.0))
        except Exception:
            return False

    def disconnect_all(self) -> bool:
        loop = self._loop
        client = self._client
        if loop is None or client is None or loop.is_closed() or not loop.is_running():
            return False
        fut = asyncio.run_coroutine_threadsafe(client.evict_all_sessions(reason="revoked"), loop)
        try:
            return bool(fut.result(timeout=3.0))
        except Exception:
            return False


__all__ = ["CompanionRelayRunner"]

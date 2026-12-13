"""Strict loopback-only webhook push and long-poll pull adapter (SSRF-hardened)."""
from __future__ import annotations

from collections import deque
import http.client
import json
import threading
import time
from typing import Any, Callable, Mapping
from urllib.parse import urlsplit

from .base import AdapterDeliveryAck, AdapterKind, InboundTurnTask

DEFAULT_FORBIDDEN_PORTS: frozenset[int] = frozenset({47890, 47891})


def validate_loopback_webhook_url(
    raw_url: str,
    *,
    forbidden_ports: frozenset[int] = DEFAULT_FORBIDDEN_PORTS,
) -> tuple[str, int, str]:
    """Validate strict http://127.0.0.1:<port>/... or http://[::1]:<port>/... URL."""
    if not isinstance(raw_url, str) or not raw_url.strip():
        raise ValueError("webhook_url must be a non-empty string")
    val = raw_url.strip()
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in val):
        raise ValueError("webhook_url contains control characters")
    parsed = urlsplit(val)
    if parsed.scheme != "http":
        raise ValueError("webhook_url must use plain http:// loopback scheme")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise ValueError("webhook_url forbids userinfo")
    if parsed.fragment:
        raise ValueError("webhook_url forbids fragment")
    host = parsed.hostname
    if host not in ("127.0.0.1", "::1"):
        raise ValueError(f"webhook_url host must be exact loopback 127.0.0.1 or ::1, got {host!r}")
    port = parsed.port
    if port is None or not (1024 <= port <= 65535):
        raise ValueError("webhook_url port must be explicit in 1024..65535")
    if port in forbidden_ports:
        raise ValueError(f"webhook_url forbids self-referential port {port}")
    path = parsed.path or "/"
    if not path.startswith("/"):
        path = "/" + path
    if parsed.query:
        path = f"{path}?{parsed.query}"
    return host, port, path


class WebhookPullAdapter:
    """Delivers turns via strict loopback HTTP webhook push and/or instant-wake long-poll inbox."""

    kind: AdapterKind = "webhook_pull"

    def __init__(
        self,
        *,
        webhook_url: str = "",
        webhook_token: str = "",
        max_queue: int = 256,
        clock: Callable[[], float] = time.time,
        forbidden_ports: frozenset[int] = DEFAULT_FORBIDDEN_PORTS,
    ) -> None:
        self._webhook_url = str(webhook_url or "").strip()
        self._webhook_token = str(webhook_token or "").strip()
        self._forbidden_ports = frozenset(forbidden_ports)
        if self._webhook_url:
            validate_loopback_webhook_url(self._webhook_url, forbidden_ports=self._forbidden_ports)
        self._max_queue = max(1, int(max_queue))
        self._clock = clock
        self._cond = threading.Condition()
        self._queue: deque[dict[str, Any]] = deque()
        self._inflight: dict[str, dict[str, Any]] = {}

    def _serialize_task(self, task: InboundTurnTask) -> dict[str, Any]:
        return {
            "invocationId": task.invocation_id,
            "conversationId": task.conversation_id,
            "userMsgId": task.user_msg_id,
            "clientMsgId": task.client_msg_id,
            "text": task.text,
            "mediaLocalPaths": list(task.media_local_paths),
            "attachedSkill": dict(task.attached_skill) if task.attached_skill is not None else None,
            "resetGeneration": int(task.reset_generation),
            "replyToMsgId": task.reply_to_msg_id,
            "quotedRef": dict(task.quoted_ref) if task.quoted_ref is not None else None,
        }

    def _push_webhook(self, payload: dict[str, Any]) -> None:
        host, port, path = validate_loopback_webhook_url(
            self._webhook_url,
            forbidden_ports=self._forbidden_ports,
        )
        body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        headers = {
            "Content-Type": "application/json",
            "Content-Length": str(len(body)),
            "Connection": "close",
        }
        if self._webhook_token:
            headers["X-AgentTeam-Webhook-Token"] = self._webhook_token
        conn = http.client.HTTPConnection(host, port, timeout=5.0)
        try:
            conn.request("POST", path, body=body, headers=headers)
            resp = conn.getresponse()
            resp.read(4096)
            if 300 <= resp.status < 400:
                raise ValueError("Webhook 3xx redirects are forbidden")
        finally:
            conn.close()

    def detect(self) -> tuple[bool, str]:
        if self._webhook_url:
            return True, "webhook_pull ready (loopback push + pull)"
        return True, "webhook_pull ready (pull mode)"

    def deliver(self, task: InboundTurnTask, *, sync_wait_sec: float = 25.0) -> AdapterDeliveryAck:
        item = self._serialize_task(task)
        inv_id = str(item["invocationId"])
        with self._cond:
            if inv_id in self._inflight or any(it.get("invocationId") == inv_id for it in self._queue):
                return AdapterDeliveryAck(accepted=True, mode="async_pending")
        if self._webhook_url:
            try:
                self._push_webhook(item)
            except Exception:
                return AdapterDeliveryAck(accepted=False, mode="rejected", error_code="upstream_unavailable")
        with self._cond:
            if inv_id in self._inflight or any(it.get("invocationId") == inv_id for it in self._queue):
                return AdapterDeliveryAck(accepted=True, mode="async_pending")
            if len(self._queue) >= self._max_queue:
                self._queue.popleft()
            self._queue.append(item)
            self._cond.notify_all()
        return AdapterDeliveryAck(accepted=True, mode="async_pending")

    def pull(
        self,
        *,
        wait_sec: float = 25.0,
        conversation_id: str | None = None,
    ) -> list[dict[str, Any]]:
        clamped_wait = max(0.0, min(60.0, float(wait_sec)))
        target_cid = str(conversation_id).strip() if conversation_id else None
        deadline = time.monotonic() + clamped_wait
        with self._cond:
            def _has_match() -> bool:
                if not target_cid:
                    return bool(self._queue)
                return any(it.get("conversationId") == target_cid for it in self._queue)

            while not _has_match():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return []
                self._cond.wait(timeout=remaining)
            items: list[dict[str, Any]] = []
            if not target_cid:
                while self._queue:
                    it = self._queue.popleft()
                    self._inflight[str(it["invocationId"])] = it
                    items.append(dict(it))
            else:
                remaining_q: deque[dict[str, Any]] = deque()
                while self._queue:
                    it = self._queue.popleft()
                    if it.get("conversationId") == target_cid:
                        self._inflight[str(it["invocationId"])] = it
                        items.append(dict(it))
                    else:
                        remaining_q.append(it)
                self._queue = remaining_q
            return items

    def ack(self, invocation_id: str) -> bool:
        with self._cond:
            return self._inflight.pop(str(invocation_id), None) is not None

    def cancel(self, invocation_id: str) -> bool:
        with self._cond:
            before = len(self._queue)
            self._queue = deque(it for it in self._queue if it.get("invocationId") != invocation_id)
            removed = len(self._queue) < before or (self._inflight.pop(invocation_id, None) is not None)
            return removed

    def reset_session(self, conversation_id: str | None = None) -> None:
        target_cid = str(conversation_id).strip() if conversation_id else None
        with self._cond:
            if not target_cid:
                self._queue.clear()
                self._inflight.clear()
            else:
                self._queue = deque(it for it in self._queue if it.get("conversationId") != target_cid)
                for inv_id in [k for k, v in self._inflight.items() if v.get("conversationId") == target_cid]:
                    self._inflight.pop(inv_id, None)
            self._cond.notify_all()

    def health(self) -> Mapping[str, Any]:
        with self._cond:
            return {
                "ok": True,
                "kind": self.kind,
                "queued": len(self._queue),
                "inflight": len(self._inflight),
                "pushConfigured": bool(self._webhook_url),
            }

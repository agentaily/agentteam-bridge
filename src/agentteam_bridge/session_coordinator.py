"""Per-session single-concurrency dual-priority FIFO scheduler & explicit terminal handoff."""
from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
import re
import shlex
import sys
import threading
import time
from typing import Any, Callable, Literal, Mapping
import uuid

from agentteam_adapters._cli_events import build_interactive_resume_argv
from agentteam_adapters.base import AdapterDeliveryAck, AgentAdapter, InboundTurnTask
from agentteam_adapters.session_store import validate_conversation_id, validate_session_id

from .config import CompanionConflictError, CompanionError, CompanionValidationError
from .events_ingest import InboundEventEnvelope

MAX_EVENT_QUEUE_SIZE: int = 128
USER_RESERVED_SLOTS: int = 16
MAX_USER_CALLER_WAIT_SEC: float = 30.0


@dataclass
class _QueueItem:
    kind: Literal["user", "external_event"]
    task: InboundTurnTask
    sync_wait_sec: float = 25.0
    done_event: threading.Event = field(default_factory=threading.Event)
    ack: AdapterDeliveryAck | None = None
    caller_detached: bool = False


class _ConversationLane:
    def __init__(self, conversation_id: str) -> None:
        self.conversation_id = conversation_id
        self.mode: Literal["managed", "handed_off"] = "managed"
        self.high_queue: deque[_QueueItem] = deque()
        self.normal_queue: deque[_QueueItem] = deque()
        self.queued_user_count: int = 0
        self.queued_event_count: int = 0
        self.inflight_kind: Literal["user", "external_event"] | None = None
        self.inflight_done = threading.Event()
        self.inflight_done.set()
        self.cond = threading.Condition(threading.Lock())
        self.stopping = False
        self.worker: threading.Thread | None = None


class SingleSessionCoordinator:
    """Serializes all user messages and external events into one strict concurrency=1 lane per conversation."""

    def __init__(
        self,
        adapter: AgentAdapter,
        *,
        on_detached_ack: Callable[[InboundTurnTask, AdapterDeliveryAck], None] | None = None,
        telemetry: Any = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.adapter = adapter
        self._telemetry = telemetry
        self._clock = clock
        self._detached_cb_lock = threading.Lock()
        self._on_detached_ack = on_detached_ack
        self._lanes_lock = threading.Lock()
        self._lanes: dict[str, _ConversationLane] = {}
        self._stopped = False

    def set_on_detached_ack(
        self,
        cb: Callable[[InboundTurnTask, AdapterDeliveryAck], None] | None,
    ) -> None:
        with self._detached_cb_lock:
            self._on_detached_ack = cb

    def _get_or_create_lane(self, conversation_id: str = "dm:default") -> _ConversationLane:
        cid = validate_conversation_id(conversation_id)
        with self._lanes_lock:
            lane = self._lanes.get(cid)
            if lane is not None:
                return lane
            lane = _ConversationLane(cid)
            lane.worker = threading.Thread(
                target=self._worker_loop,
                args=(lane,),
                name=f"agentteam-session-worker-{cid}",
                daemon=True,
            )
            self._lanes[cid] = lane
            lane.worker.start()
            return lane

    def _worker_loop(self, lane: _ConversationLane) -> None:
        while True:
            with lane.cond:
                while not lane.stopping and (
                    lane.mode == "handed_off" or (not lane.high_queue and not lane.normal_queue)
                ):
                    lane.cond.wait(timeout=0.5)
                if lane.stopping:
                    self._fail_pending_locked(lane, error_code="coordinator_stopped")
                    return
                if lane.high_queue:
                    item = lane.high_queue.popleft()
                elif lane.normal_queue:
                    item = lane.normal_queue.popleft()
                else:
                    continue
                if item.kind == "user":
                    lane.queued_user_count = max(0, lane.queued_user_count - 1)
                else:
                    lane.queued_event_count = max(0, lane.queued_event_count - 1)
                lane.inflight_kind = item.kind
                lane.inflight_done.clear()

            try:
                ack = self.adapter.deliver(item.task, sync_wait_sec=item.sync_wait_sec)
            except Exception:
                ack = AdapterDeliveryAck(accepted=False, mode="rejected", error_code="adapter_error")
            finally:
                # External event turns MUST remain silent (never auto-publish stdout to chat).
                detached = False
                with lane.cond:
                    if item.kind == "user":
                        item.ack = ack
                        detached = item.caller_detached
                    item.done_event.set()
                    lane.inflight_kind = None
                    lane.inflight_done.set()
                    lane.cond.notify_all()
                if item.kind == "user" and detached:
                    with self._detached_cb_lock:
                        cb = self._on_detached_ack
                    if cb is not None:
                        try:
                            cb(item.task, ack)
                        except Exception:
                            pass

    @staticmethod
    def _fail_pending_locked(lane: _ConversationLane, *, error_code: str) -> None:
        while lane.high_queue:
            it = lane.high_queue.popleft()
            if it.kind == "user":
                it.ack = AdapterDeliveryAck(accepted=False, mode="rejected", error_code=error_code)
            it.done_event.set()
        while lane.normal_queue:
            it = lane.normal_queue.popleft()
            if it.kind == "user":
                it.ack = AdapterDeliveryAck(accepted=False, mode="rejected", error_code=error_code)
            it.done_event.set()
        lane.queued_user_count = 0
        lane.queued_event_count = 0

    def is_handed_off(self, conversation_id: str = "dm:default") -> bool:
        cid = validate_conversation_id(conversation_id)
        with self._lanes_lock:
            lane = self._lanes.get(cid)
        if lane is None:
            return False
        with lane.cond:
            return lane.mode == "handed_off"

    def submit_user_turn(
        self,
        task: InboundTurnTask,
        *,
        sync_wait_sec: float = 25.0,
        caller_wait_sec: float | None = None,
    ) -> AdapterDeliveryAck:
        lane = self._get_or_create_lane(task.conversation_id)
        item = _QueueItem(kind="user", task=task, sync_wait_sec=sync_wait_sec)
        with lane.cond:
            if lane.stopping or self._stopped:
                return AdapterDeliveryAck(accepted=False, mode="rejected", error_code="coordinator_stopped")
            if lane.mode == "handed_off":
                raise CompanionConflictError("Session is handed off", code="session_handed_off")
            if lane.queued_user_count >= USER_RESERVED_SLOTS:
                raise CompanionError(
                    "User message queue is full", code="user_queue_full", http_status=429, retryable=True
                )
            lane.high_queue.append(item)
            lane.queued_user_count += 1
            lane.cond.notify_all()

        eff_caller_wait = min(
            MAX_USER_CALLER_WAIT_SEC,
            max(0.5, float(caller_wait_sec if caller_wait_sec is not None else sync_wait_sec)),
        )
        item.done_event.wait(timeout=eff_caller_wait)
        with lane.cond:
            if item.done_event.is_set() and item.ack is not None:
                return item.ack
            item.caller_detached = True
        return AdapterDeliveryAck(accepted=True, mode="async_pending")

    def submit_external_event(
        self,
        envelope: InboundEventEnvelope,
        prompt_text: str,
        *,
        cwd_override: str | None = None,
    ) -> int:
        lane = self._get_or_create_lane(envelope.conversation_id)
        task = InboundTurnTask(
            invocation_id=f"evt_{uuid.uuid4().hex[:12]}",
            conversation_id=envelope.conversation_id,
            user_msg_id=f"evt:{envelope.event_id}",
            client_msg_id=envelope.dedup_key,
            text=prompt_text,
            media_local_paths=(),
            attached_skill=None,
            reset_generation=0,
            cwd_override=cwd_override,
        )
        item = _QueueItem(kind="external_event", task=task, sync_wait_sec=25.0)
        with lane.cond:
            if lane.stopping or self._stopped:
                raise CompanionError("Session coordinator stopped", code="service_unavailable", http_status=503)
            if lane.mode == "handed_off":
                raise CompanionConflictError("Session is handed off", code="session_handed_off")
            if lane.queued_event_count >= MAX_EVENT_QUEUE_SIZE:
                raise CompanionError(
                    "External event queue is full",
                    code="event_queue_full",
                    http_status=429,
                    retryable=True,
                )
            if envelope.priority == "urgent":
                lane.high_queue.append(item)
            else:
                lane.normal_queue.append(item)
            lane.queued_event_count += 1
            depth = lane.queued_event_count
            lane.cond.notify_all()
        return depth

    def _adapter_runtime_info(self, conversation_id: str) -> dict[str, Any]:
        fn = getattr(self.adapter, "get_session_runtime_info", None)
        if callable(fn):
            try:
                return dict(fn(conversation_id))
            except Exception:
                pass
        return {
            "cliSessionId": None,
            "executionMode": str(getattr(self.adapter, "execution_mode", "oneshot")),
            "processAlive": False,
            "processPid": None,
            "binaryName": "",
            "adapterPreset": None,
            "resumeHint": [],
        }

    @staticmethod
    def _resolve_resume_fields(rt: dict[str, Any]) -> tuple[list[str], str]:
        raw_hint = rt.get("resumeHint")
        if isinstance(raw_hint, list):
            resume_hint = [str(tok) for tok in raw_hint if str(tok)]
        else:
            sid = rt.get("cliSessionId")
            resume_hint = build_interactive_resume_argv(
                rt.get("adapterPreset"),
                str(rt.get("binaryName") or ""),
                str(sid) if sid is not None else None,
            )
        resume_cmd = shlex.join(resume_hint) if resume_hint else ""
        return resume_hint, resume_cmd

    def get_status(self, conversation_id: str = "dm:default") -> dict[str, Any]:
        cid = validate_conversation_id(conversation_id)
        with self._lanes_lock:
            lane = self._lanes.get(cid)
        if lane is not None:
            with lane.cond:
                mode = lane.mode
                q_user = lane.queued_user_count
                q_evt = lane.queued_event_count
                inflight = lane.inflight_kind
        else:
            mode, q_user, q_evt, inflight = "managed", 0, 0, None
        rt = self._adapter_runtime_info(cid)
        resume_hint, resume_cmd = self._resolve_resume_fields(rt)
        return {
            "ok": True,
            "conversationId": cid,
            "mode": mode,
            "cliSessionId": rt.get("cliSessionId"),
            "adapterKind": str(getattr(self.adapter, "kind", "unknown")),
            "adapterPreset": rt.get("adapterPreset"),
            "executionMode": str(rt.get("executionMode") or "oneshot"),
            "processAlive": bool(rt.get("processAlive", False)),
            "processPid": rt.get("processPid"),
            "queuedUserCount": q_user,
            "queuedEventCount": q_evt,
            "inflightKind": inflight,
            "pendingTurnCount": int(rt.get("pendingTurnCount", 0)),
            "resumeHint": resume_hint,
            "resumeCommand": resume_cmd,
        }

    def handoff(
        self,
        conversation_id: str = "dm:default",
        *,
        grace_sec: float = 10.0,
        reason: str = "",
    ) -> dict[str, Any]:
        del reason
        cid = validate_conversation_id(conversation_id)
        lane = self._get_or_create_lane(cid)
        with lane.cond:
            lane.mode = "handed_off"
            lane.cond.notify_all()
        wait_budget = max(0.1, min(60.0, float(grace_sec)))
        lane.inflight_done.wait(timeout=wait_budget)

        stop_fn = getattr(self.adapter, "stop_managed_process", None)
        if callable(stop_fn):
            stop_fn(cid, grace_sec=min(3.0, wait_budget))

        rt = self._adapter_runtime_info(cid)
        resume_hint, resume_cmd = self._resolve_resume_fields(rt)
        return {
            "ok": True,
            "mode": "handed_off",
            "conversationId": cid,
            "adapterKind": str(getattr(self.adapter, "kind", "unknown")),
            "adapterPreset": rt.get("adapterPreset"),
            "cliSessionId": rt.get("cliSessionId"),
            "resumeHint": resume_hint,
            "resumeCommand": resume_cmd,
        }

    def reclaim(
        self,
        conversation_id: str = "dm:default",
        *,
        cli_session_id: str | None = None,
    ) -> dict[str, Any]:
        cid = validate_conversation_id(conversation_id)
        override_sid: str | None = None
        if cli_session_id is not None and str(cli_session_id).strip():
            override_sid = validate_session_id(str(cli_session_id).strip())
            if override_sid is None:
                raise CompanionValidationError("Invalid cliSessionId", code="invalid_request")

        check_fn = getattr(self.adapter, "check_external_conflict", None)
        if callable(check_fn):
            conflict = check_fn(cid, cli_session_id=override_sid)
            if conflict is not None:
                raise CompanionConflictError(
                    str(getattr(conflict, "detail", "External session process still active")),
                    code="session_lock_conflict",
                )

        if override_sid is not None:
            set_fn = getattr(self.adapter, "set_cli_session_id", None)
            if callable(set_fn):
                set_fn(cid, override_sid)

        lane = self._get_or_create_lane(cid)
        with lane.cond:
            lane.mode = "managed"
            lane.cond.notify_all()

        rt = self._adapter_runtime_info(cid)
        return {
            "ok": True,
            "mode": "managed",
            "conversationId": cid,
            "cliSessionId": override_sid or rt.get("cliSessionId"),
        }

    def _report_stop_failure(self, scope: str, exc: Exception) -> None:
        raw_code = str(getattr(exc, "code", "") or type(exc).__name__)
        err_code = re.sub(r"[^A-Za-z0-9_.-]+", "_", raw_code).strip("_")[:48] or "unknown"
        if self._telemetry is not None:
            try:
                self._telemetry.emit(
                    "at_conv_binding_lifecycle",
                    {
                        "action": "unbind",
                        "adapterKind": str(getattr(self.adapter, "kind", "")),
                        "errorCode": f"{scope}:{err_code}",
                        "activeBindingCount": -1,
                    },
                )
            except Exception:
                pass
        try:
            sys.stderr.write(f"[agentteam-bridge] {scope} error={err_code}\n")
        except Exception:
            pass

    def stop_conversation(self, conversation_id: str, *, grace_sec: float = 3.0) -> None:
        """Stop a single conversation lane and its managed adapter process without touching siblings."""
        cid = validate_conversation_id(conversation_id)
        with self._lanes_lock:
            lane = self._lanes.pop(cid, None)
        if lane is not None:
            with lane.cond:
                lane.stopping = True
                lane.cond.notify_all()
        stop_fn = getattr(self.adapter, "stop_managed_process", None)
        if callable(stop_fn):
            try:
                stop_fn(cid, grace_sec=grace_sec)
            except Exception as exc:
                self._report_stop_failure("stop_process_failed", exc)
        if lane is not None and lane.worker is not None and lane.worker.is_alive() and lane.worker is not threading.current_thread():
            lane.worker.join(timeout=3.0)

    def stop(self) -> None:
        self._stopped = True
        with self._lanes_lock:
            lanes = list(self._lanes.values())
        for lane in lanes:
            with lane.cond:
                lane.stopping = True
                lane.cond.notify_all()
        stop_fn = getattr(self.adapter, "stop_managed_process", None)
        if callable(stop_fn):
            try:
                stop_fn(None, grace_sec=3.0)
            except Exception as exc:
                self._report_stop_failure("stop_all_processes_failed", exc)
        for lane in lanes:
            if lane.worker is not None and lane.worker.is_alive() and lane.worker is not threading.current_thread():
                lane.worker.join(timeout=3.0)


__all__ = [
    "MAX_EVENT_QUEUE_SIZE",
    "MAX_USER_CALLER_WAIT_SEC",
    "SingleSessionCoordinator",
    "USER_RESERVED_SLOTS",
]

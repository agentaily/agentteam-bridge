"""Single-source assistant reply persistence, incremental step callback & detached ack bridge."""
from __future__ import annotations

from dataclasses import dataclass
import re
import sys
import threading
import time
from typing import Any, Callable, Mapping, Sequence

from agentteam_adapters.base import AdapterDeliveryAck, InboundTurnTask, TurnSettlementSlot

from ._asset_security import MarkdownAssetError
from ._markdown_assets import ingest_markdown_blocks
from .config import CompanionConflictError, ConfigStore
from .live_status import LiveStatusStore
from .protocol_v1 import derive_reply_client_msg_id, derive_step_reply_client_msg_id
from .store import CompanionStore
from .telemetry import ZeroPIITelemetry


@dataclass
class TrackedTurnContext:
    invocation_id: str
    conversation_id: str
    user_msg_id: str
    user_client_msg_id: str
    reset_generation: int
    slot: TurnSettlementSlot
    created_at: float
    first_reply_envelope: dict[str, Any] | None = None
    first_reply_seq: int | None = None
    delivered_count: int = 0
    completed: bool = False


class TurnDeliveryBridge:
    """Single-source assistant reply persistence & async/incremental callback bridge for LanServer."""

    def __init__(
        self,
        *,
        config_store: ConfigStore,
        store: CompanionStore,
        live_status: LiveStatusStore,
        emit_sync_hint: Callable[..., int],
        broadcast_ws_event: Callable[[Mapping[str, Any]], int],
        relay_bridge_getter: Callable[[], Any],
        get_settlement_slot: Callable[[str], TurnSettlementSlot | None],
        telemetry: ZeroPIITelemetry | None = None,
        clock: Callable[[], float] = time.time,
        max_contexts: int = 2048,
    ) -> None:
        self._config_store = config_store
        self._store = store
        self._live_status = live_status
        self._emit_sync_hint = emit_sync_hint
        self._broadcast_ws_event = broadcast_ws_event
        self._relay_bridge_getter = relay_bridge_getter
        self._get_settlement_slot = get_settlement_slot
        self._telemetry = telemetry
        self._clock = clock
        self._max_contexts = max(64, int(max_contexts))
        self._adapter_kind: str = ""
        self._lock = threading.Lock()
        self._contexts: dict[str, TrackedTurnContext] = {}

    def bind_adapter(self, adapter: Any) -> None:
        self._adapter_kind = str(getattr(adapter, "kind", "") or "")
        set_cbs = getattr(adapter, "set_reply_callbacks", None)
        if callable(set_cbs):
            set_cbs(on_step_reply=self.handle_step_reply, on_async_result=self.handle_async_result)
        set_lookup = getattr(adapter, "set_settlement_lookup", None)
        if callable(set_lookup):
            has_fn = getattr(adapter, "has_settlement_lookup", None)
            bound = bool(has_fn()) if callable(has_fn) else getattr(adapter, "_settlement_lookup", None) is not None
            if not bound:
                set_lookup(self._get_settlement_slot)
        set_sid_cb = getattr(adapter, "set_on_session_id_changed", None)
        if callable(set_sid_cb):
            set_sid_cb(self._handle_cli_session_id_changed)

    def _handle_cli_session_id_changed(self, conversation_id: str, cli_session_id: str, adapter_preset: str) -> None:
        update_fn = getattr(self._store, "update_binding_cli_session_id", None)
        if callable(update_fn):
            try:
                update_fn(conversation_id, cli_session_id, adapter_preset=adapter_preset, ignore_missing=True)
            except Exception as exc:
                raw_code = str(getattr(exc, "code", "") or type(exc).__name__)
                err_code = re.sub(r"[^A-Za-z0-9_.-]+", "_", raw_code).strip("_")[:48] or "unknown"
                self._emit_telemetry(
                    "at_conv_binding_lifecycle",
                    {
                        "action": "rebind",
                        "adapterKind": self._adapter_kind,
                        "errorCode": f"binding_sync_failed:{err_code}",
                        "activeBindingCount": -1,
                    },
                )
                try:
                    sys.stderr.write(f"[agentteam-bridge] binding_sync_failed error={err_code}\n")
                except Exception:
                    pass

    def bind_coordinator(self, coordinator: Any) -> None:
        set_cb = getattr(coordinator, "set_on_detached_ack", None)
        if callable(set_cb):
            set_cb(self.handle_detached_ack)

    def register_turn(
        self, *, invocation_id: str, conversation_id: str, user_msg_id: str,
        user_client_msg_id: str, reset_generation: int, slot: TurnSettlementSlot,
    ) -> TrackedTurnContext:
        ctx = TrackedTurnContext(
            invocation_id=invocation_id, conversation_id=conversation_id, user_msg_id=user_msg_id,
            user_client_msg_id=user_client_msg_id, reset_generation=int(reset_generation),
            slot=slot, created_at=float(self._clock()),
        )
        with self._lock:
            if len(self._contexts) >= self._max_contexts:
                del self._contexts[next(iter(self._contexts))]
            self._contexts[invocation_id] = ctx
        return ctx

    def _get_context(self, invocation_id: str) -> TrackedTurnContext | None:
        with self._lock:
            return self._contexts.get(invocation_id)

    def get_turn_snapshot(self, invocation_id: str) -> tuple[dict[str, Any] | None, int | None, int]:
        with self._lock:
            ctx = self._contexts.get(invocation_id)
            return (ctx.first_reply_envelope, ctx.first_reply_seq, ctx.delivered_count) if ctx else (None, None, 0)

    def _emit_telemetry(self, event_name: str, fields: Mapping[str, Any]) -> None:
        if self._telemetry is not None:
            try:
                self._telemetry.emit(event_name, fields)
            except Exception:
                pass

    def _notify_new_message(self, conversation_id: str, latest_seq: int) -> None:
        sent_ws = self._emit_sync_hint(latest_seq, conversation_id=conversation_id)
        if sent_ws == 0:
            relay = self._relay_bridge_getter()
            wakeup_fn = getattr(relay, "notify_wakeup", None) if relay is not None else None
            if callable(wakeup_fn):
                try:
                    wakeup_fn(conversation_id=conversation_id, latest_seq=latest_seq)
                except Exception:
                    pass

    def _reset_live_status_idle(self, conversation_id: str = "dm:default") -> None:
        try:
            self._live_status.update_status(phase="idle", activity="", conversation_id=conversation_id)
        except Exception:
            pass
        try:
            self._broadcast_ws_event({"type": "live_status_updated", "conversationId": conversation_id, "phase": "idle"})
        except Exception:
            pass

    def _persist_assistant_blocks(
        self, ctx: TrackedTurnContext, blocks: Sequence[Mapping[str, Any]], *,
        client_msg_id: str, raise_on_error: bool,
    ) -> tuple[dict[str, Any] | None, int | None]:
        if not blocks or not (ctx.slot.winner == "sync" or ctx.slot.try_settle("sync")):
            return None, None
        try:
            ingested_blocks, _ = ingest_markdown_blocks(blocks, store=self._store)
        except MarkdownAssetError as exc:
            if raise_on_error:
                raise
            self._emit_telemetry("at_async_reply_ingest_fail", {"errorCode": exc.code})
            return None, None

        cfg = self._config_store.load()
        try:
            rep = self._store.append_message(
                conversation_id=ctx.conversation_id, sender_id=f"agent:{cfg.node_id}",
                sender_role="assistant", client_msg_id=client_msg_id, blocks=ingested_blocks,
                delivery_state="delivered", reply_to_msg_id=ctx.user_msg_id,
                expected_reset_generation=ctx.reset_generation,
            )
        except CompanionConflictError as exc:
            if exc.code == "conversation_reset_stale":
                return None, None
            if raise_on_error:
                raise
            self._emit_telemetry("at_async_reply_persist_fail", {"errorCode": exc.code})
            return None, None

        with self._lock:
            if ctx.first_reply_envelope is None:
                ctx.first_reply_envelope, ctx.first_reply_seq = rep.envelope, rep.latest_seq
            if not rep.deduplicated:
                ctx.delivered_count += 1
        self._notify_new_message(ctx.conversation_id, rep.latest_seq)
        return rep.envelope, rep.latest_seq

    def persist_sync_reply(
        self, ctx: TrackedTurnContext, reply_blocks: Sequence[Mapping[str, Any]]
    ) -> tuple[dict[str, Any] | None, int | None]:
        with self._lock:
            had_steps = ctx.delivered_count > 0
        cmid = (
            derive_step_reply_client_msg_id(ctx.user_client_msg_id, "final")
            if had_steps else derive_reply_client_msg_id(ctx.user_client_msg_id)
        )
        return self._persist_assistant_blocks(ctx, reply_blocks, client_msg_id=cmid, raise_on_error=True)

    def resolve_post_message_ack(
        self, ctx: TrackedTurnContext, ack: AdapterDeliveryAck,
        msg_env: dict[str, Any], latest_seq: int,
    ) -> tuple[dict[str, Any], dict[str, Any] | None, int, bool]:
        """Apply coordinator ack to POST /messages response state (sync, pending, or failed)."""
        reply_msg: dict[str, Any] | None = None
        if ack.accepted and ack.mode == "sync_replied":
            if ack.reply_blocks:
                rep_env, rep_seq = self.persist_sync_reply(ctx, ack.reply_blocks)
                if rep_env is not None:
                    reply_msg, latest_seq = rep_env, max(latest_seq, rep_seq or latest_seq)
            snap_env, snap_seq, _ = self.get_turn_snapshot(ctx.invocation_id)
            if reply_msg is None and snap_env is not None:
                reply_msg = snap_env
            if snap_seq is not None:
                latest_seq = max(latest_seq, snap_seq)
            return msg_env, reply_msg, latest_seq, False
        if ack.accepted:
            snap_env, snap_seq, _ = self.get_turn_snapshot(ctx.invocation_id)
            if snap_env is not None:
                reply_msg = snap_env
            if snap_seq is not None:
                latest_seq = max(latest_seq, snap_seq)
            return msg_env, reply_msg, latest_seq, True
        err_code = str(ack.error_code or "adapter_rejected")
        msg_env, latest_seq = self._store.update_message_delivery_state(
            conversation_id=ctx.conversation_id, msg_id=msg_env["msgId"],
            delivery_state="failed", error_code=err_code,
        )
        self._emit_sync_hint(latest_seq, conversation_id=ctx.conversation_id)
        self._emit_telemetry("at_adapter_deliver_fail", {"errorCode": err_code})
        return msg_env, None, latest_seq, False

    def handle_step_reply(self, step: Any) -> None:
        inv_id = str(getattr(step, "invocation_id", "") or "")
        ctx = self._get_context(inv_id) if inv_id else None
        if ctx is None:
            return
        text = str(getattr(step, "text", "") or "").strip()
        if not text:
            return
        cmid = derive_step_reply_client_msg_id(ctx.user_client_msg_id, getattr(step, "step_index", 0))
        blocks = [{"type": "markdown_text", "payload": {"text": text, "format": "markdown"}}]
        self._persist_assistant_blocks(ctx, blocks, client_msg_id=cmid, raise_on_error=False)

    def handle_async_result(self, invocation_id: str, res: Any) -> None:
        ctx = self._get_context(invocation_id)
        if ctx is not None:
            res_blocks_fn = getattr(res, "residual_blocks", None)
            res_blocks = list(res_blocks_fn()) if callable(res_blocks_fn) else list(getattr(res, "result_blocks", ()) or ())
            res_text_fn = getattr(res, "residual_text", None)
            if callable(res_text_fn):
                res_text = str(res_text_fn() or "").strip()
            else:
                final_fn = getattr(res, "final_text", None)
                res_text = str(final_fn() or "").strip() if callable(final_fn) else ""
            blocks_to_persist: list[Mapping[str, Any]] = (
                res_blocks if res_blocks
                else ([{"type": "markdown_text", "payload": {"text": res_text, "format": "markdown"}}] if res_text else [])
            )
            if blocks_to_persist:
                with self._lock:
                    had_steps = ctx.delivered_count > 0 or int(getattr(res, "delivered_step_count", 0)) > 0
                cmid = (
                    derive_step_reply_client_msg_id(ctx.user_client_msg_id, "final")
                    if had_steps else derive_reply_client_msg_id(ctx.user_client_msg_id)
                )
                self._persist_assistant_blocks(ctx, blocks_to_persist, client_msg_id=cmid, raise_on_error=False)
            with self._lock:
                ctx.completed = True

        timed_out = bool(getattr(res, "timed_out", False))
        eof = bool(getattr(res, "eof", False))
        has_more = bool(getattr(res, "has_more_pending", False))
        if (not timed_out and not has_more) or eof:
            self._reset_live_status_idle(ctx.conversation_id if ctx is not None else "dm:default")

    def handle_detached_ack(self, task: InboundTurnTask, ack: AdapterDeliveryAck) -> None:
        ctx = self._get_context(task.invocation_id)
        if ctx is None:
            return
        if ack.accepted and ack.mode == "sync_replied":
            if ack.reply_blocks:
                with self._lock:
                    had_steps = ctx.delivered_count > 0
                cmid = (
                    derive_step_reply_client_msg_id(ctx.user_client_msg_id, "final")
                    if had_steps else derive_reply_client_msg_id(ctx.user_client_msg_id)
                )
                self._persist_assistant_blocks(ctx, ack.reply_blocks, client_msg_id=cmid, raise_on_error=False)
            with self._lock:
                ctx.completed = True
        elif not ack.accepted:
            err_code = str(ack.error_code or "adapter_rejected")
            try:
                _, latest_seq = self._store.update_message_delivery_state(
                    conversation_id=ctx.conversation_id, msg_id=ctx.user_msg_id,
                    delivery_state="failed", error_code=err_code,
                )
                self._notify_new_message(ctx.conversation_id, latest_seq)
            except Exception:
                pass
            self._emit_telemetry("at_adapter_deliver_fail", {"errorCode": err_code})
            with self._lock:
                ctx.completed = True


__all__ = ["TrackedTurnContext", "TurnDeliveryBridge"]

"""Base AgentAdapter protocol, LiveStatusSink protocol, settlement CAS slot, and adapter factory."""
from __future__ import annotations

from dataclasses import dataclass
import inspect
from pathlib import Path
import threading
import time
from typing import Any, Callable, Literal, Mapping, Protocol, runtime_checkable

AdapterKind = Literal["cli_exec", "webhook_pull", "tmux_pty", "conpty_win", "macos_terminal"]
ADAPTER_KINDS: tuple[AdapterKind, ...] = (
    "cli_exec",
    "webhook_pull",
    "tmux_pty",
    "conpty_win",
    "macos_terminal",
)


@runtime_checkable
class LiveStatusSink(Protocol):
    """Structural live status sink decoupling adapters from companion status stores."""

    def update_status(
        self,
        *,
        phase: str,
        activity: str = "",
        detail: str = "",
        ttl_sec: float | None = None,
    ) -> Mapping[str, Any]: ...

    def upsert_subagent(
        self,
        *,
        subagent_id: str,
        role: str,
        status: str,
        activity: str = "",
        detail: str = "",
        type_name: str = "subagent",
        model_label: str = "",
        workspace_mode: str = "",
        workspace_label: str = "",
        worktree_name: str = "",
        git_branch: str = "",
    ) -> Mapping[str, Any]: ...


@dataclass(frozen=True)
class InboundTurnTask:
    invocation_id: str
    conversation_id: str
    user_msg_id: str
    client_msg_id: str
    text: str
    media_local_paths: tuple[str, ...]
    attached_skill: Mapping[str, Any] | None
    reset_generation: int
    reply_to_msg_id: str | None = None
    quoted_ref: Mapping[str, Any] | None = None
    cwd_override: str | None = None


def _callable_accepts_kwarg(fn: Any, kwarg_name: str) -> bool:
    try:
        sig = inspect.signature(fn)
    except (TypeError, ValueError):
        return False
    return any(
        p.kind == inspect.Parameter.VAR_KEYWORD or p.name == kwarg_name
        for p in sig.parameters.values()
    )


class ScopedLiveStatusSink:
    """Routes LiveStatusSink updates to a specific conversation_id when supported by the target."""

    def __init__(self, target: LiveStatusSink, conversation_id: str) -> None:
        self._target = target
        self._conversation_id = str(conversation_id or "dm:default")
        self._status_accepts_cid = _callable_accepts_kwarg(target.update_status, "conversation_id")
        self._subagent_accepts_cid = _callable_accepts_kwarg(target.upsert_subagent, "conversation_id")

    def update_status(self, **kwargs: Any) -> Mapping[str, Any]:
        if self._status_accepts_cid and "conversation_id" not in kwargs:
            kwargs["conversation_id"] = self._conversation_id
        return self._target.update_status(**kwargs)

    def upsert_subagent(self, **kwargs: Any) -> Mapping[str, Any]:
        if self._subagent_accepts_cid and "conversation_id" not in kwargs:
            kwargs["conversation_id"] = self._conversation_id
        return self._target.upsert_subagent(**kwargs)


@dataclass(frozen=True)
class AdapterDeliveryAck:
    accepted: bool
    mode: Literal["sync_replied", "async_pending", "rejected"]
    reply_blocks: tuple[Mapping[str, Any], ...] = ()
    error_code: str = ""


class AgentAdapter(Protocol):
    kind: AdapterKind

    def detect(self) -> tuple[bool, str]: ...

    def deliver(self, task: InboundTurnTask, *, sync_wait_sec: float = 25.0) -> AdapterDeliveryAck: ...

    def cancel(self, invocation_id: str) -> bool: ...

    def reset_session(self, conversation_id: str | None = None) -> None: ...

    def health(self) -> Mapping[str, Any]: ...


class TurnSettlementSlot:
    """Atomic CAS slot ensuring a turn settles at most once (sync stdout vs async /local/v1/reply)."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._winner: Literal["sync", "async"] | None = None

    @property
    def winner(self) -> Literal["sync", "async"] | None:
        with self._lock:
            return self._winner

    def try_settle(self, winner: Literal["sync", "async"]) -> bool:
        if winner not in ("sync", "async"):
            raise ValueError(f"Invalid settlement winner: {winner!r}")
        with self._lock:
            if self._winner is not None:
                return False
            self._winner = winner
            return True


def create_adapter(
    kind: str,
    config: Mapping[str, Any],
    *,
    live_status: LiveStatusSink | None = None,
    settlement_lookup: Callable[[str], TurnSettlementSlot | None] | None = None,
    session_store: Any | None = None,
    session_store_path: str | Path | None = None,
    lock_dir: str | Path | None = None,
    ownership_guard: Any | None = None,
    process_scanner: Any | None = None,
    on_async_result: Callable[[str, Any], None] | None = None,
    on_step_reply: Callable[[Any], None] | None = None,
    clock: Callable[[], float] = time.time,
) -> AgentAdapter:
    """Instantiate a concrete AgentAdapter by kind."""
    clean_kind = str(kind or "").strip().lower()
    cfg = dict(config or {})
    if clean_kind == "cli_exec":
        from .cli_exec import CliExecAdapter

        argv_tpl = cfg["argvTemplate"] if "argvTemplate" in cfg else cfg.get("argv_template")
        resume_tpl = cfg["resumeArgvTemplate"] if "resumeArgvTemplate" in cfg else cfg.get("resume_argv_template")
        eff_store_path = (
            cfg.get("sessionStorePath")
            or cfg.get("session_store_path")
            or session_store_path
        )
        eff_lock_dir = cfg.get("lockDir") or cfg.get("lock_dir") or lock_dir
        eff_exec_mode = cfg.get("executionMode") or cfg.get("execution_mode") or "oneshot"
        eff_extra_flags = cfg.get("extraFlags") if "extraFlags" in cfg else cfg.get("extra_flags")
        eff_input_mode = cfg.get("inputMode") if "inputMode" in cfg else cfg.get("input_mode")
        return CliExecAdapter(
            preset=cfg.get("preset"),
            argv_template=argv_tpl,
            resume_argv_template=resume_tpl,
            cwd=cfg.get("cwd"),
            input_mode=eff_input_mode,
            execution_mode=eff_exec_mode,
            extra_flags=eff_extra_flags or (),
            env_denylist=cfg.get("envDenylist") or cfg.get("env_denylist") or (),
            live_status=live_status,
            settlement_lookup=settlement_lookup,
            session_store=session_store,
            session_store_path=eff_store_path,
            lock_dir=eff_lock_dir,
            ownership_guard=ownership_guard,
            process_scanner=process_scanner,
            on_async_result=on_async_result,
            on_step_reply=on_step_reply,
            clock=clock,
        )
    if clean_kind == "webhook_pull":
        from .webhook_pull import DEFAULT_FORBIDDEN_PORTS, WebhookPullAdapter

        raw_forbidden = cfg.get("forbiddenPorts") or cfg.get("forbidden_ports")
        forbidden_ports = (
            frozenset(int(p) for p in raw_forbidden)
            if raw_forbidden is not None
            else DEFAULT_FORBIDDEN_PORTS
        )
        return WebhookPullAdapter(
            webhook_url=str(cfg.get("webhookUrl") or cfg.get("webhook_url") or ""),
            webhook_token=str(cfg.get("webhookToken") or cfg.get("webhook_token") or ""),
            max_queue=int(cfg.get("maxQueue") or cfg.get("max_queue") or 256),
            clock=clock,
            forbidden_ports=forbidden_ports,
        )
    if clean_kind == "tmux_pty":
        from .tmux_pty import TmuxPtyAdapter

        return TmuxPtyAdapter(
            target_pane=str(cfg.get("targetPane") or cfg.get("target_pane") or "0:0.0"),
        )
    if clean_kind == "conpty_win":
        from .conpty_win import ConPtyWinAdapter

        return ConPtyWinAdapter(
            argv=cfg.get("argv"),
            cwd=cfg.get("cwd"),
        )
    if clean_kind == "macos_terminal":
        from .macos_terminal import MacOSTerminalAdapter

        return MacOSTerminalAdapter(
            terminal_app=str(cfg.get("terminalApp") or cfg.get("terminal_app") or "Terminal"),
        )
    raise ValueError(f"Unknown adapter kind: {kind!r}")

"""Headless CLI subprocess adapter with NDJSON streaming, persistent keepalive & anti-split-brain."""
from __future__ import annotations

import os
from pathlib import Path
import shutil
import threading
import time
from typing import Any, Callable, Literal, Mapping, Sequence

from ._cli_env import DEFAULT_ENV_DENY_PREFIXES, KeyedRefLockPool, is_isolated_companion_env_key
from ._cli_events import (
    AUTO_PRESET_ORDER, CLI_PRESETS, AttemptResult as _AttemptResult, CliPreset,
    build_interactive_resume_argv, derive_resume_template as _derive_resume_template,
    extract_session_id_from_event, handle_ndjson_event, inject_extra_flags,
    run_oneshot_subprocess, validate_argv_seq, validate_extra_flags,
)
from ._persistent_cli import (
    DEFAULT_POST_STEP_RESULT_WAIT_SEC, PersistentCliProcess, PersistentStepReply, PersistentTurnResult,
)
from .base import (
    AdapterDeliveryAck, AdapterKind, InboundTurnTask, LiveStatusSink, ScopedLiveStatusSink, TurnSettlementSlot,
)
from .session_lock import (
    ProcessScannerFn, SessionConflictError, SessionConflictInfo, SessionLockLease, SessionOwnershipGuard,
)
from .session_store import (
    CliSessionStore, FileCliSessionStore, InMemoryCliSessionStore, validate_conversation_id, validate_session_id,
)

def _terminate_procs(procs: Sequence[Any]) -> None:
    for proc in procs:
        try:
            proc.terminate()
        except Exception:
            pass


class CliExecAdapter:
    """Executes a configured CLI agent via explicit argv (shell=False) with session auto-resume."""

    kind: AdapterKind = "cli_exec"

    def __init__(
        self,
        *,
        preset: str | None = None,
        argv_template: Sequence[str] | None = None,
        resume_argv_template: Sequence[str] | None = None,
        cwd: str | None = None,
        input_mode: Literal["argv", "stdin"] | None = None,
        execution_mode: Literal["oneshot", "persistent_stream"] = "oneshot",
        extra_flags: Sequence[str] = (),
        env_denylist: Sequence[str] = (),
        live_status: LiveStatusSink | None = None,
        settlement_lookup: Callable[[str], TurnSettlementSlot | None] | None = None,
        session_store: CliSessionStore | None = None,
        session_store_path: str | Path | None = None,
        lock_dir: str | Path | None = None,
        ownership_guard: SessionOwnershipGuard | None = None,
        process_scanner: ProcessScannerFn | None = None,
        on_async_result: Callable[[str, PersistentTurnResult], None] | None = None,
        on_step_reply: Callable[[PersistentStepReply], None] | None = None,
        post_step_result_wait_sec: float = DEFAULT_POST_STEP_RESULT_WAIT_SEC,
        clock: Callable[[], float] = time.time,
        process_factory: Callable[..., Any] | None = None,
    ) -> None:
        if preset is not None:
            if not isinstance(preset, str) or preset.strip().lower() not in CLI_PRESETS:
                raise ValueError(f"Unsupported preset: {preset!r}")
            self._preset: str | None = preset.strip().lower()
        else:
            self._preset = None
        self._argv_template: list[str] | None = validate_argv_seq(argv_template, "argv_template") if argv_template is not None else None
        self._resume_argv_template: list[str] | None = (
            validate_argv_seq(resume_argv_template, "resume_argv_template", require_session_placeholder=True)
            if resume_argv_template is not None else None
        )
        if input_mode is not None and input_mode not in ("argv", "stdin"):
            raise ValueError(f"Unsupported input_mode: {input_mode!r}")
        if execution_mode not in ("oneshot", "persistent_stream"):
            raise ValueError(f"Unsupported execution_mode: {execution_mode!r}")
        self._cwd, self._explicit_input_mode = cwd, input_mode
        self._execution_mode: Literal["oneshot", "persistent_stream"] = execution_mode
        self._extra_flags = validate_extra_flags(extra_flags)
        if isinstance(env_denylist, (str, bytes)):
            raise ValueError("env_denylist must be a sequence of environment variable names or prefixes")
        self._env_denylist = tuple(str(k).strip() for k in (env_denylist or ()) if str(k).strip())
        self._live_status, self._settlement_lookup = live_status, settlement_lookup
        self._on_async_result, self._on_step_reply = on_async_result, on_step_reply
        self._post_step_result_wait_sec = max(0.05, float(post_step_result_wait_sec))
        self._clock, self._process_factory = clock, process_factory
        self._session_store: CliSessionStore = (
            session_store if session_store is not None
            else (FileCliSessionStore(session_store_path, clock=clock) if session_store_path is not None else InMemoryCliSessionStore(clock=clock))
        )
        if ownership_guard is not None:
            self._ownership_guard: SessionOwnershipGuard | None = ownership_guard
        elif lock_dir is not None:
            self._ownership_guard = SessionOwnershipGuard(lock_dir, process_scanner=process_scanner, clock=clock)
        elif session_store_path is not None and execution_mode == "persistent_stream":
            self._ownership_guard = SessionOwnershipGuard(Path(session_store_path).expanduser().parent / "locks", process_scanner=process_scanner, clock=clock)
        else:
            self._ownership_guard = None
        # Level 1 locks (per-conversation oneshot lock; never held across persistent wait_turn); Level 2: _active_lock
        self._oneshot_locks = KeyedRefLockPool()
        self._persistent_spawn_lock, self._active_lock = threading.Lock(), threading.Lock()
        self._active_procs: dict[str, tuple[str, Any]] = {}
        self._persistent_procs: dict[str, PersistentCliProcess] = {}
        self._global_reset_epoch, self._conv_reset_epochs = 0, {}
        self._on_session_id_changed: Callable[[str, str, str], None] | None = None

    def set_on_session_id_changed(self, cb: Callable[[str, str, str], None] | None) -> None:
        with self._active_lock:
            self._on_session_id_changed = cb

    def _scoped_live_status(self, conv_id: str) -> LiveStatusSink | None:
        return ScopedLiveStatusSink(self._live_status, conv_id) if self._live_status is not None else None

    def set_reply_callbacks(
        self, *, on_step_reply: Callable[[PersistentStepReply], None] | None = None,
        on_async_result: Callable[[str, PersistentTurnResult], None] | None = None,
    ) -> None:
        with self._active_lock:
            self._on_step_reply, self._on_async_result = on_step_reply, on_async_result

    def set_settlement_lookup(self, settlement_lookup: Callable[[str], TurnSettlementSlot | None] | None) -> None:
        with self._active_lock:
            self._settlement_lookup = settlement_lookup

    def has_settlement_lookup(self) -> bool:
        with self._active_lock:
            return self._settlement_lookup is not None

    def _get_reply_callbacks(
        self,
    ) -> tuple[Callable[[PersistentStepReply], None] | None, Callable[[str, PersistentTurnResult], None] | None]:
        with self._active_lock:
            return self._on_step_reply, self._on_async_result

    def _claim_sync_slot(self, invocation_id: str) -> bool:
        with self._active_lock:
            lookup = self._settlement_lookup
        slot = lookup(invocation_id) if lookup is not None else None
        return True if (slot is None or slot.winner == "sync") else slot.try_settle("sync")

    @property
    def execution_mode(self) -> Literal["oneshot", "persistent_stream"]:
        return self._execution_mode

    def _effective_input_mode(self, template: Sequence[str]) -> Literal["argv", "stdin"]:
        if self._explicit_input_mode is not None:
            return self._explicit_input_mode
        return "argv" if any("{text}" in tok for tok in template) else "stdin"

    def _resolve_templates(self, *, persistent: bool = False) -> tuple[str, list[str], list[str] | None] | None:
        if self._argv_template is not None:
            tpl = list(self._argv_template)
            if self._preset is not None:
                preset_name = self._preset
            else:
                base = os.path.basename(tpl[0]).lower()
                for suffix in (".exe", ".cmd", ".bat"):
                    if base.endswith(suffix):
                        base = base[: -len(suffix)]
                        break
                preset_name = base if base in CLI_PRESETS else "custom"
            resume_tpl = (
                list(self._resume_argv_template)
                if self._resume_argv_template is not None
                else _derive_resume_template(preset_name, tpl)
            )
            return preset_name, tpl, resume_tpl

        spec = CLI_PRESETS[self._preset] if self._preset is not None else next(
            (CLI_PRESETS[n] for n in AUTO_PRESET_ORDER if shutil.which(CLI_PRESETS[n].binary)), None
        )
        if spec is None:
            return None
        if persistent and spec.persistent_argv_template is not None:
            fresh = list(spec.persistent_argv_template)
            res_default = (
                list(spec.persistent_resume_argv_template)
                if spec.persistent_resume_argv_template is not None
                else _derive_resume_template(spec.name, fresh)
            )
            return spec.name, fresh, list(self._resume_argv_template) if self._resume_argv_template else res_default
        return spec.name, list(spec.argv_template), list(self._resume_argv_template or spec.resume_argv_template)

    def _binary_name_for(self, preset_name: str, template: Sequence[str]) -> str:
        return CLI_PRESETS[preset_name].binary if preset_name in CLI_PRESETS else (os.path.basename(template[0]) if template else "")

    def _managed_pids(self) -> frozenset[int]:
        pids: set[int] = set()
        with self._active_lock:
            for _, proc in self._active_procs.values():
                if getattr(proc, "pid", None) is not None:
                    pids.add(int(proc.pid))
            for pproc in self._persistent_procs.values():
                if pproc.pid is not None:
                    pids.add(pproc.pid)
        return frozenset(pids)

    def _build_env(self, task: InboundTurnTask) -> dict[str, str]:
        env = {
            k: v
            for k, v in os.environ.items()
            if not is_isolated_companion_env_key(k, extra_denylist=self._env_denylist)
        }
        env["AGENTTEAM_INVOCATION_ID"] = task.invocation_id
        env["AGENTTEAM_CONVERSATION_ID"] = task.conversation_id
        env["AGENTTEAM_USER_MSG_ID"] = task.user_msg_id
        return env

    def _build_argv(
        self, template: list[str], task: InboundTurnTask, *, session_id: str | None = None, for_persistent: bool = False
    ) -> list[str]:
        validated_sid: str | None = None
        if any("{session_id}" in tok for tok in template):
            validated_sid = validate_session_id(session_id)
            if validated_sid is None:
                raise ValueError("Invalid or missing session_id")

        input_mode: Literal["argv", "stdin"] = "stdin" if for_persistent else self._effective_input_mode(template)
        argv: list[str] = []
        replaced_text = False
        for raw_tok in template:
            tok = raw_tok.replace("{session_id}", validated_sid) if (validated_sid and "{session_id}" in raw_tok) else raw_tok
            if not for_persistent and input_mode == "argv":
                if tok == "{text}":
                    argv.append(task.text)
                    replaced_text = True
                    continue
                if "{text}" in tok:
                    argv.append(tok.replace("{text}", task.text))
                    replaced_text = True
                    continue
            argv.append(tok)
        if not for_persistent and input_mode == "argv" and not replaced_text:
            argv.append(task.text)
        return inject_extra_flags(argv, self._extra_flags)

    def _handle_ndjson_event(
        self,
        ev: Mapping[str, Any],
        result_texts: list[str],
        assistant_texts: list[str],
        delta_texts: list[str],
        result_blocks: list[dict[str, Any]],
        error_holder: list[str],
    ) -> None:
        handle_ndjson_event(self._live_status, ev, result_texts, assistant_texts, delta_texts, result_blocks, error_holder)

    def _run_subprocess(
        self, argv: list[str], env: dict[str, str], task: InboundTurnTask, deadline: float, input_mode: Literal["argv", "stdin"]
    ) -> _AttemptResult:
        return run_oneshot_subprocess(
            argv=argv, env=env, cwd=task.cwd_override or self._cwd, task=task, deadline=deadline,
            input_mode=input_mode, live_status=self._scoped_live_status(task.conversation_id),
            active_lock=self._active_lock, active_procs=self._active_procs, process_factory=self._process_factory,
        )

    def _epoch_snapshot(self, conversation_id: str) -> tuple[int, int]:
        with self._active_lock:
            return self._global_reset_epoch, self._conv_reset_epochs.get(conversation_id, 0)

    def _notify_session_id_changed(self, conversation_id: str, session_id: str, preset_name: str) -> None:
        with self._active_lock:
            cb = self._on_session_id_changed
        if cb is not None:
            try:
                cb(conversation_id, session_id, preset_name)
            except Exception:
                pass

    def _persist_session_id(self, conversation_id: str, session_id: str | None, preset_name: str, start_epoch: tuple[int, int]) -> None:
        if session_id is None:
            return
        with self._active_lock:
            if (self._global_reset_epoch, self._conv_reset_epochs.get(conversation_id, 0)) != start_epoch:
                return
            try:
                self._session_store.set(conversation_id, session_id, adapter_preset=preset_name)
            except ValueError:
                return
        self._notify_session_id_changed(conversation_id, session_id, preset_name)

    def _settle_turn_ack(self, task: InboundTurnTask, blocks: Sequence[dict[str, Any]], final_text: str) -> AdapterDeliveryAck:
        if not self._claim_sync_slot(task.invocation_id):
            return AdapterDeliveryAck(accepted=True, mode="async_pending", reply_blocks=())
        if blocks:
            return AdapterDeliveryAck(accepted=True, mode="sync_replied", reply_blocks=tuple(blocks))
        if final_text:
            return AdapterDeliveryAck(
                accepted=True, mode="sync_replied",
                reply_blocks=({"type": "markdown_text", "payload": {"text": final_text, "format": "markdown"}},),
            )
        return AdapterDeliveryAck(accepted=True, mode="async_pending")

    def _stored_resume_id(self, conv_id: str, preset_name: str, resume_tpl: list[str] | None) -> str | None:
        if resume_tpl is None:
            return None
        rec = self._session_store.get(conv_id)
        if rec is not None and rec.adapter_preset == preset_name and validate_session_id(rec.session_id) is not None:
            return rec.session_id
        return None

    def _spawn_persistent_process(
        self, *, conv_id: str, preset_name: str, template: list[str], task: InboundTurnTask, env: dict[str, str], session_id: str | None
    ) -> PersistentCliProcess:
        argv = self._build_argv(template, task, session_id=session_id, for_persistent=True)
        lease: SessionLockLease | None = None
        if self._ownership_guard is not None:
            lease = self._ownership_guard.acquire(
                conv_id, owner_kind="companion_persistent", cli_session_id=session_id or "",
                binary_name=self._binary_name_for(preset_name, template), managed_pids=self._managed_pids(),
            )
        start_epoch = self._epoch_snapshot(conv_id)
        scoped_sink = self._scoped_live_status(conv_id)
        proc = PersistentCliProcess(
            argv=argv, env=env, cwd=task.cwd_override or self._cwd, lease=lease,
            extract_session_id=extract_session_id_from_event,
            handle_event=lambda ev, rt, at, dt, rb, eh: handle_ndjson_event(scoped_sink, ev, rt, at, dt, rb, eh),
            on_session_id=lambda sid: self._persist_session_id(conv_id, sid, preset_name, start_epoch),
            process_factory=self._process_factory,
        )
        with self._active_lock:
            self._persistent_procs[conv_id] = proc
        return proc

    def _drop_persistent_process(
        self, conv_id: str, *, grace_sec: float = 3.0, expected: PersistentCliProcess | None = None
    ) -> None:
        with self._active_lock:
            cur = self._persistent_procs.get(conv_id)
            if expected is not None and cur is not expected:
                return
            proc = self._persistent_procs.pop(conv_id, None)
        if proc is not None:
            proc.stop(grace_sec=grace_sec)

    def _reset_live_status_idle(self, conv_id: str = "dm:default") -> None:
        sink = self._scoped_live_status(conv_id)
        if sink is not None:
            try:
                sink.update_status(phase="idle", activity="")
            except Exception:
                pass

    def _deliver_persistent(
        self, task: InboundTurnTask, preset_name: str, fresh_tpl: list[str], resume_tpl: list[str] | None,
        env: dict[str, str], sync_wait_sec: float,
    ) -> AdapterDeliveryAck:
        conv_id, start_epoch = task.conversation_id, self._epoch_snapshot(task.conversation_id)
        step_cb_init, async_cb_init = self._get_reply_callbacks()

        def _on_step(step: PersistentStepReply) -> None:
            self._persist_session_id(conv_id, step.extracted_session_id, preset_name, start_epoch)
            step_cb, _ = self._get_reply_callbacks()
            if step_cb is not None and self._claim_sync_slot(task.invocation_id):
                step_cb(step)

        def _on_late(res: PersistentTurnResult) -> None:
            self._persist_session_id(conv_id, res.extracted_session_id, preset_name, start_epoch)
            _, async_cb = self._get_reply_callbacks()
            if async_cb is not None and self._claim_sync_slot(task.invocation_id):
                async_cb(task.invocation_id, res)

        eff_on_step = _on_step if step_cb_init is not None else None
        eff_on_late = _on_late if async_cb_init is not None else None

        def _finish_turn(p: PersistentCliProcess, pending: Any, imm: PersistentTurnResult | None) -> PersistentTurnResult:
            if imm is not None or pending is None:
                return imm or PersistentTurnResult(eof=True)
            return p.wait_turn(pending, sync_wait_sec=sync_wait_sec, post_step_result_wait_sec=self._post_step_result_wait_sec)

        reused_alive, used_resume_sid = False, None
        with self._persistent_spawn_lock:
            with self._active_lock:
                existing_proc = self._persistent_procs.get(conv_id)
            if existing_proc is not None and existing_proc.is_alive:
                proc, reused_alive = existing_proc, True
            else:
                if existing_proc is not None:
                    self._drop_persistent_process(conv_id, grace_sec=1.0, expected=existing_proc)
                used_resume_sid = self._stored_resume_id(conv_id, preset_name, resume_tpl)
                tpl = resume_tpl if (used_resume_sid and resume_tpl is not None) else fresh_tpl
                try:
                    proc = self._spawn_persistent_process(
                        conv_id=conv_id, preset_name=preset_name, template=tpl, task=task, env=env, session_id=used_resume_sid
                    )
                except SessionConflictError:
                    return AdapterDeliveryAck(accepted=False, mode="rejected", error_code="session_lock_conflict")
            pending_turn, immediate_res = proc.enqueue_turn(task, on_step_reply=eff_on_step, on_async_result=eff_on_late)

        turn_res = _finish_turn(proc, pending_turn, immediate_res)
        if turn_res.timed_out:
            return AdapterDeliveryAck(accepted=True, mode="async_pending")

        if turn_res.eof and not turn_res.has_reply() and turn_res.delivered_step_count == 0 and self._epoch_snapshot(conv_id) == start_epoch:
            retry_sid: str | None = None
            with self._persistent_spawn_lock:
                self._drop_persistent_process(conv_id, grace_sec=1.0, expected=proc)
                with self._active_lock:
                    replacement = self._persistent_procs.get(conv_id)
                if replacement is not None and replacement.is_alive:
                    proc = replacement
                else:
                    retry_sid = self._stored_resume_id(conv_id, preset_name, resume_tpl) if reused_alive else None
                    retry_tpl = resume_tpl if (retry_sid and resume_tpl is not None) else fresh_tpl
                    if not reused_alive and used_resume_sid is not None:
                        self._session_store.delete(conv_id)
                    try:
                        proc = self._spawn_persistent_process(
                            conv_id=conv_id, preset_name=preset_name, template=retry_tpl, task=task, env=env, session_id=retry_sid
                        )
                    except SessionConflictError:
                        return AdapterDeliveryAck(accepted=False, mode="rejected", error_code="session_lock_conflict")
                pending_turn, immediate_res = proc.enqueue_turn(task, on_step_reply=eff_on_step, on_async_result=eff_on_late)
            turn_res = _finish_turn(proc, pending_turn, immediate_res)
            if turn_res.timed_out:
                return AdapterDeliveryAck(accepted=True, mode="async_pending")
            if turn_res.eof and not turn_res.has_reply():
                self._drop_persistent_process(conv_id, grace_sec=1.0, expected=proc)
                if retry_sid is not None or used_resume_sid is not None:
                    self._session_store.delete(conv_id)
                return AdapterDeliveryAck(accepted=False, mode="rejected", error_code="cli_exec_failed")

        if turn_res.result_error:
            return AdapterDeliveryAck(accepted=False, mode="rejected", error_code="cli_exec_failed")
        if turn_res.eof and not turn_res.has_reply():
            self._drop_persistent_process(conv_id, grace_sec=1.0, expected=proc)
            if used_resume_sid is not None:
                self._session_store.delete(conv_id)
            return AdapterDeliveryAck(accepted=False, mode="rejected", error_code="cli_exec_failed")

        self._persist_session_id(conv_id, turn_res.extracted_session_id or proc.cli_session_id, preset_name, start_epoch)
        if not turn_res.has_more_pending:
            self._reset_live_status_idle(conv_id)
        res_blocks, res_text = turn_res.residual_blocks(), turn_res.residual_text()
        if turn_res.delivered_step_count > 0 and not res_blocks and not res_text:
            mode: Literal["sync_replied", "async_pending"] = "sync_replied" if self._claim_sync_slot(task.invocation_id) else "async_pending"
            return AdapterDeliveryAck(accepted=True, mode=mode, reply_blocks=())
        return self._settle_turn_ack(task, res_blocks, res_text)

    def detect(self) -> tuple[bool, str]:
        resolved = self._resolve_templates(persistent=(self._execution_mode == "persistent_stream"))
        if not resolved:
            return False, "No CLI agent binary configured or found on PATH"
        exe = resolved[1][0]
        if os.path.isabs(exe):
            return (True, f"cli_exec ready ({os.path.basename(exe)})") if os.path.isfile(exe) else (False, f"Executable not found: {os.path.basename(exe)}")
        return (True, f"cli_exec ready ({exe})") if shutil.which(exe) else (False, f"Executable not on PATH: {exe}")

    def deliver(self, task: InboundTurnTask, *, sync_wait_sec: float = 25.0) -> AdapterDeliveryAck:
        is_persistent = self._execution_mode == "persistent_stream"
        resolved = self._resolve_templates(persistent=is_persistent)
        if not resolved:
            return AdapterDeliveryAck(accepted=False, mode="rejected", error_code="adapter_unavailable")
        preset_name, fresh_tpl, resume_tpl = resolved
        env = self._build_env(task)

        if is_persistent:
            return self._deliver_persistent(task, preset_name, fresh_tpl, resume_tpl, env, sync_wait_sec)

        with self._oneshot_locks.acquire(task.conversation_id):
            start_epoch = self._epoch_snapshot(task.conversation_id)
            used_session_id = self._stored_resume_id(task.conversation_id, preset_name, resume_tpl)
            chosen_tpl = resume_tpl if (used_session_id and resume_tpl is not None) else fresh_tpl
            first_argv = self._build_argv(chosen_tpl, task, session_id=used_session_id)

            lease: SessionLockLease | None = None
            if self._ownership_guard is not None:
                try:
                    lease = self._ownership_guard.acquire(
                        task.conversation_id, owner_kind="companion_oneshot", cli_session_id=used_session_id or "",
                        binary_name=self._binary_name_for(preset_name, chosen_tpl), managed_pids=self._managed_pids(),
                    )
                except SessionConflictError:
                    return AdapterDeliveryAck(accepted=False, mode="rejected", error_code="session_lock_conflict")
            try:
                deadline = time.monotonic() + max(0.5, float(sync_wait_sec))
                attempt = self._run_subprocess(first_argv, env, task, deadline, self._effective_input_mode(chosen_tpl))
                if attempt.timed_out:
                    return AdapterDeliveryAck(accepted=True, mode="async_pending")
                if (
                    used_session_id is not None and attempt.returncode != 0 and not attempt.has_reply()
                    and self._epoch_snapshot(task.conversation_id) == start_epoch
                ):
                    self._session_store.delete(task.conversation_id)
                    attempt = self._run_subprocess(
                        self._build_argv(fresh_tpl, task), env, task, deadline, self._effective_input_mode(fresh_tpl)
                    )
                    if attempt.timed_out:
                        return AdapterDeliveryAck(accepted=True, mode="async_pending")
                if attempt.result_error or (attempt.returncode != 0 and not attempt.has_reply()):
                    return AdapterDeliveryAck(accepted=False, mode="rejected", error_code="cli_exec_failed")
                if attempt.returncode == 0:
                    self._persist_session_id(task.conversation_id, attempt.extracted_session_id, preset_name, start_epoch)
                return self._settle_turn_ack(task, attempt.result_blocks, attempt.final_text())
            finally:
                if lease is not None:
                    lease.release()

    def get_session_runtime_info(self, conversation_id: str = "dm:default") -> dict[str, Any]:
        cid = validate_conversation_id(conversation_id)
        with self._active_lock:
            pproc = self._persistent_procs.get(cid)
        alive = bool(pproc is not None and pproc.is_alive)
        rec = self._session_store.get(cid)
        sid = (pproc.cli_session_id if pproc is not None and pproc.cli_session_id else None) or (rec.session_id if rec else None)
        resolved = self._resolve_templates(persistent=(self._execution_mode == "persistent_stream"))
        preset_name = resolved[0] if resolved else (self._preset or (rec.adapter_preset if rec else None))
        bin_name = (
            self._binary_name_for(resolved[0], resolved[1])
            if resolved
            else (CLI_PRESETS[preset_name].binary if preset_name in CLI_PRESETS else "")
        )
        return {
            "cliSessionId": sid, "executionMode": self._execution_mode,
            "processAlive": alive, "processPid": pproc.pid if alive and pproc is not None else None,
            "binaryName": bin_name, "adapterPreset": preset_name,
            "resumeHint": build_interactive_resume_argv(preset_name, bin_name, sid),
            "pendingTurnCount": int(pproc.pending_turn_count if alive and pproc is not None else 0),
        }

    def stop_managed_process(self, conversation_id: str | None = None, *, grace_sec: float = 3.0) -> None:
        if conversation_id is not None:
            self._drop_persistent_process(validate_conversation_id(conversation_id), grace_sec=grace_sec)
            return
        with self._active_lock:
            cids = list(self._persistent_procs.keys())
        for cid in cids:
            self._drop_persistent_process(cid, grace_sec=grace_sec)

    def check_external_conflict(
        self, conversation_id: str = "dm:default", *, cli_session_id: str | None = None
    ) -> SessionConflictInfo | None:
        if self._ownership_guard is None:
            return None
        info = self.get_session_runtime_info(conversation_id)
        sid = cli_session_id or info.get("cliSessionId") or ""
        if not sid:
            return None
        return self._ownership_guard.check_external_conflict(
            binary_name=str(info.get("binaryName") or ""), cli_session_id=str(sid), managed_pids=self._managed_pids(),
        )

    def set_cli_session_id(self, conversation_id: str, cli_session_id: str) -> str:
        cid = validate_conversation_id(conversation_id)
        sid = validate_session_id(cli_session_id)
        if sid is None:
            raise ValueError("Invalid cli_session_id")
        resolved = self._resolve_templates(persistent=(self._execution_mode == "persistent_stream"))
        preset_name = resolved[0] if resolved else (self._preset or "custom")
        with self._active_lock:
            self._conv_reset_epochs[cid] = self._conv_reset_epochs.get(cid, 0) + 1
            self._session_store.set(cid, sid, adapter_preset=preset_name)
        self._notify_session_id_changed(cid, sid, preset_name)
        return sid

    def cancel(self, invocation_id: str) -> bool:
        with self._active_lock:
            entry = self._active_procs.get(invocation_id)
        if entry is None:
            return False
        try:
            entry[1].terminate()
            return True
        except Exception:
            return False

    def reset_session(self, conversation_id: str | None = None) -> None:
        if conversation_id is not None:
            cid = validate_conversation_id(conversation_id)
            with self._active_lock:
                self._conv_reset_epochs[cid] = self._conv_reset_epochs.get(cid, 0) + 1
                procs = [proc for _, (p_cid, proc) in self._active_procs.items() if p_cid == cid]
                self._session_store.delete(cid)
            self._drop_persistent_process(cid, grace_sec=3.0)
            _terminate_procs(procs)
            return
        with self._active_lock:
            self._global_reset_epoch += 1
            self._conv_reset_epochs.clear()
            procs = [proc for _, proc in self._active_procs.values()]
            self._active_procs.clear()
            self._session_store.clear()
        self.stop_managed_process(None, grace_sec=3.0)
        _terminate_procs(procs)

    def health(self) -> Mapping[str, Any]:
        ok, detail = self.detect()
        return {"ok": ok, "kind": self.kind, "detail": detail, "executionMode": self._execution_mode}


__all__ = [
    "AUTO_PRESET_ORDER", "CLI_PRESETS", "CliExecAdapter", "CliPreset", "DEFAULT_ENV_DENY_PREFIXES",
    "extract_session_id_from_event", "is_isolated_companion_env_key", "validate_extra_flags",
]

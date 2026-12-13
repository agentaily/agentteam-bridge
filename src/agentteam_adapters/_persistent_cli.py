"""Persistent stream-json CLI process manager for agy v1.5.27+ single-session keepalive."""
from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
import json
import subprocess
import threading
import time
from typing import Any, Callable, Mapping

from ._stream_dedup import (
    AgentResponseStepBuffer,
    deduplicate_result_blocks,
    deduplicate_result_text,
)
from .base import InboundTurnTask
from .session_lock import SessionLockLease

_STDERR_TAIL_MAX_CHARS: int = 16 * 1024
MAX_PENDING_TURNS: int = 64
DEFAULT_POST_STEP_RESULT_WAIT_SEC: float = 0.25
DISPATCH_QUEUE_MAX_SIZE: int = 1024
DISPATCH_JOIN_TIMEOUT_SEC: float = 2.0


def encode_agy_stream_user_frame(prompt_text: str) -> str:
    """Serialize one agy v1.5.27 stream-json user turn as a single NDJSON line."""
    return (
        json.dumps(
            {"event": "user", "message": {"role": "user", "content": str(prompt_text)}},
            ensure_ascii=False,
            separators=(",", ":"),
        )
        + "\n"
    )


@dataclass(frozen=True)
class PersistentStepReply:
    """One completed incremental agent_response step emitted before turn result."""

    invocation_id: str
    conversation_id: str
    step_index: int
    text: str
    extracted_session_id: str | None = None


@dataclass
class PersistentTurnResult:
    timed_out: bool = False
    eof: bool = False
    returncode: int | None = None
    result_blocks: list[dict[str, Any]] = field(default_factory=list)
    result_texts: list[str] = field(default_factory=list)
    assistant_texts: list[str] = field(default_factory=list)
    delta_texts: list[str] = field(default_factory=list)
    step_texts: list[str] = field(default_factory=list)
    plain_lines: list[str] = field(default_factory=list)
    extracted_session_id: str | None = None
    result_error: str = ""
    stderr_tail: str = ""
    delivered_step_count: int = 0
    delivered_segments: list[str] = field(default_factory=list)
    queued_behind: int = 0
    has_more_pending: bool = False

    def final_text(self) -> str:
        return (
            "\n".join(self.result_texts).strip()
            or "\n".join(self.assistant_texts).strip()
            or "\n\n".join(self.step_texts).strip()
            or "".join(self.delta_texts).strip()
            or "\n".join(self.plain_lines).strip()
        )

    def residual_text(self) -> str:
        """Return only the portion of final_text not already delivered via incremental steps."""
        return deduplicate_result_text(self.final_text(), self.delivered_segments)

    def residual_blocks(self) -> list[dict[str, Any]]:
        """Return structured result_blocks minus pure duplicate markdown_text already delivered."""
        return deduplicate_result_blocks(self.result_blocks, self.delivered_segments)

    def has_reply(self) -> bool:
        return bool(self.result_blocks or self.final_text() or self.delivered_step_count > 0)

    def has_residual_reply(self) -> bool:
        return bool(self.residual_blocks() or self.residual_text())


class _AsyncCallbackDispatcher:
    """Dedicated single-worker FIFO dispatcher preventing stdout pipe backpressure."""

    def __init__(self, *, max_size: int = DISPATCH_QUEUE_MAX_SIZE) -> None:
        self._max_size = max(16, int(max_size))
        self._cond = threading.Condition(threading.Lock())
        self._queue: deque[Callable[[], None]] = deque()
        self._closed = False
        self._thread = threading.Thread(
            target=self._loop,
            name="agentteam-persistent-cli-dispatch",
            daemon=True,
        )
        self._thread.start()

    def submit(self, fn: Callable[[], None], *, critical: bool = False) -> bool:
        with self._cond:
            if self._closed:
                return False
            if not critical and len(self._queue) >= self._max_size:
                return False
            self._queue.append(fn)
            self._cond.notify()
            return True

    def barrier(self, timeout: float = DISPATCH_JOIN_TIMEOUT_SEC) -> bool:
        if threading.current_thread() is self._thread:
            return True
        ev = threading.Event()
        with self._cond:
            if self._closed:
                return False
            self._queue.append(ev.set)
            self._cond.notify()
        return ev.wait(timeout=max(0.05, float(timeout)))

    def close(self, timeout: float = DISPATCH_JOIN_TIMEOUT_SEC) -> None:
        with self._cond:
            self._closed = True
            self._cond.notify_all()
        if self._thread.is_alive() and self._thread is not threading.current_thread():
            self._thread.join(timeout=max(0.1, float(timeout)))

    def _loop(self) -> None:
        while True:
            with self._cond:
                while not self._queue and not self._closed:
                    self._cond.wait(timeout=0.5)
                if self._queue:
                    fn = self._queue.popleft()
                elif self._closed:
                    return
                else:
                    continue
            try:
                fn()
            except Exception:
                pass


class _PendingTurn:
    __slots__ = (
        "invocation_id", "conversation_id", "done_event", "first_step_or_done_event",
        "step_buffer", "timed_out", "handed_to_async", "eof", "result_blocks",
        "result_texts", "assistant_texts", "delta_texts", "step_texts", "plain_lines",
        "extracted_session_id", "result_error", "delivered_step_count", "delivered_segments",
        "queued_behind", "has_more_pending", "on_step_reply", "on_async_result",
    )

    def __init__(
        self, invocation_id: str, conversation_id: str, *,
        on_step_reply: Callable[[PersistentStepReply], None] | None = None,
        on_async_result: Callable[[PersistentTurnResult], None] | None = None,
    ) -> None:
        self.invocation_id, self.conversation_id = invocation_id, conversation_id
        self.done_event, self.first_step_or_done_event = threading.Event(), threading.Event()
        self.step_buffer = AgentResponseStepBuffer()
        self.timed_out = self.handed_to_async = self.eof = self.has_more_pending = False
        self.result_blocks: list[dict[str, Any]] = []
        self.result_texts: list[str] = []
        self.assistant_texts: list[str] = []
        self.delta_texts: list[str] = []
        self.step_texts: list[str] = []
        self.plain_lines: list[str] = []
        self.extracted_session_id: str | None = None
        self.result_error: str = ""
        self.delivered_step_count = self.queued_behind = 0
        self.delivered_segments: list[str] = []
        self.on_step_reply, self.on_async_result = on_step_reply, on_async_result

    def to_result(self, *, returncode: int | None, stderr_tail: str) -> PersistentTurnResult:
        return PersistentTurnResult(
            timed_out=self.timed_out, eof=self.eof, returncode=returncode,
            result_blocks=list(self.result_blocks), result_texts=list(self.result_texts),
            assistant_texts=list(self.assistant_texts), delta_texts=list(self.delta_texts),
            step_texts=list(self.step_texts), plain_lines=list(self.plain_lines),
            extracted_session_id=self.extracted_session_id, result_error=self.result_error,
            stderr_tail=stderr_tail, delivered_step_count=self.delivered_step_count,
            delivered_segments=list(self.delivered_segments), queued_behind=self.queued_behind,
            has_more_pending=self.has_more_pending,
        )


EventExtractorFn = Callable[[Mapping[str, Any]], str | None]
EventHandlerFn = Callable[
    [Mapping[str, Any], list[str], list[str], list[str], list[dict[str, Any]], list[str]],
    None,
]


class PersistentCliProcess:
    """Manages one long-lived stream-json CLI child process for a single conversation."""

    def __init__(
        self,
        *,
        argv: list[str],
        env: dict[str, str],
        cwd: str | None,
        lease: SessionLockLease | None,
        extract_session_id: EventExtractorFn,
        handle_event: EventHandlerFn,
        on_session_id: Callable[[str], None] | None = None,
        on_idle: Callable[[], None] | None = None,
        process_factory: Callable[..., Any] | None = None,
    ) -> None:
        self._lease = lease
        self._extract_session_id = extract_session_id
        self._handle_event = handle_event
        self._on_session_id = on_session_id
        self._on_idle = on_idle

        # Strict lock hierarchy: Level 3 (_stdin_lock) -> Level 4 (_state_lock) -> Level 5 (_dispatcher._cond)
        self._stdin_lock = threading.Lock()
        self._state_lock = threading.Lock()
        self._pending_turns: deque[_PendingTurn] = deque()
        self._last_session_id: str | None = None
        self._stderr_chunks: list[str] = []
        self._stderr_len = 0
        self._closed = False

        popen_kwargs: dict[str, Any] = {
            "stdin": subprocess.PIPE,
            "stdout": subprocess.PIPE,
            "stderr": subprocess.PIPE,
            "cwd": cwd,
            "env": env,
            "shell": False,
            "text": True,
            "encoding": "utf-8",
            "errors": "replace",
            "bufsize": 1,
        }
        try:
            self._proc: Any = (
                process_factory(argv, **popen_kwargs)
                if process_factory is not None
                else subprocess.Popen(argv, **popen_kwargs)
            )
        except Exception:
            if self._lease is not None:
                self._lease.release()
                self._lease = None
            raise

        self._dispatcher = _AsyncCallbackDispatcher()
        self._stdout_thread = threading.Thread(
            target=self._read_stdout_loop,
            name="agentteam-persistent-cli-stdout",
            daemon=True,
        )
        self._stderr_thread = threading.Thread(
            target=self._read_stderr_loop,
            name="agentteam-persistent-cli-stderr",
            daemon=True,
        )
        self._stdout_thread.start()
        self._stderr_thread.start()

    @property
    def pid(self) -> int | None:
        proc = self._proc
        if proc is None:
            return None
        return int(proc.pid) if getattr(proc, "pid", None) is not None else None

    @property
    def is_alive(self) -> bool:
        with self._state_lock:
            if self._closed:
                return False
        proc = self._proc
        return proc is not None and proc.poll() is None

    @property
    def cli_session_id(self) -> str | None:
        with self._state_lock:
            return self._last_session_id

    @property
    def pending_turn_count(self) -> int:
        with self._state_lock:
            return len(self._pending_turns)

    def _stderr_tail_locked(self) -> str:
        """Caller MUST already hold self._state_lock."""
        return "".join(self._stderr_chunks)[-_STDERR_TAIL_MAX_CHARS:]

    def _stderr_tail(self) -> str:
        with self._state_lock:
            return self._stderr_tail_locked()

    def _record_session_id(self, sid: str) -> None:
        with self._state_lock:
            self._last_session_id = sid
            if self._pending_turns:
                self._pending_turns[0].extracted_session_id = sid
        lease = self._lease
        on_sid = self._on_session_id
        if lease is not None or on_sid is not None:
            def _persist_sid() -> None:
                if lease is not None:
                    lease.update_session_id(sid)
                if on_sid is not None:
                    on_sid(sid)
            self._dispatcher.submit(_persist_sid)

    def _read_stderr_loop(self) -> None:
        stream = getattr(self._proc, "stderr", None)
        if stream is None:
            return
        try:
            while chunk := stream.read(4096):
                with self._state_lock:
                    self._stderr_chunks.append(chunk)
                    self._stderr_len += len(chunk)
                    while self._stderr_len > _STDERR_TAIL_MAX_CHARS and len(self._stderr_chunks) > 1:
                        self._stderr_len -= len(self._stderr_chunks.pop(0))
        except (ValueError, OSError):
            pass

    def _drain_pending_turns_eof(self, *, returncode: int | None) -> None:
        to_dispatch: list[tuple[Callable[[PersistentTurnResult], None], PersistentTurnResult]] = []
        with self._state_lock:
            tail = self._stderr_tail_locked()
            last_sid = self._last_session_id
            while self._pending_turns:
                t = self._pending_turns.popleft()
                if t.extracted_session_id is None and last_sid is not None:
                    t.extracted_session_id = last_sid
                t.eof = True
                t.timed_out = False
                t.has_more_pending = False
                if t.handed_to_async and t.on_async_result is not None:
                    to_dispatch.append((t.on_async_result, t.to_result(returncode=returncode, stderr_tail=tail)))
                t.done_event.set()
                t.first_step_or_done_event.set()
        for cb, res in to_dispatch:
            self._dispatcher.submit(lambda fn=cb, payload=res: fn(payload), critical=True)

    def _read_stdout_loop(self) -> None:
        stream = getattr(self._proc, "stdout", None)
        if stream is None:
            return
        try:
            for raw_line in stream:
                line = raw_line.strip()
                if not line:
                    continue
                try:
                    parsed = json.loads(line)
                except json.JSONDecodeError:
                    with self._state_lock:
                        if self._pending_turns:
                            self._pending_turns[0].plain_lines.append(line)
                    continue
                if not isinstance(parsed, Mapping):
                    with self._state_lock:
                        if self._pending_turns:
                            self._pending_turns[0].plain_lines.append(line)
                    continue

                sid = self._extract_session_id(parsed)
                if sid is not None:
                    self._record_session_id(sid)

                etype = str(parsed.get("type") or parsed.get("event") or "").strip().lower()
                with self._state_lock:
                    turn = self._pending_turns[0] if self._pending_turns else None
                if turn is None:
                    self._handle_event(parsed, [], [], [], [], [])
                    continue

                err_holder: list[str] = []
                self._handle_event(
                    parsed,
                    turn.result_texts,
                    turn.assistant_texts,
                    turn.delta_texts,
                    turn.result_blocks,
                    err_holder,
                )
                if err_holder and not turn.result_error:
                    turn.result_error = err_holder[0]

                if etype == "step_update":
                    su = parsed.get("step_update")
                    if isinstance(su, Mapping):
                        emitted = turn.step_buffer.feed_step_update(su)
                        if emitted is not None:
                            step_idx, clean_text = emitted
                            step_cb: Callable[[PersistentStepReply], None] | None = None
                            step_reply: PersistentStepReply | None = None
                            with self._state_lock:
                                turn.step_texts.append(clean_text)
                                if turn.on_step_reply is not None:
                                    turn.delivered_step_count += 1
                                    turn.delivered_segments.append(clean_text)
                                    step_cb = turn.on_step_reply
                                    step_reply = PersistentStepReply(
                                        invocation_id=turn.invocation_id,
                                        conversation_id=turn.conversation_id,
                                        step_index=step_idx,
                                        text=clean_text,
                                        extracted_session_id=turn.extracted_session_id or self._last_session_id,
                                    )
                                    turn.first_step_or_done_event.set()
                            if step_cb is not None and step_reply is not None:
                                self._dispatcher.submit(
                                    lambda fn=step_cb, payload=step_reply: fn(payload),
                                    critical=True,
                                )

                elif etype == "result":
                    async_cb: Callable[[PersistentTurnResult], None] | None = None
                    async_res: PersistentTurnResult | None = None
                    idle_cb: Callable[[], None] | None = None
                    with self._state_lock:
                        if self._pending_turns and self._pending_turns[0] is turn:
                            self._pending_turns.popleft()
                        has_more = len(self._pending_turns) > 0
                        turn.has_more_pending = has_more
                        if turn.extracted_session_id is None and self._last_session_id is not None:
                            turn.extracted_session_id = self._last_session_id
                        was_async = turn.handed_to_async
                        turn.timed_out = False
                        turn.done_event.set()
                        turn.first_step_or_done_event.set()
                        if was_async and turn.on_async_result is not None:
                            async_cb = turn.on_async_result
                            async_res = turn.to_result(returncode=None, stderr_tail=self._stderr_tail_locked())
                        if not has_more and self._on_idle is not None:
                            idle_cb = self._on_idle
                    if async_cb is not None and async_res is not None:
                        self._dispatcher.submit(
                            lambda fn=async_cb, payload=async_res: fn(payload),
                            critical=True,
                        )
                    if idle_cb is not None:
                        self._dispatcher.submit(idle_cb)
        except (ValueError, OSError):
            pass
        finally:
            proc = self._proc
            if proc is not None and proc.poll() is None:
                try:
                    proc.wait(timeout=0.5)
                except Exception:
                    pass
            rc = proc.poll() if proc is not None else None
            self._drain_pending_turns_eof(returncode=rc)

    def enqueue_turn(
        self,
        task: InboundTurnTask,
        *,
        on_step_reply: Callable[[PersistentStepReply], None] | None = None,
        on_async_result: Callable[[PersistentTurnResult], None] | None = None,
    ) -> tuple[_PendingTurn | None, PersistentTurnResult | None]:
        """Atomically append turn to FIFO queue and write user NDJSON frame to stdin."""
        proc = self._proc
        if proc is None or proc.stdin is None:
            return None, PersistentTurnResult(
                eof=True, returncode=proc.poll() if proc is not None else None,
                extracted_session_id=self.cli_session_id, stderr_tail=self._stderr_tail(),
            )

        turn = _PendingTurn(
            task.invocation_id, task.conversation_id,
            on_step_reply=on_step_reply, on_async_result=on_async_result,
        )
        frame = encode_agy_stream_user_frame(task.text)

        with self._stdin_lock:
            with self._state_lock:
                if self._closed or proc.poll() is not None:
                    return None, PersistentTurnResult(
                        eof=True, returncode=proc.poll(),
                        extracted_session_id=self._last_session_id, stderr_tail=self._stderr_tail_locked(),
                    )
                if len(self._pending_turns) >= MAX_PENDING_TURNS:
                    return None, PersistentTurnResult(
                        result_error="pending_turn_queue_full",
                        extracted_session_id=self._last_session_id, stderr_tail=self._stderr_tail_locked(),
                    )
                queue_pos = len(self._pending_turns)
                turn.queued_behind = queue_pos
                if self._last_session_id is not None:
                    turn.extracted_session_id = self._last_session_id
                if queue_pos >= 1 and (on_async_result is not None or on_step_reply is not None):
                    turn.timed_out = True
                    turn.handed_to_async = True
                self._pending_turns.append(turn)

            try:
                proc.stdin.write(frame)
                proc.stdin.flush()
            except (BrokenPipeError, OSError, ValueError):
                with self._state_lock:
                    if turn in self._pending_turns:
                        self._pending_turns.remove(turn)
                    tail, sid = self._stderr_tail_locked(), self._last_session_id
                return None, PersistentTurnResult(
                    eof=True, returncode=proc.poll(), extracted_session_id=sid, stderr_tail=tail,
                )

        return turn, None

    def _timeout_result_locked(self, turn: _PendingTurn, *, has_more_pending: bool) -> PersistentTurnResult:
        return PersistentTurnResult(
            timed_out=True, extracted_session_id=turn.extracted_session_id or self._last_session_id,
            stderr_tail=self._stderr_tail_locked(), delivered_step_count=turn.delivered_step_count,
            delivered_segments=list(turn.delivered_segments), queued_behind=turn.queued_behind,
            has_more_pending=has_more_pending,
        )

    def wait_turn(
        self, turn: _PendingTurn, *, sync_wait_sec: float = 25.0,
        post_step_result_wait_sec: float = DEFAULT_POST_STEP_RESULT_WAIT_SEC,
    ) -> PersistentTurnResult:
        """Wait bounded window for turn completion or first incremental step; zero lock held while waiting."""
        with self._state_lock:
            if turn.handed_to_async:
                return self._timeout_result_locked(turn, has_more_pending=True)

        wait_budget = max(0.05, float(sync_wait_sec))
        deadline = time.monotonic() + wait_budget
        turn.first_step_or_done_event.wait(timeout=wait_budget)

        if not turn.done_event.is_set():
            with self._state_lock:
                got_step = turn.delivered_step_count > 0
            if got_step:
                grace = min(max(0.05, float(post_step_result_wait_sec)), max(0.0, deadline - time.monotonic()))
                if grace > 0.0:
                    turn.done_event.wait(timeout=grace)

        with self._state_lock:
            need_barrier = turn.delivered_step_count > 0
            if turn.done_event.is_set():
                rc = self._proc.poll() if (turn.eof and self._proc is not None) else None
                res = turn.to_result(returncode=rc, stderr_tail=self._stderr_tail_locked())
            else:
                turn.timed_out = True
                turn.handed_to_async = True
                res = self._timeout_result_locked(turn, has_more_pending=len(self._pending_turns) > 1)

        if need_barrier:
            self._dispatcher.barrier(timeout=DISPATCH_JOIN_TIMEOUT_SEC)
        return res

    def send_turn(
        self, task: InboundTurnTask, *, sync_wait_sec: float = 25.0,
        post_step_result_wait_sec: float = DEFAULT_POST_STEP_RESULT_WAIT_SEC,
        on_step_reply: Callable[[PersistentStepReply], None] | None = None,
        on_async_result: Callable[[PersistentTurnResult], None] | None = None,
    ) -> PersistentTurnResult:
        turn, immediate_res = self.enqueue_turn(
            task, on_step_reply=on_step_reply, on_async_result=on_async_result,
        )
        if immediate_res is not None or turn is None:
            return immediate_res or PersistentTurnResult(eof=True, stderr_tail=self._stderr_tail())
        return self.wait_turn(
            turn, sync_wait_sec=sync_wait_sec, post_step_result_wait_sec=post_step_result_wait_sec,
        )

    def stop(self, *, grace_sec: float = 3.0) -> None:
        with self._state_lock:
            self._closed = True
        self._drain_pending_turns_eof(returncode=None)

        proc = self._proc
        if proc is not None:
            if proc.stdin is not None:
                try:
                    proc.stdin.close()
                except OSError:
                    pass
            wait_step = max(0.2, min(3.0, float(grace_sec)))
            if proc.poll() is None:
                try:
                    proc.wait(timeout=wait_step)
                except subprocess.TimeoutExpired:
                    try:
                        proc.terminate()
                    except OSError:
                        pass
                    try:
                        proc.wait(timeout=min(1.5, wait_step))
                    except subprocess.TimeoutExpired:
                        try:
                            proc.kill()
                        except OSError:
                            pass
                        try:
                            proc.wait(timeout=1.0)
                        except subprocess.TimeoutExpired:
                            pass
            for pipe in (proc.stdout, proc.stderr):
                if pipe is not None:
                    try:
                        pipe.close()
                    except OSError:
                        pass

        for th in (self._stdout_thread, self._stderr_thread):
            if th.is_alive() and th is not threading.current_thread():
                th.join(timeout=1.5)

        self._drain_pending_turns_eof(returncode=proc.poll() if proc is not None else None)
        self._dispatcher.close(timeout=DISPATCH_JOIN_TIMEOUT_SEC)

        lease = self._lease
        self._lease = None
        if lease is not None:
            lease.release()


__all__ = [
    "DEFAULT_POST_STEP_RESULT_WAIT_SEC",
    "DISPATCH_JOIN_TIMEOUT_SEC",
    "DISPATCH_QUEUE_MAX_SIZE",
    "MAX_PENDING_TURNS",
    "PersistentCliProcess",
    "PersistentStepReply",
    "PersistentTurnResult",
    "encode_agy_stream_user_frame",
]

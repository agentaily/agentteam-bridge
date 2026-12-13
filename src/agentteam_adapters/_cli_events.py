"""CLI presets, extra_flags whitelist validation, and NDJSON event parsing."""
from __future__ import annotations

from dataclasses import dataclass, field
import json
import re
import subprocess
import threading
import time
from typing import Any, Callable, Literal, Mapping, Sequence

from .base import InboundTurnTask, LiveStatusSink
from .session_store import validate_session_id

STDERR_TAIL_MAX_CHARS: int = 16 * 1024

_EXPLICIT_SESSION_KEYS: tuple[str, ...] = (
    "session_id", "sessionId", "thread_id", "threadId", "conversation_id", "conversationId",
)
_SESSION_ID_EVENT_TYPES: frozenset[str] = frozenset(
    {"session", "session.started", "session_init", "thread.started"}
)
_RESUME_MARKERS: frozenset[str] = frozenset({"--resume", "-r", "--session", "--session-id", "resume"})
_EXTRA_FLAG_RE: re.Pattern[str] = re.compile(
    r"^--[a-z0-9][a-z0-9-]{0,47}(?:=[A-Za-z0-9._:/-]{1,64})?$"
)
_RESERVED_EXTRA_FLAGS: frozenset[str] = frozenset(
    {"-p", "--print", "--resume", "--conversation", "--input-format", "--output-format"}
)


@dataclass(frozen=True)
class CliPreset:
    name: str
    binary: str
    argv_template: tuple[str, ...]
    resume_argv_template: tuple[str, ...]
    default_input_mode: Literal["argv", "stdin", "stream_json"] = "stdin"
    persistent_argv_template: tuple[str, ...] | None = None
    persistent_resume_argv_template: tuple[str, ...] | None = None
    interactive_resume_argv_template: tuple[str, ...] = ()


AUTO_PRESET_ORDER: tuple[str, ...] = ("claude", "codex", "agy", "pi")

CLI_PRESETS: dict[str, CliPreset] = {
    "claude": CliPreset(
        name="claude",
        binary="claude",
        argv_template=("claude", "-p", "--output-format", "stream-json"),
        resume_argv_template=("claude", "-p", "--resume", "{session_id}", "--output-format", "stream-json"),
        default_input_mode="stdin",
        interactive_resume_argv_template=("claude", "--resume", "{session_id}"),
    ),
    "codex": CliPreset(
        name="codex",
        binary="codex",
        argv_template=("codex", "exec", "--json"),
        resume_argv_template=("codex", "exec", "resume", "--json", "{session_id}"),
        default_input_mode="stdin",
        interactive_resume_argv_template=("codex", "resume", "{session_id}"),
    ),
    "agy": CliPreset(
        name="agy",
        binary="agy",
        argv_template=("agy", "--output-format", "stream-json", "-p", "{text}"),
        resume_argv_template=("agy", "--resume", "{session_id}", "--output-format", "stream-json", "-p", "{text}"),
        default_input_mode="argv",
        persistent_argv_template=("agy", "--input-format", "stream-json", "--output-format", "stream-json"),
        persistent_resume_argv_template=(
            "agy", "--resume", "{session_id}", "--input-format", "stream-json", "--output-format", "stream-json",
        ),
        interactive_resume_argv_template=("agy", "--resume", "{session_id}"),
    ),
    "pi": CliPreset(
        name="pi",
        binary="pi",
        argv_template=("pi", "--mode", "json", "-p"),
        resume_argv_template=("pi", "--mode", "json", "-p", "--session", "{session_id}"),
        default_input_mode="stdin",
        interactive_resume_argv_template=("pi", "--session", "{session_id}"),
    ),
}


def build_interactive_resume_argv(
    preset_name: str | None,
    binary_name: str,
    session_id: str | None,
) -> list[str]:
    """Build a safe interactive terminal resume argv list for a validated CLI session ID."""
    sid = validate_session_id(session_id)
    if sid is None:
        return []
    clean_preset = preset_name.strip().lower() if isinstance(preset_name, str) else ""
    if clean_preset in CLI_PRESETS:
        tpl = CLI_PRESETS[clean_preset].interactive_resume_argv_template
        if tpl:
            return [tok.replace("{session_id}", sid) for tok in tpl]
    if (
        isinstance(binary_name, str)
        and binary_name
        and "/" not in binary_name
        and "\\" not in binary_name
        and binary_name not in (".", "..")
        and not binary_name.startswith("-")
        and not any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in binary_name)
    ):
        return [binary_name, "--resume", sid]
    return []


def validate_extra_flags(raw: Sequence[str] | None) -> tuple[str, ...]:
    if not raw:
        return ()
    if isinstance(raw, (str, bytes)):
        raise ValueError("extra_flags must be a sequence of CLI flag strings")
    cleaned: list[str] = []
    for item in raw:
        if not isinstance(item, str) or not item:
            raise ValueError("extra_flags elements must be non-empty strings")
        if ".." in item or any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in item):
            raise ValueError(f"Unsafe extra flag rejected: {item!r}")
        if _EXTRA_FLAG_RE.fullmatch(item) is None:
            raise ValueError(f"Invalid extra flag format: {item!r}")
        flag_name = item.split("=", 1)[0].lower()
        if flag_name in _RESERVED_EXTRA_FLAGS:
            raise ValueError(f"Reserved extra flag forbidden: {flag_name!r}")
        cleaned.append(item)
    return tuple(cleaned)


def inject_extra_flags(argv: list[str], extra_flags: tuple[str, ...]) -> list[str]:
    if not extra_flags:
        return argv
    for idx, tok in enumerate(argv):
        if tok in ("-p", "--print"):
            return [*argv[:idx], *extra_flags, *argv[idx:]]
    return [*argv, *extra_flags]


def _first_valid_id(mapping: Mapping[str, Any], keys: Sequence[str]) -> str | None:
    for key in keys:
        sid = validate_session_id(mapping.get(key))
        if sid is not None:
            return sid
    return None


def extract_session_id_from_event(ev: Mapping[str, Any]) -> str | None:
    """Extract and whitelist-validate a CLI session/thread ID from one NDJSON/JSON event."""
    if not isinstance(ev, Mapping):
        return None
    if sid := _first_valid_id(ev, _EXPLICIT_SESSION_KEYS):
        return sid
    for nested_key, sub_keys in (
        ("session", ("id", "session_id", "sessionId")),
        ("thread", ("id", "thread_id", "threadId")),
    ):
        nested = ev.get(nested_key)
        if isinstance(nested, Mapping):
            if sid := _first_valid_id(nested, sub_keys):
                return sid
    ev_type = str(ev.get("type") or ev.get("event") or "").strip().lower()
    if ev_type in _SESSION_ID_EVENT_TYPES:
        if sid := validate_session_id(ev.get("id")):
            return sid
    for wrapper_key in ("data", "result", "init", "step_update"):
        wrapped = ev.get(wrapper_key)
        if isinstance(wrapped, Mapping):
            if sid := _first_valid_id(wrapped, _EXPLICIT_SESSION_KEYS):
                return sid
    return None


def validate_argv_seq(raw: Any, name: str, *, require_session_placeholder: bool = False) -> list[str]:
    if isinstance(raw, (str, bytes)) or not isinstance(raw, Sequence) or len(raw) == 0:
        raise ValueError(f"{name} must be a non-empty list[str]; shell strings are forbidden")
    cleaned: list[str] = []
    for item in raw:
        if not isinstance(item, str) or not item:
            raise ValueError(f"{name} elements must be non-empty strings")
        cleaned.append(item)
    if require_session_placeholder and not any("{session_id}" in tok for tok in cleaned):
        raise ValueError(f"{name} must include '{{session_id}}' placeholder")
    return cleaned


def derive_resume_template(preset_name: str, tpl: list[str]) -> list[str] | None:
    if preset_name not in CLI_PRESETS or any(tok in _RESUME_MARKERS for tok in tpl):
        return None
    if preset_name == "agy":
        return [tpl[0], "--resume", "{session_id}", *tpl[1:]]
    if preset_name == "claude":
        if len(tpl) >= 2 and tpl[1] in ("-p", "--print"):
            return [tpl[0], tpl[1], "--resume", "{session_id}", *tpl[2:]]
        return [tpl[0], "--resume", "{session_id}", *tpl[1:]]
    if preset_name == "codex":
        return [tpl[0], "exec", "resume", *tpl[2:], "{session_id}"] if len(tpl) >= 2 and tpl[1] == "exec" else None
    if preset_name == "pi":
        if tpl and tpl[-1] == "{text}":
            return [*tpl[:-1], "--session", "{session_id}", "{text}"]
        return [*tpl, "--session", "{session_id}"]
    return None


_SUBAGENT_RUNNING_STATUSES: frozenset[str] = frozenset(
    {"running", "active", "in_progress", "started", "pending", "spawned"}
)
_SUBAGENT_WAITING_STATUSES: frozenset[str] = frozenset({"waiting", "paused", "queued"})
_SUBAGENT_DONE_STATUSES: frozenset[str] = frozenset(
    {"done", "completed", "finished", "failed", "error", "canceled", "cancelled", "stopped"}
)


def _first_nonempty_str(mapping: Mapping[str, Any], keys: Sequence[str]) -> str:
    for key in keys:
        val = mapping.get(key)
        if isinstance(val, str):
            clean = val.strip()
            if clean:
                return clean
    return ""


def _resolve_subagent_status(sinfo: Mapping[str, Any], step_state: str) -> str:
    raw_status = str(sinfo.get("status") or "").strip().lower()
    if raw_status in _SUBAGENT_RUNNING_STATUSES:
        return "running"
    if raw_status in _SUBAGENT_WAITING_STATUSES:
        return "waiting"
    if raw_status in _SUBAGENT_DONE_STATUSES:
        return "done"
    if step_state == "ACTIVE":
        return "running"
    if step_state == "DONE" and (
        sinfo.get("is_async") is True
        or sinfo.get("async") is True
        or sinfo.get("background") is True
        or str(sinfo.get("mode") or "").strip().lower() == "async"
    ):
        return "running"
    return "done"


def _handle_step_subagent(
    live_status: LiveStatusSink | None,
    su: Mapping[str, Any],
    step_state: str,
) -> None:
    if live_status is None:
        return
    raw_info = su.get("subagent_info")
    sinfo: Mapping[str, Any] = raw_info if isinstance(raw_info, Mapping) else {}
    step_idx = su.get("step_index", 0)
    subagent_id = _first_nonempty_str(
        sinfo, ("subagent_id", "id", "conversation_id", "agent_id", "name")
    ) or f"sa_step_{step_idx}"
    role = _first_nonempty_str(sinfo, ("role", "agent_name", "name", "type")) or "Subagent"
    mapped_status = _resolve_subagent_status(sinfo, step_state)
    activity = _first_nonempty_str(sinfo, ("activity", "task", "summary"))
    detail = _first_nonempty_str(sinfo, ("detail", "description"))
    type_name = _first_nonempty_str(sinfo, ("type_name", "typeName", "type")) or "subagent"
    model_label = _first_nonempty_str(sinfo, ("model", "model_label", "modelLabel"))
    workspace_mode = _first_nonempty_str(sinfo, ("workspace_mode", "workspaceMode"))
    workspace_label = _first_nonempty_str(sinfo, ("workspace_label", "workspaceLabel"))
    worktree_name = _first_nonempty_str(sinfo, ("worktree_name", "worktreeName"))
    git_branch = _first_nonempty_str(sinfo, ("branch", "git_branch", "gitBranch"))
    try:
        live_status.upsert_subagent(
            subagent_id=subagent_id,
            role=role,
            status=mapped_status,
            activity=activity,
            detail=detail,
            type_name=type_name,
            model_label=model_label,
            workspace_mode=workspace_mode,
            workspace_label=workspace_label,
            worktree_name=worktree_name,
            git_branch=git_branch,
        )
    except Exception:
        pass
    if step_state == "ACTIVE" or mapped_status == "running":
        _emit_status(live_status, "tool_running", f"Subagent: {role}", detail or activity)


def _emit_status(sink: LiveStatusSink | None, phase: str, activity: str, detail: str = "") -> None:
    if sink is None:
        return
    try:
        sink.update_status(phase=phase, activity=activity, detail=detail)
    except Exception:
        pass


def handle_ndjson_event(
    live_status: LiveStatusSink | None,
    ev: Mapping[str, Any],
    result_texts: list[str],
    assistant_texts: list[str],
    delta_texts: list[str],
    result_blocks: list[dict[str, Any]],
    error_holder: list[str],
) -> None:
    etype = str(ev.get("type") or ev.get("event") or "").strip().lower()
    if etype == "init":
        _emit_status(live_status, "thinking", "Session ready")
    elif etype == "step_update":
        su = ev.get("step_update")
        if isinstance(su, Mapping):
            step_type = str(su.get("step_type") or "").strip().lower()
            step_state = str(su.get("state") or "").strip().upper()
            text_delta = su.get("text_delta")
            if step_type == "agent_response":
                if isinstance(text_delta, str) and text_delta:
                    delta_texts.append(text_delta)
                    _emit_status(live_status, "responding", "Responding")
                elif step_state == "DONE":
                    full_text = su.get("text")
                    if isinstance(full_text, str) and full_text.strip():
                        _emit_status(live_status, "responding", "Responding")
            elif step_type == "subagent":
                _handle_step_subagent(live_status, su, step_state)
            elif step_state == "ACTIVE":
                phase = "tool_running" if "tool" in step_type else "thinking"
                _emit_status(live_status, phase, step_type or phase)
    elif etype in ("thinking", "tool_use", "tool_running", "responding"):
        phase = "tool_running" if etype in ("tool_use", "tool_running") else etype
        _emit_status(live_status, phase, str(ev.get("activity") or ev.get("name") or etype), str(ev.get("detail") or ""))
    elif etype == "subagent" and live_status is not None:
        try:
            live_status.upsert_subagent(
                subagent_id=str(ev.get("id") or "sa_default"),
                role=str(ev.get("role") or "Subagent"),
                status=str(ev.get("status") or "running"),
                activity=str(ev.get("activity") or ""),
                detail=str(ev.get("detail") or ""),
                type_name=str(ev.get("type_name") or ev.get("typeName") or "subagent"),
                model_label=str(ev.get("model") or ev.get("modelLabel") or ""),
                workspace_mode=str(ev.get("workspace_mode") or ev.get("workspaceMode") or ""),
                workspace_label=str(ev.get("workspace_label") or ev.get("workspaceLabel") or ""),
                worktree_name=str(ev.get("worktree_name") or ev.get("worktreeName") or ""),
                git_branch=str(ev.get("branch") or ev.get("gitBranch") or ""),
            )
        except Exception:
            pass
    elif etype == "assistant":
        _emit_status(live_status, "responding", "Responding")
        if isinstance(ev.get("text"), str) and ev["text"]:
            assistant_texts.append(ev["text"])
        msg = ev.get("message")
        if isinstance(msg, Mapping) and isinstance(msg.get("content"), list):
            for item in msg["content"]:
                if isinstance(item, Mapping) and item.get("type") == "text" and isinstance(item.get("text"), str) and item["text"]:
                    assistant_texts.append(item["text"])
    elif etype == "result":
        blks = ev.get("blocks")
        if isinstance(blks, list) and blks:
            result_blocks.extend(dict(b) for b in blks if isinstance(b, Mapping))
        res_val = ev.get("result")
        if isinstance(res_val, Mapping):
            status = str(res_val.get("status") or "SUCCESS").strip().upper()
            if status != "SUCCESS":
                error_holder.append(str(res_val.get("error") or status))
            resp_text = res_val.get("response")
            if isinstance(resp_text, str) and resp_text:
                result_texts.append(resp_text)
        elif isinstance(ev.get("text"), str) and ev["text"]:
            result_texts.append(ev["text"])
        elif isinstance(res_val, str) and res_val:
            result_texts.append(res_val)
    elif etype == "item.completed":
        item = ev.get("item")
        if isinstance(item, Mapping) and str(item.get("type") or "").strip().lower() == "agent_message":
            if isinstance(item.get("text"), str) and item["text"]:
                assistant_texts.append(item["text"])


@dataclass
class AttemptResult:
    timed_out: bool
    returncode: int | None
    result_blocks: list[dict[str, Any]]
    result_texts: list[str]
    assistant_texts: list[str]
    delta_texts: list[str] = field(default_factory=list)
    plain_lines: list[str] = field(default_factory=list)
    extracted_session_id: str | None = None
    result_error: str = ""
    stderr_tail: str = ""

    def final_text(self) -> str:
        return (
            "\n".join(self.result_texts).strip()
            or "\n".join(self.assistant_texts).strip()
            or "".join(self.delta_texts).strip()
            or "\n".join(self.plain_lines).strip()
        )

    def has_reply(self) -> bool:
        return bool(self.result_blocks or self.final_text())


def run_oneshot_subprocess(
    *,
    argv: list[str],
    env: dict[str, str],
    cwd: str | None,
    task: InboundTurnTask,
    deadline: float,
    input_mode: Literal["argv", "stdin"],
    live_status: LiveStatusSink | None,
    active_lock: threading.Lock,
    active_procs: dict[str, tuple[str, Any]],
    process_factory: Callable[..., Any] | None = None,
) -> AttemptResult:
    popen_kwargs: dict[str, Any] = {
        "stdin": subprocess.PIPE, "stdout": subprocess.PIPE, "stderr": subprocess.PIPE,
        "cwd": cwd, "env": env, "shell": False, "text": True, "encoding": "utf-8", "errors": "replace",
    }
    proc = process_factory(argv, **popen_kwargs) if process_factory is not None else subprocess.Popen(argv, **popen_kwargs)
    with active_lock:
        active_procs[task.invocation_id] = (task.conversation_id, proc)

    result_texts: list[str] = []
    assistant_texts: list[str] = []
    delta_texts: list[str] = []
    result_blocks: list[dict[str, Any]] = []
    plain_lines: list[str] = []
    error_holder: list[str] = []
    extracted_sid: list[str | None] = [None]
    stderr_chunks: list[str] = []
    stderr_len = [0]

    def _read_stdout() -> None:
        if proc.stdout is None:
            return
        try:
            for raw_line in proc.stdout:
                line = raw_line.strip()
                if not line:
                    continue
                try:
                    parsed = json.loads(line)
                except json.JSONDecodeError:
                    plain_lines.append(line)
                    continue
                if isinstance(parsed, Mapping):
                    if sid := extract_session_id_from_event(parsed):
                        extracted_sid[0] = sid
                    handle_ndjson_event(live_status, parsed, result_texts, assistant_texts, delta_texts, result_blocks, error_holder)
                else:
                    plain_lines.append(line)
        except (ValueError, OSError):
            pass

    def _read_stderr() -> None:
        if proc.stderr is None:
            return
        try:
            while chunk := proc.stderr.read(4096):
                stderr_chunks.append(chunk)
                stderr_len[0] += len(chunk)
                while stderr_len[0] > STDERR_TAIL_MAX_CHARS and len(stderr_chunks) > 1:
                    stderr_len[0] -= len(stderr_chunks.pop(0))
        except (ValueError, OSError):
            pass

    stdout_reader = threading.Thread(target=_read_stdout, daemon=True)
    stderr_reader = threading.Thread(target=_read_stderr, daemon=True)
    stdout_reader.start()
    stderr_reader.start()
    timed_out, returncode = False, None
    try:
        if proc.stdin is not None:
            try:
                if input_mode == "stdin":
                    proc.stdin.write(task.text)
            except BrokenPipeError:
                pass
            finally:
                try:
                    proc.stdin.close()
                except OSError:
                    pass
        stdout_reader.join(timeout=max(0.1, deadline - time.monotonic()))
        if stdout_reader.is_alive():
            timed_out = True
        else:
            try:
                returncode = proc.wait(timeout=max(0.1, deadline - time.monotonic()))
            except subprocess.TimeoutExpired:
                timed_out = True
        if not timed_out:
            stderr_reader.join(timeout=min(1.0, max(0.1, deadline - time.monotonic())))
    finally:
        with active_lock:
            active_procs.pop(task.invocation_id, None)
        for pipe in (proc.stdin, proc.stdout, proc.stderr):
            if pipe is not None:
                try:
                    pipe.close()
                except Exception:
                    pass

    return AttemptResult(
        timed_out=timed_out, returncode=returncode, result_blocks=result_blocks, result_texts=result_texts,
        assistant_texts=assistant_texts, delta_texts=delta_texts, plain_lines=plain_lines,
        extracted_session_id=extracted_sid[0], result_error=error_holder[0] if error_holder else "",
        stderr_tail="".join(stderr_chunks)[-STDERR_TAIL_MAX_CHARS:],
    )

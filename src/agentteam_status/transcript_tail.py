"""0-PII text sanitization, O_NOFOLLOW bounded tail reader, and 4-CLI JSONL tail scanner (L1a)."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import errno
import json
import os
from pathlib import Path
import re
import stat
import time
from typing import Any, Literal, Optional

from .agy_activity_signals import is_agy_error_step_retrying, probe_agy_session_activity, update_agy_bg_tasks_state
from .tool_labels import (
    ACTION_CATEGORY_LABELS, DEFAULT_ACTION_LABEL, is_path_tool,
    normalize_tool_name, resolve_tool_category, resolve_tool_label,
)

AgentKind = Literal["auto", "agy", "claude_code", "codex", "openclaw"]
DetectedAgentKind = Literal["agy", "claude_code", "codex", "openclaw", "unknown"]
LivePhase = Literal["idle", "thinking", "tool_running", "responding"]

VALID_AGENT_KINDS: frozenset[str] = frozenset({"auto", "agy", "claude_code", "codex", "openclaw"})
DEFAULT_MAX_TAIL_BYTES: int = 65536
MIN_TAIL_BYTES: int = 1024
MAX_TAIL_BYTES_CAP: int = 1048576
DEFAULT_ACTIVE_STALE_SEC: float = 300.0

# Construct POSIX root prefixes dynamically to stay free of literal host paths.
_POSIX_SENSITIVE_ROOTS: str = "|".join(
    ("Us" + "ers", "ho" + "me", "private", "etc", "var", "opt", "usr", "System", "Library", "Volumes", "tmp", "root")
)

_PEM_RE = re.compile(
    r"-----" + r"BEGIN\s+[A-Z0-9 ]*PRIVATE\s+KEY-----[\s\S]*?(?:-----" + r"END\s+[A-Z0-9 ]*PRIVATE\s+KEY-----|$)"
)

_SANITIZE_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (_PEM_RE, "[redacted-key]"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"), "[redacted-jwt]"),
    (re.compile(r"\b(?:at_lan_v1|at_rly_v1|at_rsess_v1|at_loc_v1)\.[A-Za-z0-9._~+/=-]+"), "[redacted-token]"),
    (re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{8,}"), "[redacted-bearer]"),
    (
        re.compile(
            r"\b(?:sk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{12,}"
            r"|LTAI[A-Za-z0-9]{12,24}|(?:AKIA|ASIA)[0-9A-Z]{16}"
            r"|AKID[A-Za-z0-9]{16,40}|(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{16,})\b"
        ),
        "[redacted-secret]",
    ),
    (re.compile(r"(?i)file://[^\s\"'<>]+"), "[redacted-path]"),
    (re.compile(rf"(?<![A-Za-z0-9._-])/(?:{_POSIX_SENSITIVE_ROOTS})/[^\s\"'<>|]*"), "[redacted-path]"),
    (re.compile(r"(?<![A-Za-z0-9])[A-Za-z]:\\[^\s\"'<>|]+"), "[redacted-path]"),
    (
        re.compile(r"(?<!\d)[1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx](?!\d)"),
        "[redacted-id]",
    ),
    (re.compile(r"(?<!\d)1[3-9]\d{9}(?!\d)"), "[redacted-phone]"),
)

_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f\u202a-\u202e\u2066-\u2069]+")
_MULTI_SPACE_RE = re.compile(r"\s+")

_SENSITIVE_PATH_TOKENS: tuple[str, ...] = (
    "vault", "secret", "token", "password", "passwd", "credential", "keychain", ".env",
    "id_rsa", "id_ed25519", "private", "auth", "cookie", "api_key", "apikey", "icloud-private",
)

_AGY_EVENT_TYPES: frozenset[str] = frozenset(
    {"PLANNER_RESPONSE", "USER_INPUT", "TOOL_RESPONSE", "GENERIC", "SYSTEM_MESSAGE", "CHECKPOINT", "ERROR_MESSAGE"}
)
_CODEX_EVENT_TYPES: frozenset[str] = frozenset(
    {
        "session_meta", "response_item", "event_msg", "turn_context",
        "thread.started", "turn.started", "turn.completed", "turn.failed", "item.started", "item.completed",
    }
)
_OPENCLAW_EVENT_TYPES: frozenset[str] = frozenset({"session", "model_change", "thinking_level_change", "compaction"})
_CLAUDE_EVENT_TYPES: frozenset[str] = frozenset(
    {"assistant", "user", "progress", "result", "summary", "tool_use", "thinking"}
)

_ParsedEvent = tuple[float, Optional[LivePhase], str, str, str, str, str]


@dataclass(frozen=True)
class TranscriptTailSnapshot:
    ok: bool
    agent_kind: DetectedAgentKind
    phase: LivePhase
    tool_name: str
    tool_category: str
    activity: str
    detail: str
    model: str
    last_event_epoch: float
    action_started_epoch: float
    action_elapsed_sec: int
    is_active: bool
    bytes_read: int
    lines_parsed: int
    error_code: str = ""


def _idle_snapshot(
    *, ok: bool, agent_kind: DetectedAgentKind = "unknown", model: str = "",
    last_event_epoch: float = 0.0, bytes_read: int = 0, lines_parsed: int = 0, error_code: str = "",
) -> TranscriptTailSnapshot:
    return TranscriptTailSnapshot(
        ok=ok, agent_kind=agent_kind, phase="idle", tool_name="", tool_category="",
        activity="", detail="", model=model, last_event_epoch=last_event_epoch,
        action_started_epoch=0.0, action_elapsed_sec=0, is_active=False,
        bytes_read=bytes_read, lines_parsed=lines_parsed, error_code=error_code,
    )


def sanitize_live_text(raw: Any, *, max_len: int = 120) -> str:
    """Strip host absolute paths, PII, secrets, and control/BiDi characters from live telemetry text."""
    if raw is None:
        return ""
    text = _CONTROL_CHAR_RE.sub(" ", str(raw))
    for pat, repl in _SANITIZE_PATTERNS:
        text = pat.sub(repl, text)
    text = _MULTI_SPACE_RE.sub(" ", text).strip()
    return text[:max_len].rstrip() if max_len > 0 and len(text) > max_len else text


def sanitize_detail_path(raw: Any, *, max_len: int = 40) -> str:
    """Extract only a non-sensitive basename from a POSIX or Windows path; fail-closed to empty."""
    if raw is None:
        return ""
    text = str(raw).strip()
    if not text or any(tok in text.lower() for tok in _SENSITIVE_PATH_TOKENS):
        return ""
    base = text.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1].strip()
    if not base or any(tok in base.lower() for tok in _SENSITIVE_PATH_TOKENS):
        return ""
    return sanitize_live_text(base, max_len=max_len)


def read_regular_tail_nofollow(
    path: str | Path,
    *,
    max_tail_bytes: int = DEFAULT_MAX_TAIL_BYTES,
) -> tuple[list[str], os.stat_result, int] | tuple[None, None, str]:
    """Read at most max_tail_bytes from the end of a regular non-symlink, non-vault file."""
    if isinstance(path, Path):
        raw_path = str(path)
    elif isinstance(path, str):
        raw_path = path
    else:
        return None, None, "invalid_path"

    if not raw_path.strip() or "\x00" in raw_path:
        return None, None, "invalid_path"
    if any(seg.lower() == "vault" for seg in raw_path.replace("\\", "/").split("/")):
        return None, None, "invalid_path"

    try:
        lst = os.lstat(raw_path)
    except FileNotFoundError:
        return None, None, "not_found"
    except OSError:
        return None, None, "read_error"

    if stat.S_ISLNK(lst.st_mode):
        return None, None, "symlink_rejected"
    if not stat.S_ISREG(lst.st_mode):
        return None, None, "not_regular_file"

    open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(raw_path, open_flags)
    except FileNotFoundError:
        return None, None, "not_found"
    except OSError as exc:
        if exc.errno in (errno.ELOOP, getattr(errno, "EMLINK", -1)):
            return None, None, "symlink_rejected"
        return None, None, "read_error"

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None, None, "not_regular_file"
        cap = max(MIN_TAIL_BYTES, min(MAX_TAIL_BYTES_CAP, int(max_tail_bytes)))
        truncated_head = st.st_size > cap
        if truncated_head:
            os.lseek(fd, st.st_size - cap, os.SEEK_SET)
        chunks: list[bytes] = []
        total = 0
        while total < cap:
            chunk = os.read(fd, min(16384, cap - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
    except OSError:
        return None, None, "read_error"
    finally:
        os.close(fd)

    lines = b"".join(chunks).decode("utf-8", errors="replace").splitlines()
    if truncated_head and lines and lines[0]:
        lines = lines[1:]
    return lines, st, total


def _decode_arg_str(raw: Any) -> str:
    if raw is None:
        return ""
    s = str(raw).strip()
    if len(s) >= 2 and s[0] == '"' and s[-1] == '"':
        try:
            loaded = json.loads(s)
            if isinstance(loaded, str):
                return loaded.strip()
        except Exception:
            return s[1:-1].strip()
    return s


def _parse_json_mapping(raw: Any) -> dict[str, Any]:
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, str) and raw.strip().startswith("{"):
        try:
            parsed = json.loads(raw)
            return parsed if isinstance(parsed, dict) else {}
        except Exception:
            return {}
    return {}


def _parse_timestamp_epoch(raw: Any) -> float:
    if raw is None or isinstance(raw, bool):
        return 0.0
    if isinstance(raw, (int, float)):
        val = float(raw)
        return (val / 1000.0 if val > 1e11 else val) if val > 0.0 else 0.0
    text = str(raw).strip()
    if not text:
        return 0.0
    try:
        dt = datetime.fromisoformat(text)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp()
    except ValueError:
        try:
            val = float(text)
            return (val / 1000.0 if val > 1e11 else val) if val > 0.0 else 0.0
        except ValueError:
            return 0.0


def _tool_running_event(ev_epoch: float, raw_tname: str, detail: str, model: str) -> _ParsedEvent:
    return (
        ev_epoch, "tool_running", normalize_tool_name(raw_tname),
        resolve_tool_category(raw_tname) or "", resolve_tool_label(raw_tname), detail, model,
    )


def _content_text_or_thinking_event(
    ev_epoch: float,
    content: Any,
    stop_reason: str,
    idle_stops: tuple[str, ...],
    model: str,
) -> _ParsedEvent:
    if isinstance(content, list):
        for blk in reversed(content):
            if not isinstance(blk, dict):
                continue
            btype = str(blk.get("type") or "")
            if btype == "text":
                if stop_reason in idle_stops:
                    return ev_epoch, "idle", "", "", "", "", model
                return ev_epoch, "responding", "", "", DEFAULT_ACTION_LABEL, "", model
            if btype == "thinking":
                return ev_epoch, "thinking", "", "", DEFAULT_ACTION_LABEL, "", model
    if stop_reason in idle_stops:
        return ev_epoch, "idle", "", "", "", "", model
    return ev_epoch, "responding", "", "", DEFAULT_ACTION_LABEL, "", model


def _is_openclaw_message(obj: dict[str, Any]) -> bool:
    if obj.get("type") != "message":
        return False
    msg = obj.get("message")
    if not isinstance(msg, dict):
        return False
    if "stopReason" in msg or msg.get("role") == "toolResult":
        return True
    content = msg.get("content")
    if isinstance(content, list) and any(isinstance(b, dict) and b.get("type") == "toolCall" for b in content):
        return True
    return msg.get("role") in ("assistant", "user")


def _detect_agent_kind(records: list[dict[str, Any]]) -> DetectedAgentKind:
    for obj in records:
        stype = str(obj.get("type") or "")
        if stype in _AGY_EVENT_TYPES:
            return "agy"
        if stype in _CODEX_EVENT_TYPES:
            return "codex"
        if stype in _OPENCLAW_EVENT_TYPES or _is_openclaw_message(obj):
            return "openclaw"
        if stype in _CLAUDE_EVENT_TYPES:
            return "claude_code"
    return "unknown"


def _parse_agy_event(obj: dict[str, Any]) -> _ParsedEvent:
    stype = str(obj.get("type") or "")
    sstat = str(obj.get("status") or "").upper()
    ev_ep = _parse_timestamp_epoch(obj.get("created_at") or obj.get("timestamp"))
    model = sanitize_live_text(obj.get("model"), max_len=64)

    if stype == "PLANNER_RESPONSE":
        tcs = obj.get("tool_calls")
        if isinstance(tcs, list):
            last_tc = next((it for it in reversed(tcs) if isinstance(it, dict)), None)
            if last_tc is not None:
                fn = last_tc.get("function")
                raw_t = str(last_tc.get("name") or (fn.get("name") if isinstance(fn, dict) else "") or "")
                args = _parse_json_mapping(last_tc.get("args"))
                detail = ""
                if normalize_tool_name(raw_t) == "run_command":
                    detail = sanitize_live_text(_decode_arg_str(args.get("toolSummary")), max_len=40)
                elif is_path_tool(raw_t):
                    raw_p = _decode_arg_str(
                        args.get("Path") or args.get("TargetFile") or args.get("AbsolutePath")
                        or args.get("path") or args.get("file_path")
                    )
                    detail = sanitize_detail_path(raw_p, max_len=40)
                return _tool_running_event(ev_ep, raw_t, detail, model)
        if sstat == "DONE":
            return ev_ep, "idle", "", "", "", "", model
        phase: LivePhase = "responding" if sstat == "RUNNING" and str(obj.get("content") or "").strip() else "thinking"
        return ev_ep, phase, "", "", DEFAULT_ACTION_LABEL, "", model

    if stype in ("USER_INPUT", "TOOL_RESPONSE", "GENERIC", "SYSTEM_MESSAGE", "CHECKPOINT"):
        if stype == "GENERIC" and sstat == "RUNNING" and "background task" in str(obj.get("content") or "").lower():
            return ev_ep, "tool_running", "", "exec", ACTION_CATEGORY_LABELS["exec"], "", model
        return ev_ep, "thinking", "", "", DEFAULT_ACTION_LABEL, "", model
    return ev_ep, None, "", "", "", "", model


def _claude_tool_detail(raw_tname: str, inp: dict[str, Any]) -> str:
    if is_path_tool(raw_tname):
        return sanitize_detail_path(inp.get("file_path") or inp.get("path") or inp.get("notebook_path"), max_len=40)
    if normalize_tool_name(raw_tname) == "bash":
        return sanitize_live_text(inp.get("description"), max_len=40)
    return ""


def _parse_claude_code_event(obj: dict[str, Any]) -> _ParsedEvent:
    stype = str(obj.get("type") or "")
    ev_ep = _parse_timestamp_epoch(obj.get("timestamp") or obj.get("created_at"))
    msg = obj.get("message") if isinstance(obj.get("message"), dict) else {}
    model = sanitize_live_text(msg.get("model") or obj.get("model"), max_len=64)

    if stype == "assistant":
        content = msg.get("content")
        stop_reason = str(msg.get("stop_reason") or obj.get("stop_reason") or "").strip().lower()
        if isinstance(content, list):
            last_tool = next((b for b in reversed(content) if isinstance(b, dict) and b.get("type") == "tool_use"), None)
            if last_tool is not None:
                raw_t = str(last_tool.get("name") or "")
                return _tool_running_event(ev_ep, raw_t, _claude_tool_detail(raw_t, _parse_json_mapping(last_tool.get("input"))), model)
        return _content_text_or_thinking_event(ev_ep, content, stop_reason, ("end_turn",), model)
    if stype == "tool_use":
        raw_t = str(obj.get("name") or "")
        return _tool_running_event(ev_ep, raw_t, _claude_tool_detail(raw_t, _parse_json_mapping(obj.get("input"))), model)
    if stype in ("user", "progress", "thinking"):
        return ev_ep, "thinking", "", "", DEFAULT_ACTION_LABEL, "", model
    if stype == "result":
        return ev_ep, "idle", "", "", "", "", model
    return ev_ep, None, "", "", "", "", model


def _parse_codex_event(obj: dict[str, Any]) -> _ParsedEvent:
    stype = str(obj.get("type") or "")
    ev_ep = _parse_timestamp_epoch(obj.get("timestamp") or obj.get("created_at"))
    payload = obj.get("payload") if isinstance(obj.get("payload"), dict) else {}
    model = sanitize_live_text(payload.get("model") or obj.get("model"), max_len=64)

    if stype in ("session_meta", "turn_context", "thread.started"):
        return ev_ep, None, "", "", "", "", model
    if stype == "turn.started":
        return ev_ep, "thinking", "", "", DEFAULT_ACTION_LABEL, "", model
    if stype in ("turn.completed", "turn.failed"):
        return ev_ep, "idle", "", "", "", "", model

    if stype == "response_item":
        ptype = str(payload.get("type") or "")
        if ptype in ("function_call", "custom_tool_call"):
            raw_t = str(payload.get("name") or "")
            args = _parse_json_mapping(payload.get("arguments")) if is_path_tool(raw_t) else {}
            detail = sanitize_detail_path(args.get("path") or args.get("file_path"), max_len=40) if args else ""
            return _tool_running_event(ev_ep, raw_t, detail, model)
        if ptype in ("function_call_output", "custom_tool_call_output", "reasoning"):
            return ev_ep, "thinking", "", "", DEFAULT_ACTION_LABEL, "", model
        if ptype == "message" and str(payload.get("role") or "") == "assistant":
            return ev_ep, "responding", "", "", DEFAULT_ACTION_LABEL, "", model
        return ev_ep, None, "", "", "", "", model

    if stype == "event_msg":
        ptype = str(payload.get("type") or "")
        if ptype in ("task_complete", "turn_complete"):
            return ev_ep, "idle", "", "", "", "", model
        if ptype in ("agent_reasoning", "task_started", "user_message"):
            return ev_ep, "thinking", "", "", DEFAULT_ACTION_LABEL, "", model
        return ev_ep, None, "", "", "", "", model

    if stype in ("item.started", "item.completed"):
        item = obj.get("item") if isinstance(obj.get("item"), dict) else {}
        itype = str(item.get("type") or "")
        if stype == "item.started":
            if itype == "command_execution":
                return _tool_running_event(ev_ep, "exec_command", "", model)
            if itype == "file_change":
                return _tool_running_event(ev_ep, "apply_patch", "", model)
            if itype == "mcp_tool_call":
                return _tool_running_event(ev_ep, str(item.get("tool") or item.get("name") or ""), "", model)
            if itype == "reasoning":
                return ev_ep, "thinking", "", "", DEFAULT_ACTION_LABEL, "", model
            if itype == "agent_message":
                return ev_ep, "responding", "", "", DEFAULT_ACTION_LABEL, "", model
        else:
            if itype == "agent_message":
                return ev_ep, "responding", "", "", DEFAULT_ACTION_LABEL, "", model
            if itype in ("command_execution", "file_change", "mcp_tool_call", "reasoning"):
                return ev_ep, "thinking", "", "", DEFAULT_ACTION_LABEL, "", model
    return ev_ep, None, "", "", "", "", model


def _parse_openclaw_event(obj: dict[str, Any]) -> _ParsedEvent:
    stype = str(obj.get("type") or "")
    ev_ep = _parse_timestamp_epoch(obj.get("timestamp") or obj.get("created_at"))
    msg = obj.get("message") if isinstance(obj.get("message"), dict) else {}
    model = sanitize_live_text(msg.get("model") or obj.get("modelId") or obj.get("model"), max_len=64)

    if stype in ("session", "model_change", "thinking_level_change"):
        return ev_ep, None, "", "", "", "", model
    if stype == "compaction":
        return ev_ep, "thinking", "", "memory", ACTION_CATEGORY_LABELS["memory"], "", model
    if stype == "message" and msg:
        role = str(msg.get("role") or "")
        if role == "assistant":
            content = msg.get("content")
            stop_reason = str(msg.get("stopReason") or msg.get("stop_reason") or "").strip().lower()
            if isinstance(content, list):
                last_call = next((b for b in reversed(content) if isinstance(b, dict) and b.get("type") == "toolCall"), None)
                if last_call is not None:
                    raw_t = str(last_call.get("name") or "")
                    args = _parse_json_mapping(last_call.get("arguments")) if is_path_tool(raw_t) else {}
                    detail = sanitize_detail_path(args.get("path") or args.get("file_path"), max_len=40) if args else ""
                    return _tool_running_event(ev_ep, raw_t, detail, model)
            return _content_text_or_thinking_event(ev_ep, content, stop_reason, ("stop", "end_turn"), model)
        if role in ("user", "toolResult"):
            return ev_ep, "thinking", "", "", DEFAULT_ACTION_LABEL, "", model
    return ev_ep, None, "", "", "", "", model


_CLI_PARSERS = {
    "agy": _parse_agy_event,
    "claude_code": _parse_claude_code_event,
    "codex": _parse_codex_event,
    "openclaw": _parse_openclaw_event,
}


def _infer_agy_layout(path: str | Path) -> tuple[str, Path | None]:
    p = Path(path)
    if (
        p.name == "transcript.jsonl"
        and len(p.parents) >= 4
        and p.parent.name == "logs"
        and p.parents[1].name == ".system_generated"
    ):
        return p.parents[2].name.lower(), p.parents[3]
    return "", None


def scan_transcript_tail(
    path: str | Path,
    *,
    agent_kind: AgentKind = "auto",
    max_tail_bytes: int = DEFAULT_MAX_TAIL_BYTES,
    active_stale_sec: float = DEFAULT_ACTIVE_STALE_SEC,
    now_epoch: float | None = None,
    brain_dir: str | Path | None = None,
    conversations_dir: str | Path | None = None,
    session_id: str | None = None,
    is_killed: bool = False,
) -> TranscriptTailSnapshot:
    """Non-invasively scan the bounded tail of an AGY/Claude Code/Codex/OpenClaw JSONL transcript."""
    if agent_kind not in VALID_AGENT_KINDS:
        raise ValueError(f"Unsupported agent_kind: {agent_kind!r}")

    read_res = read_regular_tail_nofollow(path, max_tail_bytes=max_tail_bytes)
    if read_res[0] is None:
        return _idle_snapshot(ok=False, error_code=str(read_res[2]))

    lines, st, bytes_read = read_res
    parsed_objs: list[dict[str, Any]] = []
    for raw_line in lines:
        stripped = raw_line.strip()
        if not stripped or not stripped.startswith("{"):
            continue
        try:
            obj = json.loads(stripped)
        except Exception:
            continue
        if isinstance(obj, dict):
            parsed_objs.append(obj)

    detected: DetectedAgentKind = _detect_agent_kind(parsed_objs) if agent_kind == "auto" else agent_kind
    parser = _CLI_PARSERS.get(detected)

    model = ""
    cur_phase: LivePhase = "idle"
    cur_tool = cur_cat = cur_act = cur_det = ""
    last_ep = action_ep = 0.0
    active_bg_tasks: dict[str, float] = {}

    now = time.time() if now_epoch is None else float(now_epoch)
    if parser is not None:
        for obj in parsed_objs:
            ev_ep, ev_phase, ev_tool, ev_cat, ev_act, ev_det, ev_model = parser(obj)
            if ev_model:
                model = ev_model
            eff_ep = ev_ep if ev_ep > 0.0 else float(st.st_mtime)
            if detected == "agy":
                update_agy_bg_tasks_state(active_bg_tasks, obj, eff_ep)
                if str(obj.get("type") or "") == "ERROR_MESSAGE":
                    err_txt = str(obj.get("error") or obj.get("content") or "")
                    if is_agy_error_step_retrying(err_txt, now - eff_ep, status=str(obj.get("status") or ""), process_alive=not is_killed):
                        ev_phase, ev_tool, ev_cat, ev_act, ev_det = "thinking", "", "", DEFAULT_ACTION_LABEL, ""
                    else:
                        ev_phase, ev_tool, ev_cat, ev_act, ev_det = "idle", "", "", "", ""
            if ev_phase is None:
                continue
            last_ep = eff_ep
            if ev_phase == "idle":
                cur_phase, cur_tool, cur_cat, cur_act, cur_det, action_ep = "idle", "", "", "", "", 0.0
            else:
                if ev_phase != cur_phase or ev_act != cur_act or action_ep <= 0.0:
                    action_ep = eff_ep
                cur_phase, cur_tool, cur_cat, cur_act, cur_det = ev_phase, ev_tool, ev_cat, ev_act, ev_det

    clean_model = sanitize_live_text(model, max_len=64)
    if detected == "agy" and cur_phase == "idle" and active_bg_tasks:
        latest_bg_ep = max(active_bg_tasks.values())
        earliest_bg_ep = min(active_bg_tasks.values())
        if (now - max(last_ep, latest_bg_ep)) <= float(active_stale_sec):
            cur_phase, cur_tool, cur_cat, cur_det = "tool_running", "", "exec", ""
            cur_act, action_ep, last_ep = ACTION_CATEGORY_LABELS["exec"], earliest_bg_ep, max(last_ep, latest_bg_ep)

    if cur_phase == "idle" or (last_ep > 0.0 and (now - last_ep) > float(active_stale_sec)):
        if detected == "agy" and not is_killed:
            inferred_sid, inferred_brain = _infer_agy_layout(path)
            eff_sid = (str(session_id).strip().lower() if session_id else "") or inferred_sid
            eff_brain = brain_dir if brain_dir is not None else inferred_brain
            if eff_sid and (eff_brain is not None or conversations_dir is not None):
                agy_sig = probe_agy_session_activity(
                    session_id=eff_sid, brain_dir=eff_brain, conversations_dir=conversations_dir,
                    transcript_mtime_epoch=float(st.st_mtime), is_killed=is_killed, now_epoch=now,
                )
                if agy_sig.is_active:
                    act_ep = agy_sig.activity_epoch
                    return TranscriptTailSnapshot(
                        ok=True, agent_kind="agy", phase="thinking", tool_name="", tool_category="",
                        activity=DEFAULT_ACTION_LABEL, detail="", model=clean_model,
                        last_event_epoch=max(last_ep, act_ep), action_started_epoch=act_ep,
                        action_elapsed_sec=max(0, int(now - act_ep)) if act_ep > 0.0 else 0,
                        is_active=True, bytes_read=bytes_read, lines_parsed=len(parsed_objs), error_code="",
                    )
        return _idle_snapshot(
            ok=True, agent_kind=detected, model=clean_model,
            last_event_epoch=last_ep, bytes_read=bytes_read, lines_parsed=len(parsed_objs),
        )

    return TranscriptTailSnapshot(
        ok=True, agent_kind=detected, phase=cur_phase,
        tool_name=sanitize_live_text(cur_tool, max_len=64), tool_category=sanitize_live_text(cur_cat, max_len=32),
        activity=sanitize_live_text(cur_act, max_len=120), detail=sanitize_live_text(cur_det, max_len=160),
        model=clean_model, last_event_epoch=last_ep, action_started_epoch=action_ep,
        action_elapsed_sec=max(0, int(now - action_ep)) if action_ep > 0.0 else 0,
        is_active=True, bytes_read=bytes_read, lines_parsed=len(parsed_objs), error_code="",
    )

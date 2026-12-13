"""Zero-disk live status tracker, actionElapsedSec state machine, 2-level subagent graph & PID probe (L1b)."""
from __future__ import annotations

from collections.abc import Callable, Mapping
import ctypes
import dataclasses
import errno
import os
from pathlib import Path
import re
import stat
import threading
import time
from types import MappingProxyType
from typing import Any

from .tool_labels import normalize_tool_name, resolve_tool_category, resolve_tool_label
from .transcript_tail import TranscriptTailSnapshot, read_regular_tail_nofollow, sanitize_live_text


class StatusValidationError(ValueError):
    """Fail-closed validation error for live status or subagent hierarchy invariants."""


VALID_PHASES: frozenset[str] = frozenset({"idle", "thinking", "tool_running", "responding"})
VALID_SUBAGENT_STATUSES: frozenset[str] = frozenset({"running", "waiting", "done"})
STATUS_BUCKET_RANK: Mapping[str, int] = MappingProxyType({"running": 0, "waiting": 1, "done": 2})
MAX_SUBAGENT_DEPTH: int = 2
DEFAULT_TTL_SEC: float = 30.0
DEFAULT_DONE_RETENTION_SEC: float = 21600.0
DEFAULT_MAX_STORED_SUBAGENTS: int = 64
DEFAULT_MAX_RETURNED_SUBAGENTS: int = 12
PidProbe = Callable[[int], bool]


def _validate_optional_pid(pid: int | None) -> int | None:
    if pid is None:
        return None
    if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
        raise StatusValidationError(f"pid must be a positive integer, got {pid!r}")
    return pid


def is_process_alive(pid: int) -> bool:
    """Lightweight cross-OS process liveness check without spawning external processes."""
    if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
        return False

    if os.name == "nt":
        kernel32 = getattr(getattr(ctypes, "windll", None), "kernel32", None)
        if kernel32 is None:
            return False
        handle = kernel32.OpenProcess(0x1000, False, pid)
        if not handle:
            return int(kernel32.GetLastError()) == 5
        try:
            exit_code = ctypes.c_ulong(0)
            if not kernel32.GetExitCodeProcess(handle, ctypes.byref(exit_code)):
                return False
            return int(exit_code.value) == 259
        finally:
            kernel32.CloseHandle(handle)

    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError as exc:
        return exc.errno == errno.EPERM


def reconcile_snapshot_with_process(
    snapshot: TranscriptTailSnapshot,
    *,
    pid: int | None,
    pid_probe: PidProbe = is_process_alive,
) -> TranscriptTailSnapshot:
    """Degrade an active TranscriptTailSnapshot to idle when its tracked PID has exited."""
    if pid is not None and snapshot.is_active and not bool(pid_probe(pid)):
        return dataclasses.replace(
            snapshot,
            phase="idle",
            tool_name="",
            tool_category="",
            activity="",
            detail="",
            action_started_epoch=0.0,
            action_elapsed_sec=0,
            is_active=False,
        )
    return snapshot


class LiveStatusTracker:
    """Bounded zero-disk in-memory live status & 2-level subagent state machine."""

    def __init__(
        self,
        *,
        clock: Callable[[], float] = time.time,
        pid_probe: PidProbe = is_process_alive,
        default_ttl_sec: float = DEFAULT_TTL_SEC,
        done_retention_sec: float = DEFAULT_DONE_RETENTION_SEC,
        max_stored_subagents: int = DEFAULT_MAX_STORED_SUBAGENTS,
        max_returned_subagents: int = DEFAULT_MAX_RETURNED_SUBAGENTS,
    ) -> None:
        self._clock = clock
        self._pid_probe = pid_probe
        self._default_ttl_sec = max(1.0, float(default_ttl_sec))
        self._done_retention_sec = max(0.0, float(done_retention_sec))
        self._max_stored = max(1, int(max_stored_subagents))
        self._max_returned = max(1, int(max_returned_subagents))
        self._lock = threading.RLock()

        self._phase: str = "idle"
        self._activity: str = ""
        self._detail: str = ""
        self._tool_name: str = ""
        self._tool_category: str = ""
        self._started_epoch: float = 0.0
        self._action_started_epoch: float = 0.0
        self._updated_epoch: float = 0.0
        self._expires_at: float = 0.0
        self._pid: int | None = None
        self._subagents: dict[str, dict[str, Any]] = {}
        self._subagent_pids: dict[str, int] = {}

    def _clear_main_active_locked(self, now: float) -> None:
        self._phase = "idle"
        self._activity = ""
        self._detail = ""
        self._tool_name = ""
        self._tool_category = ""
        self._started_epoch = 0.0
        self._action_started_epoch = 0.0
        self._updated_epoch = now
        self._expires_at = 0.0
        self._pid = None

    def _reconcile_subagent_pids_locked(self, now: float) -> None:
        for sid, pid in list(self._subagent_pids.items()):
            item = self._subagents.get(sid)
            if item is None or item["status"] == "done":
                self._subagent_pids.pop(sid, None)
                continue
            if not bool(self._pid_probe(pid)):
                item["status"] = "done"
                item["activity"] = "已结束"
                item["detail"] = ""
                item["updatedEpoch"] = now
                self._subagent_pids.pop(sid, None)

    def _prune_done_locked(self, now: float) -> None:
        expired_ids = [
            sid
            for sid, item in self._subagents.items()
            if item["status"] == "done" and (now - float(item["updatedEpoch"])) > self._done_retention_sec
        ]
        for sid in expired_ids:
            self._subagents.pop(sid, None)
            self._subagent_pids.pop(sid, None)

    def _enforce_capacity_locked(self) -> None:
        while len(self._subagents) > self._max_stored:
            victim_id: str | None = None
            for target_status in ("done", "waiting", "running"):
                candidates = [
                    (float(item["updatedEpoch"]), -int(item.get("depth", 1)), sid)
                    for sid, item in self._subagents.items()
                    if item["status"] == target_status
                ]
                if candidates:
                    candidates.sort()
                    victim_id = candidates[0][2]
                    break
            if victim_id is None:
                break
            self._subagents.pop(victim_id, None)
            self._subagent_pids.pop(victim_id, None)

    def _running_count_locked(self, now: float) -> int:
        self._reconcile_subagent_pids_locked(now)
        self._prune_done_locked(now)
        return sum(1 for item in self._subagents.values() if item["status"] == "running")

    def update_status(
        self,
        *,
        phase: str,
        activity: str = "",
        detail: str = "",
        ttl_sec: float | None = None,
        tool_name: str = "",
        pid: int | None = None,
    ) -> dict[str, Any]:
        clean_phase = str(phase or "").strip()
        if clean_phase not in VALID_PHASES:
            raise StatusValidationError(f"Unsupported live status phase: {phase!r}")
        valid_pid = _validate_optional_pid(pid)
        if ttl_sec is None:
            eff_ttl = self._default_ttl_sec
        else:
            if isinstance(ttl_sec, bool):
                raise StatusValidationError(f"ttl_sec must be numeric, got {ttl_sec!r}")
            try:
                eff_ttl = max(1.0, float(ttl_sec))
            except (TypeError, ValueError) as exc:
                raise StatusValidationError(f"Invalid ttl_sec: {ttl_sec!r}") from exc

        raw_tool = str(tool_name or "").strip()
        norm_tool = normalize_tool_name(raw_tool)
        tool_cat = resolve_tool_category(raw_tool) or ""
        clean_activity = sanitize_live_text(activity, max_len=120)
        if clean_phase != "idle" and raw_tool and not clean_activity:
            clean_activity = resolve_tool_label(raw_tool)
        clean_detail = sanitize_live_text(detail, max_len=160)

        with self._lock:
            now = float(self._clock())
            if clean_phase == "idle":
                self._clear_main_active_locked(now)
            else:
                was_active = (
                    self._phase != "idle"
                    and now < self._expires_at
                    and self._started_epoch > 0.0
                    and (self._pid is None or bool(self._pid_probe(self._pid)))
                )
                if not was_active:
                    self._started_epoch = now
                    self._action_started_epoch = now
                elif clean_phase != self._phase or clean_activity != self._activity:
                    self._action_started_epoch = now

                self._phase = clean_phase
                self._activity = clean_activity
                self._detail = clean_detail
                self._tool_name = norm_tool
                self._tool_category = tool_cat
                self._updated_epoch = now
                self._expires_at = now + eff_ttl
                if valid_pid is not None:
                    self._pid = valid_pid
            return self.get_status()

    def get_status(self) -> dict[str, Any]:
        with self._lock:
            now = float(self._clock())
            running_count = self._running_count_locked(now)
            if self._pid is not None and not bool(self._pid_probe(self._pid)):
                self._clear_main_active_locked(now)

            if self._phase == "idle" or (self._expires_at > 0.0 and now >= self._expires_at):
                return {
                    "ok": True,
                    "phase": "idle",
                    "activity": "",
                    "detail": "",
                    "toolName": "",
                    "toolCategory": "",
                    "startedEpoch": 0.0,
                    "actionStartedEpoch": 0.0,
                    "updatedEpoch": 0.0,
                    "elapsedSec": 0,
                    "actionElapsedSec": 0,
                    "runningSubagentCount": running_count,
                }

            elapsed = max(0, int(now - self._started_epoch)) if self._started_epoch > 0.0 else 0
            action_elapsed = max(0, int(now - self._action_started_epoch)) if self._action_started_epoch > 0.0 else 0
            return {
                "ok": True,
                "phase": self._phase,
                "activity": self._activity,
                "detail": self._detail,
                "toolName": self._tool_name,
                "toolCategory": self._tool_category,
                "startedEpoch": self._started_epoch,
                "actionStartedEpoch": self._action_started_epoch,
                "updatedEpoch": self._updated_epoch,
                "elapsedSec": elapsed,
                "actionElapsedSec": action_elapsed,
                "runningSubagentCount": running_count,
            }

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
        depth: int | None = None,
        parent_id: str = "",
        parent_role: str = "",
        tool_name: str = "",
        pid: int | None = None,
    ) -> dict[str, Any]:
        sid = sanitize_live_text(subagent_id, max_len=64)
        if not sid:
            raise StatusValidationError("subagent_id is required")
        clean_status = str(status or "").strip()
        if clean_status not in VALID_SUBAGENT_STATUSES:
            raise StatusValidationError(f"Unsupported subagent status: {status!r}")
        valid_pid = _validate_optional_pid(pid)

        clean_parent_id = sanitize_live_text(parent_id, max_len=64)
        clean_parent_role = sanitize_live_text(parent_role, max_len=64)
        if clean_parent_id == sid:
            raise StatusValidationError(f"Subagent {sid!r} cannot be its own parent")

        if depth is None:
            resolved_depth = 2 if clean_parent_id else 1
        else:
            if isinstance(depth, bool) or not isinstance(depth, int):
                raise StatusValidationError(f"depth must be an integer, got {depth!r}")
            if depth < 1 or depth > MAX_SUBAGENT_DEPTH:
                raise StatusValidationError(f"depth must be within [1, {MAX_SUBAGENT_DEPTH}], got {depth}")
            if depth == 1 and clean_parent_id:
                raise StatusValidationError("depth=1 subagent cannot specify non-empty parent_id")
            if depth == 2 and not clean_parent_id:
                raise StatusValidationError("depth=2 subagent requires non-empty parent_id")
            resolved_depth = depth

        raw_tool = str(tool_name or "").strip()
        clean_activity = sanitize_live_text(activity, max_len=120)
        if raw_tool and not clean_activity:
            clean_activity = resolve_tool_label(raw_tool)

        with self._lock:
            if resolved_depth == 2:
                parent_rec = self._subagents.get(clean_parent_id)
                if parent_rec is not None and int(parent_rec.get("depth", 1)) >= MAX_SUBAGENT_DEPTH:
                    raise StatusValidationError(
                        f"Cannot attach under {clean_parent_id!r}: max depth {MAX_SUBAGENT_DEPTH} exceeded"
                    )
                if any(node.get("parentId") == sid for node in self._subagents.values()):
                    raise StatusValidationError(
                        f"Subagent {sid!r} already has children and cannot attach under {clean_parent_id!r}"
                    )
                cursor = clean_parent_id
                for _ in range(MAX_SUBAGENT_DEPTH + 1):
                    if cursor == sid:
                        raise StatusValidationError(f"Cycle detected involving subagent {sid!r}")
                    anc = self._subagents.get(cursor)
                    if anc is None:
                        break
                    cursor = str(anc.get("parentId") or "")
                    if not cursor:
                        break
                if not clean_parent_role and parent_rec is not None:
                    clean_parent_role = str(parent_rec.get("role") or "")
            else:
                clean_parent_id = ""
                clean_parent_role = ""

            now = float(self._clock())
            self._reconcile_subagent_pids_locked(now)
            self._prune_done_locked(now)
            prev = self._subagents.get(sid)
            started = float(prev["startedEpoch"]) if prev is not None else now
            record: dict[str, Any] = {
                "id": sid,
                "role": sanitize_live_text(role, max_len=64) or "Subagent",
                "status": clean_status,
                "activity": clean_activity,
                "detail": sanitize_live_text(detail, max_len=160),
                "typeName": sanitize_live_text(type_name, max_len=48) or "subagent",
                "modelLabel": sanitize_live_text(model_label, max_len=64),
                "workspaceMode": sanitize_live_text(workspace_mode, max_len=32),
                "workspaceLabel": sanitize_live_text(workspace_label, max_len=64),
                "worktreeName": sanitize_live_text(worktree_name, max_len=64),
                "gitBranch": sanitize_live_text(git_branch, max_len=64),
                "depth": resolved_depth,
                "parentId": clean_parent_id,
                "parentRole": clean_parent_role,
                "startedEpoch": started,
                "updatedEpoch": now,
            }
            self._subagents[sid] = record
            if clean_status == "done":
                self._subagent_pids.pop(sid, None)
            elif valid_pid is not None:
                self._subagent_pids[sid] = valid_pid
            self._enforce_capacity_locked()
            return dict(record)

    def list_subagents(self) -> dict[str, Any]:
        with self._lock:
            now = float(self._clock())
            self._reconcile_subagent_pids_locked(now)
            self._prune_done_locked(now)
            counts = {"running": 0, "waiting": 0, "done": 0}
            for item in self._subagents.values():
                st = item["status"]
                if st in counts:
                    counts[st] += 1
            ordered = sorted(
                self._subagents.values(),
                key=lambda it: (
                    STATUS_BUCKET_RANK.get(it["status"], 9),
                    -float(it["updatedEpoch"]),
                    int(it.get("depth", 1)),
                    str(it["id"]),
                ),
            )
            items: list[dict[str, Any]] = []
            for it in ordered[: self._max_returned]:
                entry = dict(it)
                started = float(entry.get("startedEpoch") or 0.0)
                updated = float(entry.get("updatedEpoch") or 0.0)
                if started > 0.0:
                    end_ep = now if entry["status"] == "running" else max(updated, started)
                    entry["elapsedSec"] = max(0, int(end_ep - started))
                else:
                    entry["elapsedSec"] = 0
                items.append(entry)
            return {
                "ok": True,
                "runningCount": counts["running"],
                "counts": counts,
                "items": items,
            }

    def reset(self) -> None:
        with self._lock:
            self._clear_main_active_locked(0.0)
            self._subagents.clear()
            self._subagent_pids.clear()


_WF_UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_WF_TASK_LOG_NAME_RE = re.compile(r"^task-[A-Za-z0-9_-]+\.log$")
_WF_PHASE_RE = re.compile(r"^\s*-\s*\[phase\]\s*(.+?)\s*$")
_WF_AGENT_RE = re.compile(
    r"^\s*-\s*\[agent:([^\]]+)\]\s*(.+?):\s*(running|done|failed)\s*"
    r"\(([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})\)(?:\s*:.*)?$",
    re.IGNORECASE,
)
_WF_MAX_LOG_BYTES: int = 262144
_WF_MAX_TASK_FILES: int = 128
_WF_CACHE_MAX_ENTRIES: int = 256
_WF_CACHE_LOCK = threading.Lock()
_WF_FILE_CACHE: dict[str, tuple[int, int, int, tuple[tuple[str, str, str, str, str, str], ...]]] = {}


def _safe_workflow_tasks_dir(brain_dir: str | Path, sid: str) -> Path | None:
    if not isinstance(brain_dir, (str, Path)):
        return None
    raw_brain = str(brain_dir)
    if not raw_brain.strip() or "\x00" in raw_brain:
        return None
    if any(seg == ".." or seg.lower() == "vault" for seg in raw_brain.replace("\\", "/").split("/")):
        return None
    try:
        bst = os.lstat(raw_brain)
        if stat.S_ISLNK(bst.st_mode) or not stat.S_ISDIR(bst.st_mode):
            return None
        brain_real = Path(raw_brain).resolve(strict=True)
    except OSError:
        return None
    if any(p.lower() == "vault" for p in brain_real.parts):
        return None
    cur = brain_real
    for part in (sid, ".system_generated", "tasks"):
        cur = cur / part
        try:
            pst = os.lstat(cur)
        except OSError:
            return None
        if stat.S_ISLNK(pst.st_mode) or not stat.S_ISDIR(pst.st_mode):
            return None
    try:
        tasks_real = cur.resolve(strict=True)
    except OSError:
        return None
    return tasks_real if tasks_real.is_relative_to(brain_real) else None


def _parse_workflow_task_lines(lines: list[str], parent_sid: str) -> tuple[tuple[str, str, str, str, str, str], ...]:
    cur_phase = ""
    by_cid: dict[str, tuple[str, str, str, str, str, str]] = {}
    for line in lines:
        if (m_phase := _WF_PHASE_RE.match(line)):
            cur_phase = sanitize_live_text(m_phase.group(1), max_len=64)
            continue
        m_agent = _WF_AGENT_RE.match(line)
        if not m_agent:
            continue
        cid = m_agent.group(4).lower()
        if cid == parent_sid:
            continue
        type_name = sanitize_live_text(m_agent.group(1), max_len=48) or "subagent"
        role = sanitize_live_text(m_agent.group(2), max_len=64) or type_name
        raw_status = m_agent.group(3).lower()
        norm_status = "running" if raw_status == "running" else "done"
        prev = by_cid.get(cid)
        by_cid[cid] = (cid, role, type_name, norm_status, raw_status, cur_phase or (prev[5] if prev else ""))
    return tuple(by_cid.values())


def scan_workflow_task_subagents(
    brain_dir: str | Path,
    session_id: str,
    *,
    now_epoch: float | None = None,
    done_retention_sec: float = DEFAULT_DONE_RETENTION_SEC,
) -> dict[str, dict[str, Any]]:
    """Fail-closed read-only scanner for AGY run_workflow `.system_generated/tasks/task-*.log` subagents."""
    sid = str(session_id or "").strip().lower()
    if not sid or not _WF_UUID_RE.fullmatch(sid):
        return {}
    tasks_dir = _safe_workflow_tasks_dir(brain_dir, sid)
    if tasks_dir is None:
        return {}

    candidates: list[tuple[int, str, Path, os.stat_result]] = []
    try:
        with os.scandir(tasks_dir) as it:
            for entry in it:
                name = entry.name
                if not name or name.startswith(".") or not _WF_TASK_LOG_NAME_RE.fullmatch(name):
                    continue
                try:
                    if entry.is_symlink():
                        continue
                    est = os.lstat(entry.path)
                except OSError:
                    continue
                if not stat.S_ISLNK(est.st_mode) and stat.S_ISREG(est.st_mode):
                    candidates.append((est.st_mtime_ns, name, tasks_dir / name, est))
    except OSError:
        return {}

    if not candidates:
        return {}
    candidates.sort(key=lambda item: (item[0], item[1]))
    candidates = candidates[-_WF_MAX_TASK_FILES:]

    merged: dict[str, dict[str, Any]] = {}
    for _mtime_ns, _name, log_path, st in candidates:
        key = str(log_path)
        sig = (st.st_ino, st.st_mtime_ns, st.st_size)
        rows: tuple[tuple[str, str, str, str, str, str], ...] | None = None
        file_mtime = float(st.st_mtime)
        with _WF_CACHE_LOCK:
            hit = _WF_FILE_CACHE.get(key)
            if hit is not None and hit[:3] == sig:
                rows = hit[3]
        if rows is None:
            read_res = read_regular_tail_nofollow(log_path, max_tail_bytes=_WF_MAX_LOG_BYTES)
            if read_res[0] is None:
                continue
            lines, fd_st, _bytes_read = read_res
            file_mtime = float(fd_st.st_mtime)
            rows = _parse_workflow_task_lines(lines, sid)
            with _WF_CACHE_LOCK:
                _WF_FILE_CACHE.pop(key, None)
                while len(_WF_FILE_CACHE) >= _WF_CACHE_MAX_ENTRIES:
                    _WF_FILE_CACHE.pop(next(iter(_WF_FILE_CACHE)), None)
                _WF_FILE_CACHE[key] = (fd_st.st_ino, fd_st.st_mtime_ns, fd_st.st_size, rows)
        for cid, role, type_name, norm_status, raw_status, phase in rows:
            merged[cid] = {
                "id": cid, "role": role, "typeName": type_name,
                "status": norm_status, "rawStatus": raw_status, "phase": phase, "fileMtime": file_mtime,
            }

    now = time.time() if now_epoch is None else float(now_epoch)
    retention = max(0.0, float(done_retention_sec))
    return {
        cid: dict(rec)
        for cid, rec in merged.items()
        if not (rec["status"] == "done" and rec["fileMtime"] > 0.0 and (now - float(rec["fileMtime"])) > retention)
    }

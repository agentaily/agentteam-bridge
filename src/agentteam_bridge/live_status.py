"""Zero-disk in-memory multi-conversation live thinking status & 2-level Subagent store."""
from __future__ import annotations

from collections import OrderedDict
import threading
import time
from typing import Any, Callable

from agentteam_status import (
    MAX_SUBAGENT_DEPTH,
    VALID_PHASES,
    VALID_SUBAGENT_STATUSES,
    LiveStatusTracker,
    PidProbe,
    StatusValidationError,
    is_process_alive,
    sanitize_live_text,
)

from .config import CompanionValidationError

DEFAULT_CONVERSATION_ID: str = "dm:default"
MAX_LIVE_STATUS_CONVERSATIONS: int = 64

__all__ = [
    "DEFAULT_CONVERSATION_ID",
    "MAX_LIVE_STATUS_CONVERSATIONS",
    "MAX_SUBAGENT_DEPTH",
    "VALID_PHASES",
    "VALID_SUBAGENT_STATUSES",
    "PidProbe",
    "is_process_alive",
    "sanitize_live_text",
    "LiveStatusStore",
]


class LiveStatusStore:
    """Bounded per-conversation in-memory live status & Subagent store (LRU cap = 64)."""

    def __init__(
        self,
        *,
        clock: Callable[[], float] = time.time,
        pid_probe: PidProbe = is_process_alive,
        default_ttl_sec: float = 30.0,
        done_retention_sec: float = 21600.0,
        max_stored_subagents: int = 64,
        max_returned_subagents: int = 12,
        max_conversations: int = MAX_LIVE_STATUS_CONVERSATIONS,
    ) -> None:
        self._clock = clock
        self._pid_probe = pid_probe
        self._default_ttl_sec = default_ttl_sec
        self._done_retention_sec = done_retention_sec
        self._max_stored_subagents = max_stored_subagents
        self._max_returned_subagents = max_returned_subagents
        self._max_conversations = max(1, int(max_conversations))
        self._lock = threading.Lock()
        self._trackers: OrderedDict[str, LiveStatusTracker] = OrderedDict()

    @staticmethod
    def _norm_cid(conversation_id: str | None) -> str:
        val = str(conversation_id or DEFAULT_CONVERSATION_ID).strip()
        return val or DEFAULT_CONVERSATION_ID

    def _new_tracker(self) -> LiveStatusTracker:
        return LiveStatusTracker(
            clock=self._clock,
            pid_probe=self._pid_probe,
            default_ttl_sec=self._default_ttl_sec,
            done_retention_sec=self._done_retention_sec,
            max_stored_subagents=self._max_stored_subagents,
            max_returned_subagents=self._max_returned_subagents,
        )

    def _get_or_create_tracker(self, conversation_id: str) -> LiveStatusTracker:
        cid = self._norm_cid(conversation_id)
        with self._lock:
            tracker = self._trackers.get(cid)
            if tracker is not None:
                self._trackers.move_to_end(cid)
                return tracker
            tracker = self._new_tracker()
            self._trackers[cid] = tracker
            while len(self._trackers) > self._max_conversations:
                self._trackers.popitem(last=False)
            return tracker

    def _get_existing_tracker(self, conversation_id: str) -> LiveStatusTracker | None:
        cid = self._norm_cid(conversation_id)
        with self._lock:
            return self._trackers.get(cid)

    def update_status(
        self,
        *,
        phase: str,
        activity: str = "",
        detail: str = "",
        ttl_sec: float | None = None,
        tool_name: str = "",
        pid: int | None = None,
        conversation_id: str = DEFAULT_CONVERSATION_ID,
    ) -> dict[str, Any]:
        tracker = self._get_or_create_tracker(conversation_id)
        try:
            return tracker.update_status(
                phase=phase,
                activity=activity,
                detail=detail,
                ttl_sec=ttl_sec,
                tool_name=tool_name,
                pid=pid,
            )
        except StatusValidationError as exc:
            raise CompanionValidationError(str(exc)) from exc

    def get_status(self, *, conversation_id: str = DEFAULT_CONVERSATION_ID) -> dict[str, Any]:
        tracker = self._get_existing_tracker(conversation_id)
        if tracker is None:
            return self._new_tracker().get_status()
        return tracker.get_status()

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
        conversation_id: str = DEFAULT_CONVERSATION_ID,
    ) -> dict[str, Any]:
        tracker = self._get_or_create_tracker(conversation_id)
        try:
            return tracker.upsert_subagent(
                subagent_id=subagent_id,
                role=role,
                status=status,
                activity=activity,
                detail=detail,
                type_name=type_name,
                model_label=model_label,
                workspace_mode=workspace_mode,
                workspace_label=workspace_label,
                worktree_name=worktree_name,
                git_branch=git_branch,
                depth=depth,
                parent_id=parent_id,
                parent_role=parent_role,
                tool_name=tool_name,
                pid=pid,
            )
        except StatusValidationError as exc:
            raise CompanionValidationError(str(exc)) from exc

    def list_subagents(self, *, conversation_id: str = DEFAULT_CONVERSATION_ID) -> dict[str, Any]:
        tracker = self._get_existing_tracker(conversation_id)
        if tracker is None:
            return self._new_tracker().list_subagents()
        return tracker.list_subagents()

    def reset(self, conversation_id: str | None = None) -> None:
        with self._lock:
            if conversation_id is None:
                for tracker in self._trackers.values():
                    tracker.reset()
                self._trackers.clear()
                return
            tracker = self._trackers.pop(self._norm_cid(conversation_id), None)
        if tracker is not None:
            tracker.reset()

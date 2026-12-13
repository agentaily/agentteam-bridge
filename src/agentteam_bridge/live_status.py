"""Zero-disk in-memory live thinking status and 2-level Subagent store delegating to agentteam_status."""
from __future__ import annotations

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

__all__ = [
    "MAX_SUBAGENT_DEPTH",
    "VALID_PHASES",
    "VALID_SUBAGENT_STATUSES",
    "PidProbe",
    "is_process_alive",
    "sanitize_live_text",
    "LiveStatusStore",
]


class LiveStatusStore:
    """Bounded in-memory live status and 2-level Subagent store delegating to LiveStatusTracker."""

    def __init__(
        self,
        *,
        clock: Callable[[], float] = time.time,
        pid_probe: PidProbe = is_process_alive,
        default_ttl_sec: float = 30.0,
        done_retention_sec: float = 21600.0,
        max_stored_subagents: int = 64,
        max_returned_subagents: int = 12,
    ) -> None:
        self._tracker = LiveStatusTracker(
            clock=clock,
            pid_probe=pid_probe,
            default_ttl_sec=default_ttl_sec,
            done_retention_sec=done_retention_sec,
            max_stored_subagents=max_stored_subagents,
            max_returned_subagents=max_returned_subagents,
        )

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
        try:
            return self._tracker.update_status(
                phase=phase,
                activity=activity,
                detail=detail,
                ttl_sec=ttl_sec,
                tool_name=tool_name,
                pid=pid,
            )
        except StatusValidationError as exc:
            raise CompanionValidationError(str(exc)) from exc

    def get_status(self) -> dict[str, Any]:
        return self._tracker.get_status()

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
        try:
            return self._tracker.upsert_subagent(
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

    def list_subagents(self) -> dict[str, Any]:
        return self._tracker.list_subagents()

    def reset(self) -> None:
        self._tracker.reset()

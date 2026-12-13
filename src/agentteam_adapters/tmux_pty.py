"""POSIX tmux interactive terminal adapter (explicit argv, shell=False)."""
from __future__ import annotations

import shutil
import subprocess
import sys
from typing import Any, Callable, Mapping

from .base import AdapterDeliveryAck, AdapterKind, InboundTurnTask


class TmuxPtyAdapter:
    """Delivers prompts safely to a tmux pane via `tmux send-keys -l --`."""

    kind: AdapterKind = "tmux_pty"

    def __init__(
        self,
        *,
        target_pane: str = "0:0.0",
        runner: Callable[..., Any] | None = None,
    ) -> None:
        self._target_pane = str(target_pane or "0:0.0").strip()
        self._runner = runner

    def _run(self, argv: list[str]) -> Any:
        if self._runner is not None:
            return self._runner(argv, check=False, shell=False)
        return subprocess.run(
            argv,
            check=False,
            shell=False,
            capture_output=True,
            text=True,
            timeout=5.0,
        )

    def detect(self) -> tuple[bool, str]:
        if sys.platform == "win32":
            return False, "tmux_pty is not supported on native Windows"
        if self._runner is not None or shutil.which("tmux"):
            return True, f"tmux_pty ready (pane {self._target_pane})"
        return False, "tmux binary not found on PATH"

    def deliver(self, task: InboundTurnTask, *, sync_wait_sec: float = 25.0) -> AdapterDeliveryAck:
        clean_text = task.text.replace("\r\n", "\n").replace("\r", "\n")
        res1 = self._run(["tmux", "send-keys", "-t", self._target_pane, "-l", "--", clean_text])
        if getattr(res1, "returncode", 1) != 0:
            return AdapterDeliveryAck(accepted=False, mode="rejected", error_code="tmux_send_failed")
        res2 = self._run(["tmux", "send-keys", "-t", self._target_pane, "Enter"])
        if getattr(res2, "returncode", 1) != 0:
            return AdapterDeliveryAck(accepted=False, mode="rejected", error_code="tmux_enter_failed")
        return AdapterDeliveryAck(accepted=True, mode="async_pending")

    def cancel(self, invocation_id: str) -> bool:
        res = self._run(["tmux", "send-keys", "-t", self._target_pane, "C-c"])
        return getattr(res, "returncode", 1) == 0

    def reset_session(self, conversation_id: str | None = None) -> None:
        return None

    def health(self) -> Mapping[str, Any]:
        ok, detail = self.detect()
        return {"ok": ok, "kind": self.kind, "targetPane": self._target_pane, "detail": detail}

"""Optional macOS interactive terminal adapter (explicit opt-in only, never auto-selected)."""
from __future__ import annotations

import shutil
import subprocess
import sys
from typing import Any, Callable, Mapping

from .base import AdapterDeliveryAck, AdapterKind, InboundTurnTask


class MacOSTerminalAdapter:
    """Optional macOS terminal adapter invoked only when explicitly requested."""

    kind: AdapterKind = "macos_terminal"

    def __init__(
        self,
        *,
        terminal_app: str = "Terminal",
        runner: Callable[..., Any] | None = None,
    ) -> None:
        self._terminal_app = str(terminal_app or "Terminal").strip()
        self._runner = runner

    def detect(self) -> tuple[bool, str]:
        if sys.platform != "darwin":
            return False, "macos_terminal requires macOS"
        if self._runner is not None or shutil.which("osascript"):
            return True, f"macos_terminal ready ({self._terminal_app})"
        return False, "osascript not available"

    def deliver(self, task: InboundTurnTask, *, sync_wait_sec: float = 25.0) -> AdapterDeliveryAck:
        if sys.platform != "darwin" and self._runner is None:
            return AdapterDeliveryAck(accepted=False, mode="rejected", error_code="platform_unsupported")
        argv = ["osascript", "-e", "on run argv", "-e", "return item 1 of argv", "-e", "end run", "--", task.text]
        if self._runner is not None:
            res = self._runner(argv, shell=False)
        else:
            res = subprocess.run(
                argv,
                shell=False,
                capture_output=True,
                text=True,
                timeout=5.0,
            )
        if getattr(res, "returncode", 1) != 0:
            return AdapterDeliveryAck(accepted=False, mode="rejected", error_code="macos_terminal_failed")
        return AdapterDeliveryAck(accepted=True, mode="async_pending")

    def cancel(self, invocation_id: str) -> bool:
        return False

    def reset_session(self, conversation_id: str | None = None) -> None:
        return None

    def health(self) -> Mapping[str, Any]:
        ok, detail = self.detect()
        return {"ok": ok, "kind": self.kind, "terminalApp": self._terminal_app, "detail": detail}

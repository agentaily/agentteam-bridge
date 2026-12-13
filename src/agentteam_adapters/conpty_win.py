"""Windows 10/11 ConPTY interactive terminal adapter contract."""
from __future__ import annotations

import subprocess
import sys
from typing import Any, Callable, Mapping, Sequence

from .base import AdapterDeliveryAck, AdapterKind, InboundTurnTask


class ConPtyWinAdapter:
    """Windows ConPTY adapter (gracefully reports unavailable on non-Windows hosts)."""

    kind: AdapterKind = "conpty_win"

    def __init__(
        self,
        *,
        argv: Sequence[str] | None = None,
        cwd: str | None = None,
        runner: Callable[..., Any] | None = None,
    ) -> None:
        if argv is not None:
            if isinstance(argv, (str, bytes)) or not isinstance(argv, Sequence) or len(argv) == 0:
                raise ValueError("argv must be a non-empty list[str]; shell strings are forbidden")
            cleaned: list[str] = []
            for item in argv:
                if not isinstance(item, str) or not item:
                    raise ValueError("argv elements must be non-empty strings")
                cleaned.append(item)
            self._argv = cleaned
        else:
            self._argv = ["powershell.exe", "-NoLogo"]
        self._cwd = cwd
        self._runner = runner

    def detect(self) -> tuple[bool, str]:
        if sys.platform != "win32":
            return False, "conpty_win requires Windows"
        return True, "conpty_win ready"

    def deliver(self, task: InboundTurnTask, *, sync_wait_sec: float = 25.0) -> AdapterDeliveryAck:
        if sys.platform != "win32" and self._runner is None:
            return AdapterDeliveryAck(accepted=False, mode="rejected", error_code="platform_unsupported")
        argv = list(self._argv)
        if self._runner is not None:
            res = self._runner(argv, input=task.text, cwd=self._cwd, shell=False)
        else:
            res = subprocess.run(
                argv,
                input=task.text,
                cwd=self._cwd,
                shell=False,
                capture_output=True,
                text=True,
                timeout=max(1.0, float(sync_wait_sec)),
            )
        if getattr(res, "returncode", 1) != 0:
            return AdapterDeliveryAck(accepted=False, mode="rejected", error_code="conpty_exec_failed")
        return AdapterDeliveryAck(accepted=True, mode="async_pending")

    def cancel(self, invocation_id: str) -> bool:
        return False

    def reset_session(self, conversation_id: str | None = None) -> None:
        return None

    def health(self) -> Mapping[str, Any]:
        ok, detail = self.detect()
        return {"ok": ok, "kind": self.kind, "detail": detail}

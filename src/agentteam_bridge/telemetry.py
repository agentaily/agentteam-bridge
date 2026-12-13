"""Non-blocking, bounded, 0-PII structured telemetry for AgentTeam Companion."""
from __future__ import annotations

from collections import deque
import json
import os
from pathlib import Path
import queue
import threading
import time
from typing import Any, Callable, Mapping

from .live_status import sanitize_live_text

ALLOWED_TELEMETRY_FIELDS: Mapping[str, frozenset[str]] = {
    "at_pair_flow": frozenset({"stage", "errorCode", "elapsedMs"}),
    "at_transport_switch": frozenset({"fromPlane", "toPlane", "reasonCode", "latencyMs"}),
    "at_miniapp_proxy_req": frozenset({"mode", "plane", "statusBucket", "latencyMs", "isWebSocket"}),
    "at_miniapp_lifecycle": frozenset({"action", "elapsedMs", "activeManagedCount"}),
    "at_relay_tunnel_state": frozenset({"fromState", "toState", "reasonCode", "backoffSec"}),
    "at_security_guard_blocked": frozenset({"guardLayer", "reasonCode", "httpStatus"}),
    "at_conv_binding_lifecycle": frozenset({"action", "adapterKind", "errorCode", "activeBindingCount"}),
    "at_conv_isolation_guard": frozenset({"guardLayer", "outcome"}),
    "at_workspace_binding_storage": frozenset({"action", "storageTier", "workspaceStatus", "errorCode"}),
    "at_workspace_isolation_guard": frozenset({"guardLayer", "resourceKind", "outcome"}),
    "at_storage_index_rebuild": frozenset(
        {
            "trigger",
            "outcome",
            "workspacesScanned",
            "missingWorkspaces",
            "messagesRestored",
            "mediaRestored",
            "documentsRestored",
            "skippedLines",
            "elapsedMs",
            "errorCode",
        }
    ),
    "at_canonical_write_result": frozenset({"resourceKind", "storageTier", "outcome", "errorCode"}),
}


class ZeroPIITelemetry:
    """Async bounded telemetry sink that drops unknown fields, scrubs PII, and never raises."""

    def __init__(
        self,
        *,
        sink: Callable[[dict[str, Any]], None] | None = None,
        log_path: Path | None = None,
        max_buffer: int = 256,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._sink = sink
        self._log_path = Path(log_path) if log_path is not None else None
        self._max_buffer = max(1, int(max_buffer))
        self._clock = clock
        self._lock = threading.Lock()
        self._recent: deque[dict[str, Any]] = deque(maxlen=self._max_buffer)
        self._queue: queue.Queue[dict[str, Any] | None] = queue.Queue(maxsize=self._max_buffer)
        self._closed = False
        self._worker: threading.Thread | None = None
        if self._sink is not None or self._log_path is not None:
            self._worker = threading.Thread(
                target=self._drain_loop,
                name="agentteam-telemetry",
                daemon=True,
            )
            self._worker.start()

    def _sanitize_value(self, val: Any) -> Any:
        if isinstance(val, (bool, int, float)):
            return val
        if val is None:
            return ""
        return sanitize_live_text(str(val), max_len=96)

    def emit(self, event_name: str, fields: Mapping[str, Any]) -> bool:
        try:
            allowed = ALLOWED_TELEMETRY_FIELDS.get(str(event_name))
            if allowed is None:
                return False
            filtered: dict[str, Any] = {}
            if isinstance(fields, Mapping):
                for k, v in fields.items():
                    if k in allowed:
                        filtered[k] = self._sanitize_value(v)
            record = {
                "event": str(event_name),
                "tsMs": int(self._clock() * 1000),
                "fields": filtered,
            }
            with self._lock:
                if self._closed:
                    return False
                self._recent.append(record)
            if self._worker is not None:
                try:
                    self._queue.put_nowait(record)
                except queue.Full:
                    pass
            return True
        except Exception:
            return False

    def _drain_loop(self) -> None:
        while True:
            item = self._queue.get()
            if item is None:
                return
            try:
                if self._sink is not None:
                    self._sink(dict(item))
                if self._log_path is not None:
                    self._log_path.parent.mkdir(parents=True, exist_ok=True)
                    line = json.dumps(item, ensure_ascii=False, separators=(",", ":")) + "\n"
                    with self._log_path.open("a", encoding="utf-8") as fh:
                        fh.write(line)
                    if os.name == "posix":
                        os.chmod(self._log_path, 0o600)
            except Exception:
                pass

    def snapshot_recent(self) -> list[dict[str, Any]]:
        with self._lock:
            return [dict(item) for item in self._recent]

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
        if self._worker is not None:
            try:
                self._queue.put_nowait(None)
            except queue.Full:
                pass
            self._worker.join(timeout=1.0)

"""Cross-OS Bonjour / mDNS advertiser for AgentTeam Companion (_agentteam._tcp)."""
from __future__ import annotations

import shutil
import subprocess
import sys
import threading
from typing import Any, Callable

BONJOUR_SERVICE_TYPE: str = "_agentteam._tcp"


class BonjourAdvertiser:
    """Broadcasts _agentteam._tcp via macOS dns-sd or Linux avahi; degrades cleanly on Windows."""

    def __init__(
        self,
        *,
        instance_name: str,
        port: int,
        node_id: str,
        node_pub_fp16: str,
        enabled: bool = True,
        platform_name: str | None = None,
        spawner: Callable[[list[str]], Any] | None = None,
    ) -> None:
        self._instance_name = str(instance_name or "AgentTeam").strip()[:63]
        self._port = int(port)
        self._node_id = str(node_id)
        self._node_pub_fp16 = str(node_pub_fp16)
        self._enabled = bool(enabled)
        self._platform = (platform_name or sys.platform).lower()
        self._spawner = spawner
        self._lock = threading.Lock()
        self._proc: Any = None
        self._mode: str = "disabled" if not self._enabled else "stopped"
        self._last_error: str = ""

    def _build_argv(self) -> tuple[str, list[str] | None]:
        if self._platform.startswith("darwin"):
            exe = shutil.which("dns-sd")
            if exe or self._spawner is not None:
                cmd = exe or "dns-sd"
                return (
                    "dns-sd",
                    [
                        cmd,
                        "-R",
                        self._instance_name,
                        BONJOUR_SERVICE_TYPE,
                        "local",
                        str(self._port),
                        f"nodeId={self._node_id}",
                        f"fp={self._node_pub_fp16}",
                    ],
                )
            return "direct_ip", None
        if self._platform.startswith("linux"):
            exe = shutil.which("avahi-publish-service")
            if exe or self._spawner is not None:
                cmd = exe or "avahi-publish-service"
                return (
                    "avahi",
                    [
                        cmd,
                        self._instance_name,
                        BONJOUR_SERVICE_TYPE,
                        str(self._port),
                        f"nodeId={self._node_id}",
                        f"fp={self._node_pub_fp16}",
                    ],
                )
            return "direct_ip", None
        return "direct_ip", None

    def start(self) -> bool:
        with self._lock:
            if not self._enabled:
                self._mode = "disabled"
                return False
            if self._proc is not None:
                return True
            mode, argv = self._build_argv()
            if argv is None:
                self._mode = "direct_ip"
                return False
            try:
                if self._spawner is not None:
                    self._proc = self._spawner(argv)
                else:
                    self._proc = subprocess.Popen(
                        argv,
                        stdin=subprocess.DEVNULL,
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                        shell=False,
                    )
                self._mode = mode
                self._last_error = ""
                return True
            except OSError as exc:
                self._proc = None
                self._mode = "direct_ip"
                self._last_error = str(exc)
                return False

    def stop(self) -> None:
        with self._lock:
            proc = self._proc
            self._proc = None
            if self._enabled:
                self._mode = "stopped"
        if proc is not None:
            try:
                if hasattr(proc, "terminate"):
                    proc.terminate()
                if hasattr(proc, "wait"):
                    proc.wait(timeout=2.0)
            except Exception:
                try:
                    if hasattr(proc, "kill"):
                        proc.kill()
                except Exception:
                    pass

    def status(self) -> dict[str, Any]:
        with self._lock:
            running = self._proc is not None
            if running and hasattr(self._proc, "poll") and self._proc.poll() is not None:
                running = False
            return {
                "enabled": self._enabled,
                "serviceType": BONJOUR_SERVICE_TYPE,
                "instanceName": self._instance_name,
                "port": self._port,
                "mode": self._mode,
                "running": running,
                "lastError": self._last_error,
            }

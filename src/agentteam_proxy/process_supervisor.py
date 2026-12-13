"""On-demand cold-start supervisor with Singleflight, process-group cleanup, idle sleep, and LRU(5) cap."""
from __future__ import annotations

from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
import ctypes
from dataclasses import dataclass
import os
import signal
import socket
import subprocess
import threading
import time
from typing import Any, Literal

from .registry import (
    DEFAULT_FORBIDDEN_PORTS,
    MiniAppError,
    MiniAppSpec,
    MiniAppValidationError,
    validate_loopback_upstream_url,
)

MAX_CONCURRENT_MANAGED_APPS = 5
DRAIN_SIGTERM_GRACE_SEC = 5.0
FAILED_RETRY_COOLDOWN_SEC = 3.0

AppLifecycleState = Literal["stopped", "starting", "running", "draining_sleep", "failed", "unmanaged"]


@dataclass(frozen=True)
class ManagedAppStatus:
    app_id: str
    state: AppLifecycleState
    pid: int | None
    active_http_count: int
    active_ws_count: int
    last_activity_at: float
    last_error: str


@dataclass
class _ManagedAppEntry:
    app_id: str
    spec: MiniAppSpec | None = None
    state: AppLifecycleState = "stopped"
    proc: subprocess.Popen[bytes] | None = None
    pgid: int | None = None
    job_handle: Any = None
    active_http_count: int = 0
    active_ws_count: int = 0
    last_activity_at: float = 0.0
    last_failed_at: float | None = None
    last_error: str = ""
    start_event: threading.Event | None = None
    start_error: BaseException | None = None
    drain_event: threading.Event | None = None


def _default_loopback_health_probe(host: str, port: int, health_path: str, timeout: float) -> bool:
    """Direct loopback TCP HTTP/1.1 probe with zero DNS lookup and zero proxy usage."""
    family = socket.AF_INET6 if host == "::1" else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_STREAM)
    try:
        sock.settimeout(max(0.05, timeout))
        if family == socket.AF_INET6:
            sock.connect(("::1", port, 0, 0))
            host_hdr = f"[::1]:{port}"
        else:
            sock.connect(("127.0.0.1", port))
            host_hdr = f"127.0.0.1:{port}"
        req = (
            f"GET {health_path} HTTP/1.1\r\n"
            f"Host: {host_hdr}\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("ascii")
        sock.sendall(req)
        raw = b""
        while b"\r\n" not in raw and len(raw) < 4096:
            chunk = sock.recv(1024)
            if not chunk:
                break
            raw += chunk
        if not raw:
            return False
        status_line = raw.split(b"\r\n", 1)[0].decode("ascii", errors="replace")
        parts = status_line.split()
        if len(parts) < 2 or not parts[0].startswith("HTTP/"):
            return False
        code = int(parts[1])
        return (200 <= code < 400) or code in (401, 404)
    except (OSError, ValueError):
        return False
    finally:
        try:
            sock.close()
        except OSError:
            pass


def _attach_windows_job_object(proc: subprocess.Popen[bytes]) -> Any:
    """Best-effort Win32 Job Object with JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE on Windows."""
    if os.name != "nt":
        return None
    try:
        kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
        job = kernel32.CreateJobObjectW(None, None)
        if not job:
            return None

        class _IO_COUNTERS(ctypes.Structure):
            _fields_ = [(name, ctypes.c_ulonglong) for name in (
                "ReadOperationCount",
                "WriteOperationCount",
                "OtherOperationCount",
                "ReadTransferCount",
                "WriteTransferCount",
                "OtherTransferCount",
            )]

        class _BASIC_LIMIT(ctypes.Structure):
            _fields_ = [
                ("PerProcessUserTimeLimit", ctypes.c_longlong),
                ("PerJobUserTimeLimit", ctypes.c_longlong),
                ("LimitFlags", ctypes.c_uint32),
                ("MinimumWorkingSetSize", ctypes.c_size_t),
                ("MaximumWorkingSetSize", ctypes.c_size_t),
                ("ActiveProcessLimit", ctypes.c_uint32),
                ("Affinity", ctypes.c_size_t),
                ("PriorityClass", ctypes.c_uint32),
                ("SchedulingClass", ctypes.c_uint32),
            ]

        class _EXTENDED_LIMIT(ctypes.Structure):
            _fields_ = [
                ("BasicLimitInformation", _BASIC_LIMIT),
                ("IoInfo", _IO_COUNTERS),
                ("ProcessMemoryLimit", ctypes.c_size_t),
                ("JobMemoryLimit", ctypes.c_size_t),
                ("PeakProcessMemoryUsed", ctypes.c_size_t),
                ("PeakJobMemoryUsed", ctypes.c_size_t),
            ]

        info = _EXTENDED_LIMIT()
        info.BasicLimitInformation.LimitFlags = 0x2000  # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        kernel32.SetInformationJobObject(job, 9, ctypes.byref(info), ctypes.sizeof(info))
        proc_handle = int(getattr(proc, "_handle", 0))
        if proc_handle:
            kernel32.AssignProcessToJobObject(job, proc_handle)
        return job
    except Exception:
        return None


def _close_windows_job_object(job_handle: Any) -> None:
    if os.name != "nt" or not job_handle:
        return
    try:
        kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
        kernel32.TerminateJobObject(job_handle, 1)
        kernel32.CloseHandle(job_handle)
    except Exception:
        pass


def _pgid_has_living_members(pgid: int) -> bool:
    if os.name != "posix" or pgid <= 0:
        return False
    try:
        os.killpg(pgid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def _terminate_process_group(
    proc: subprocess.Popen[bytes] | None,
    pgid: int | None,
    job_handle: Any,
    *,
    sigterm_grace_sec: float,
) -> None:
    """Gracefully stop entire child process group (SIGTERM -> grace -> SIGKILL) with 0 zombies."""
    if os.name == "posix":
        own_pgid = os.getpgrp()
        target_pgid = pgid if (pgid is not None and pgid > 0 and pgid != own_pgid) else None
        if target_pgid is not None:
            try:
                os.killpg(target_pgid, signal.SIGTERM)
            except ProcessLookupError:
                pass
        elif proc is not None and proc.poll() is None:
            try:
                proc.terminate()
            except ProcessLookupError:
                pass

        grace = max(0.05, float(sigterm_grace_sec))
        if proc is not None:
            try:
                proc.wait(timeout=grace)
            except subprocess.TimeoutExpired:
                if target_pgid is not None:
                    try:
                        os.killpg(target_pgid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                else:
                    try:
                        proc.kill()
                    except ProcessLookupError:
                        pass
                try:
                    proc.wait(timeout=2.0)
                except subprocess.TimeoutExpired:
                    pass

        # Ensure any lingering grandchildren in the detached process group are terminated too.
        if target_pgid is not None and _pgid_has_living_members(target_pgid):
            deadline = time.monotonic() + min(0.25, grace)
            while time.monotonic() < deadline and _pgid_has_living_members(target_pgid):
                time.sleep(0.02)
            if _pgid_has_living_members(target_pgid):
                try:
                    os.killpg(target_pgid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
        return

    # Non-POSIX (Windows)
    if job_handle is not None:
        _close_windows_job_object(job_handle)
    if proc is not None and proc.poll() is None:
        try:
            proc.terminate()
            proc.wait(timeout=max(0.05, float(sigterm_grace_sec)))
        except subprocess.TimeoutExpired:
            try:
                proc.kill()
                proc.wait(timeout=2.0)
            except OSError:
                pass
        except OSError:
            pass


class ProcessSupervisor:
    """Manages on-demand local proxy mini-app processes with Singleflight, sleep, and LRU(5)."""

    def __init__(
        self,
        *,
        clock: Callable[[], float] = time.time,
        max_concurrent: int = MAX_CONCURRENT_MANAGED_APPS,
        sigterm_grace_sec: float = DRAIN_SIGTERM_GRACE_SEC,
        retry_cooldown_sec: float = FAILED_RETRY_COOLDOWN_SEC,
        health_probe: Callable[[str, int, str, float], bool] | None = None,
        telemetry_cb: Callable[[str, Mapping[str, Any]], None] | None = None,
        on_state_change: Callable[[str, str, str], None] | None = None,
        forbidden_ports: frozenset[int] = DEFAULT_FORBIDDEN_PORTS,
    ) -> None:
        self._clock = clock
        self._max_concurrent = max(1, int(max_concurrent))
        self._sigterm_grace_sec = float(sigterm_grace_sec)
        self._retry_cooldown_sec = float(retry_cooldown_sec)
        self._health_probe = health_probe or _default_loopback_health_probe
        self._telemetry_cb = telemetry_cb
        self._on_state_change = on_state_change
        self._forbidden_ports = frozenset(forbidden_ports)
        self._lock = threading.RLock()
        self._entries: dict[str, _ManagedAppEntry] = {}

    def _emit_telemetry(self, event_name: str, fields: Mapping[str, Any]) -> None:
        if self._telemetry_cb is None:
            return
        try:
            self._telemetry_cb(event_name, dict(fields))
        except Exception:
            pass

    def _notify_state_change(self, app_id: str, old_state: str, new_state: str) -> None:
        if self._on_state_change is None or old_state == new_state:
            return
        try:
            self._on_state_change(app_id, old_state, new_state)
        except Exception:
            pass

    def _snapshot_locked(self, entry: _ManagedAppEntry) -> ManagedAppStatus:
        pid: int | None = None
        if entry.proc is not None and entry.state in ("starting", "running", "draining_sleep"):
            pid = entry.proc.pid
        return ManagedAppStatus(
            app_id=entry.app_id,
            state=entry.state,
            pid=pid,
            active_http_count=entry.active_http_count,
            active_ws_count=entry.active_ws_count,
            last_activity_at=entry.last_activity_at,
            last_error=entry.last_error,
        )

    def _reap_dead_locked(self, entry: _ManagedAppEntry) -> tuple[str, str] | None:
        if entry.state == "running" and entry.proc is not None and entry.proc.poll() is not None:
            entry.proc = None
            entry.pgid = None
            entry.job_handle = None
            entry.state = "stopped"
            return ("running", "stopped")
        return None

    def _active_managed_count_locked(self) -> int:
        count = 0
        for ent in self._entries.values():
            if ent.state in ("starting", "running"):
                count += 1
        return count

    def get_status(self, app_id: str) -> ManagedAppStatus:
        transition: tuple[str, str] | None = None
        with self._lock:
            entry = self._entries.get(app_id)
            if entry is None:
                return ManagedAppStatus(
                    app_id=app_id,
                    state="stopped",
                    pid=None,
                    active_http_count=0,
                    active_ws_count=0,
                    last_activity_at=0.0,
                    last_error="",
                )
            transition = self._reap_dead_locked(entry)
            snap = self._snapshot_locked(entry)
        if transition is not None:
            self._notify_state_change(app_id, transition[0], transition[1])
        return snap

    def list_statuses(self) -> list[ManagedAppStatus]:
        transitions: list[tuple[str, str, str]] = []
        snaps: list[ManagedAppStatus] = []
        with self._lock:
            for app_id in sorted(self._entries):
                entry = self._entries[app_id]
                tr = self._reap_dead_locked(entry)
                if tr is not None:
                    transitions.append((app_id, tr[0], tr[1]))
                snaps.append(self._snapshot_locked(entry))
        for app_id, old, new in transitions:
            self._notify_state_change(app_id, old, new)
        return snaps

    def track_http_begin(self, app_id: str) -> None:
        with self._lock:
            entry = self._entries.setdefault(app_id, _ManagedAppEntry(app_id=app_id))
            entry.active_http_count += 1
            entry.last_activity_at = float(self._clock())

    def track_http_end(self, app_id: str) -> None:
        with self._lock:
            entry = self._entries.setdefault(app_id, _ManagedAppEntry(app_id=app_id))
            if entry.active_http_count > 0:
                entry.active_http_count -= 1
            entry.last_activity_at = float(self._clock())

    def track_ws_begin(self, app_id: str) -> None:
        with self._lock:
            entry = self._entries.setdefault(app_id, _ManagedAppEntry(app_id=app_id))
            entry.active_ws_count += 1
            entry.last_activity_at = float(self._clock())

    def track_ws_end(self, app_id: str) -> None:
        with self._lock:
            entry = self._entries.setdefault(app_id, _ManagedAppEntry(app_id=app_id))
            if entry.active_ws_count > 0:
                entry.active_ws_count -= 1
            entry.last_activity_at = float(self._clock())

    @contextmanager
    def track_http(self, app_id: str) -> Iterator[None]:
        self.track_http_begin(app_id)
        try:
            yield
        finally:
            self.track_http_end(app_id)

    @contextmanager
    def track_ws(self, app_id: str) -> Iterator[None]:
        self.track_ws_begin(app_id)
        try:
            yield
        finally:
            self.track_ws_end(app_id)

    def _build_child_env(self, spec: MiniAppSpec) -> dict[str, str]:
        env: dict[str, str] = {}
        for key in spec.env_allowlist:
            val = os.environ.get(key)
            if val is not None:
                env[key] = val
        return env

    def ensure_running(self, spec: MiniAppSpec) -> ManagedAppStatus:
        """Start managed mini-app on demand with per-app Singleflight and LRU(5) eviction."""
        if spec.mode != "proxy" or spec.start_cmd is None:
            with self._lock:
                entry = self._entries.setdefault(spec.id, _ManagedAppEntry(app_id=spec.id))
                entry.spec = spec
                entry.state = "unmanaged"
                entry.last_activity_at = float(self._clock())
                return self._snapshot_locked(entry)

        if not spec.upstream_url:
            raise MiniAppValidationError("proxy mini-app missing upstreamUrl")
        host, port = validate_loopback_upstream_url(
            spec.upstream_url,
            forbidden_ports=self._forbidden_ports,
        )

        if isinstance(spec.start_cmd, (str, bytes)) or not spec.start_cmd:
            raise MiniAppValidationError("startCmd must be a non-empty list of strings")
        cmd_argv = list(spec.start_cmd)
        if any(not isinstance(arg, str) or not arg or "\x00" in arg for arg in cmd_argv):
            raise MiniAppValidationError("startCmd contains invalid argument")

        while True:
            evict_payload: tuple[_ManagedAppEntry, subprocess.Popen[bytes] | None, int | None, Any] | None = None
            reaped_transitions: list[tuple[str, str, str]] = []
            wait_event: threading.Event | None = None
            old_state: AppLifecycleState = "stopped"
            start_event: threading.Event | None = None

            with self._lock:
                for ent in self._entries.values():
                    tr = self._reap_dead_locked(ent)
                    if tr is not None:
                        reaped_transitions.append((ent.app_id, tr[0], tr[1]))

                entry = self._entries.setdefault(spec.id, _ManagedAppEntry(app_id=spec.id))
                entry.spec = spec

                if entry.state == "running" and entry.proc is not None and entry.proc.poll() is None:
                    entry.last_activity_at = float(self._clock())
                    snap = self._snapshot_locked(entry)
                    break

                if entry.state == "starting" and entry.start_event is not None:
                    wait_event = entry.start_event
                elif entry.state == "draining_sleep" and entry.drain_event is not None:
                    wait_event = entry.drain_event
                else:
                    if entry.state == "failed" and entry.last_failed_at is not None:
                        elapsed = float(self._clock()) - entry.last_failed_at
                        if elapsed < self._retry_cooldown_sec:
                            raise MiniAppError(
                                "Mini-app start is in retry cooldown",
                                code="app_start_cooldown",
                                http_status=503,
                                retryable=True,
                            )

                    active_others = [
                        ent
                        for ent in self._entries.values()
                        if ent.app_id != spec.id and ent.state in ("starting", "running")
                    ]
                    if len(active_others) >= self._max_concurrent:
                        idle_candidates = [
                            ent
                            for ent in active_others
                            if ent.state == "running"
                            and ent.active_http_count == 0
                            and ent.active_ws_count == 0
                        ]
                        if not idle_candidates:
                            raise MiniAppError(
                                "All managed mini-app slots are busy",
                                code="managed_app_capacity_full",
                                http_status=503,
                                retryable=True,
                            )
                        victim = min(idle_candidates, key=lambda e: (e.last_activity_at, e.app_id))
                        victim.state = "draining_sleep"
                        victim.drain_event = threading.Event()
                        evict_payload = (victim, victim.proc, victim.pgid, victim.job_handle)

                    old_state = entry.state
                    entry.state = "starting"
                    entry.last_error = ""
                    entry.start_error = None
                    start_event = threading.Event()
                    entry.start_event = start_event

            for app_id, o_st, n_st in reaped_transitions:
                self._notify_state_change(app_id, o_st, n_st)

            if wait_event is not None:
                wait_event.wait()
                with self._lock:
                    entry = self._entries[spec.id]
                    if entry.state == "running" and entry.proc is not None and entry.proc.poll() is None:
                        entry.last_activity_at = float(self._clock())
                        return self._snapshot_locked(entry)
                    if entry.start_error is not None:
                        raise entry.start_error
                continue

            # Leader path: first finish LRU eviction if needed.
            if evict_payload is not None:
                victim, v_proc, v_pgid, v_job = evict_payload
                self._finish_drain(
                    victim,
                    old_state="running",
                    proc=v_proc,
                    pgid=v_pgid,
                    job_handle=v_job,
                    telemetry_action="lru_evict",
                )

            assert start_event is not None
            return self._run_leader_start(
                entry=self._entries[spec.id],
                spec=spec,
                cmd_argv=cmd_argv,
                host=host,
                port=port,
                old_state=old_state,
                start_event=start_event,
            )

        for app_id, o_st, n_st in reaped_transitions:
            self._notify_state_change(app_id, o_st, n_st)
        return snap

    def _finish_drain(
        self,
        entry: _ManagedAppEntry,
        *,
        old_state: str,
        proc: subprocess.Popen[bytes] | None,
        pgid: int | None,
        job_handle: Any,
        telemetry_action: str | None = None,
    ) -> None:
        drain_started = time.monotonic()
        self._notify_state_change(entry.app_id, old_state, "draining_sleep")
        _terminate_process_group(
            proc,
            pgid,
            job_handle,
            sigterm_grace_sec=self._sigterm_grace_sec,
        )
        with self._lock:
            entry.proc = None
            entry.pgid = None
            entry.job_handle = None
            entry.state = "stopped"
            ev = entry.drain_event
            entry.drain_event = None
            active_cnt = self._active_managed_count_locked()
        self._notify_state_change(entry.app_id, "draining_sleep", "stopped")
        if ev is not None:
            ev.set()
        if telemetry_action is not None:
            self._emit_telemetry(
                "at_miniapp_lifecycle",
                {
                    "action": telemetry_action,
                    "elapsedMs": int((time.monotonic() - drain_started) * 1000),
                    "activeManagedCount": active_cnt,
                },
            )

    def _run_leader_start(
        self,
        *,
        entry: _ManagedAppEntry,
        spec: MiniAppSpec,
        cmd_argv: list[str],
        host: str,
        port: int,
        old_state: AppLifecycleState,
        start_event: threading.Event,
    ) -> ManagedAppStatus:
        started_mono = time.monotonic()
        self._notify_state_change(spec.id, old_state, "starting")
        with self._lock:
            active_cnt = self._active_managed_count_locked()
        self._emit_telemetry(
            "at_miniapp_lifecycle",
            {
                "action": "cold_start",
                "elapsedMs": 0,
                "activeManagedCount": active_cnt,
            },
        )

        proc: subprocess.Popen[bytes] | None = None
        pgid: int | None = None
        job_handle: Any = None
        fail_reason = ""
        ready = False

        try:
            env = self._build_child_env(spec)
            proc = subprocess.Popen(
                cmd_argv,
                cwd=spec.cwd,
                env=env,
                shell=False,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                start_new_session=(os.name == "posix"),
            )
            if os.name == "posix":
                try:
                    pgid = os.getpgid(proc.pid)
                except OSError:
                    pgid = proc.pid
            else:
                job_handle = _attach_windows_job_object(proc)

            with self._lock:
                entry.proc = proc
                entry.pgid = pgid
                entry.job_handle = job_handle

            deadline = time.monotonic() + float(spec.ready_timeout_sec)
            while True:
                rc = proc.poll()
                if rc is not None:
                    fail_reason = f"managed mini-app exited early with code {rc}"
                    break
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    fail_reason = f"managed mini-app did not become ready within {spec.ready_timeout_sec}s"
                    break
                probe_timeout = min(0.5, remaining)
                if self._health_probe(host, port, spec.health_path, probe_timeout):
                    if proc.poll() is None:
                        ready = True
                        break
                sleep_for = min(0.03, max(0.0, deadline - time.monotonic()))
                if sleep_for > 0:
                    time.sleep(sleep_for)
        except OSError as exc:
            fail_reason = f"failed to launch managed mini-app: {exc.__class__.__name__}"

        if ready and proc is not None:
            with self._lock:
                entry.proc = proc
                entry.pgid = pgid
                entry.job_handle = job_handle
                entry.state = "running"
                entry.last_activity_at = float(self._clock())
                entry.last_error = ""
                entry.start_error = None
                entry.start_event = None
                snap = self._snapshot_locked(entry)
                active_cnt = self._active_managed_count_locked()
            self._notify_state_change(spec.id, "starting", "running")
            start_event.set()
            self._emit_telemetry(
                "at_miniapp_lifecycle",
                {
                    "action": "ready",
                    "elapsedMs": int((time.monotonic() - started_mono) * 1000),
                    "activeManagedCount": active_cnt,
                },
            )
            return snap

        # Failure path: clean up process group, mark failed, notify, and wake followers.
        _terminate_process_group(
            proc,
            pgid,
            job_handle,
            sigterm_grace_sec=self._sigterm_grace_sec,
        )
        err = MiniAppError(
            fail_reason or "managed mini-app start timed out",
            code="app_start_timeout",
            http_status=503,
            retryable=True,
        )
        with self._lock:
            entry.proc = None
            entry.pgid = None
            entry.job_handle = None
            entry.state = "failed"
            entry.last_failed_at = float(self._clock())
            entry.last_error = err.public_message
            entry.start_error = err
            entry.start_event = None
            active_cnt = self._active_managed_count_locked()
        self._notify_state_change(spec.id, "starting", "failed")
        start_event.set()
        self._emit_telemetry(
            "at_miniapp_lifecycle",
            {
                "action": "start_timeout",
                "elapsedMs": int((time.monotonic() - started_mono) * 1000),
                "activeManagedCount": active_cnt,
            },
        )
        raise err

    def sweep_idle(self) -> list[str]:
        """Stop all running managed apps that are idle past idleSleepSec with 0 active HTTP/WS."""
        to_drain: list[tuple[_ManagedAppEntry, subprocess.Popen[bytes] | None, int | None, Any]] = []
        reaped: list[tuple[str, str, str]] = []
        with self._lock:
            now = float(self._clock())
            for entry in list(self._entries.values()):
                tr = self._reap_dead_locked(entry)
                if tr is not None:
                    reaped.append((entry.app_id, tr[0], tr[1]))
                    continue
                if entry.state != "running" or entry.spec is None:
                    continue
                if entry.spec.idle_sleep_sec <= 0:
                    continue
                if entry.active_http_count > 0 or entry.active_ws_count > 0:
                    continue
                if (now - entry.last_activity_at) >= float(entry.spec.idle_sleep_sec):
                    entry.state = "draining_sleep"
                    entry.drain_event = threading.Event()
                    to_drain.append((entry, entry.proc, entry.pgid, entry.job_handle))

        for app_id, o_st, n_st in reaped:
            self._notify_state_change(app_id, o_st, n_st)

        evicted: list[str] = []
        for entry, proc, pgid, job_handle in to_drain:
            self._finish_drain(
                entry,
                old_state="running",
                proc=proc,
                pgid=pgid,
                job_handle=job_handle,
                telemetry_action="idle_sleep",
            )
            evicted.append(entry.app_id)
        return evicted

    def stop_app(self, app_id: str) -> bool:
        """Stop a specific managed mini-app and clean up its process group."""
        target: tuple[_ManagedAppEntry, str, subprocess.Popen[bytes] | None, int | None, Any] | None = None
        with self._lock:
            entry = self._entries.get(app_id)
            if entry is None:
                return False
            if entry.proc is None and entry.state in ("stopped", "failed", "unmanaged"):
                return False
            old_state = entry.state
            entry.state = "draining_sleep"
            entry.drain_event = threading.Event()
            target = (entry, old_state, entry.proc, entry.pgid, entry.job_handle)

        entry, old_state, proc, pgid, job_handle = target
        self._finish_drain(
            entry,
            old_state=old_state,
            proc=proc,
            pgid=pgid,
            job_handle=job_handle,
        )
        return True

    def shutdown_all(self) -> None:
        """Synchronously stop all managed mini-app process groups."""
        with self._lock:
            app_ids = list(self._entries.keys())
        for app_id in app_ids:
            try:
                self.stop_app(app_id)
            except Exception:
                pass

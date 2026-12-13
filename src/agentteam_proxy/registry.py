"""Mini-app manifest registry with 0600 atomic persistence and strict loopback SSRF guard."""
from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
import ipaddress
import json
import os
from pathlib import Path
import re
import tempfile
import threading
import time
from typing import Any, Literal

if os.name == "posix":
    import fcntl
else:
    fcntl = None  # type: ignore[assignment]

SCHEMA_VERSION = 1
MAX_REGISTERED_APPS = 64
DEFAULT_ICON = "square.grid.2x2"
DEFAULT_HEALTH_PATH = "/"
DEFAULT_READY_TIMEOUT_SEC = 15
DEFAULT_IDLE_SLEEP_SEC = 600
DEFAULT_ENV_ALLOWLIST: tuple[str, ...] = ("PATH", "LANG", "LC_ALL")
DEFAULT_FORBIDDEN_PORTS: frozenset[int] = frozenset({47890, 47891})

RESERVED_APP_IDS: frozenset[str] = frozenset(
    {
        "api",
        "health",
        "pair",
        "ws",
        "static",
        "admin",
        "vault",
        "system",
        "local",
    }
)

_APP_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,47}$")
_SF_SYMBOL_RE = re.compile(r"^[a-z0-9][a-z0-9.]{0,63}$")
_ENV_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_LOOPBACK_URL_RE = re.compile(r"^http://(127\.0\.0\.1|\[::1\]):([1-9][0-9]{0,4})/?$")

_SENSITIVE_HOME_SUBDIRS: tuple[str, ...] = (
    ".ssh",
    ".gnupg",
    ".aws",
    ".kube",
    ".agentteam",
    "Library",
)

_SENSITIVE_POSIX_PREFIXES: tuple[str, ...] = (
    "/etc",
    "/private/etc",
    "/System",
    "/usr",
    "/bin",
    "/sbin",
    "/Library",
    "/var/db",
    "/var/log",
    "/var/root",
    "/var/run",
    "/private/var/db",
    "/private/var/log",
    "/private/var/root",
    "/private/var/run",
)

_SENSITIVE_POSIX_EXACT: frozenset[str] = frozenset({"/", "/private", "/var", "/private/var"})


class MiniAppError(Exception):
    """Base error for mini-app registry, static serving, proxy, and process supervision."""

    def __init__(
        self,
        public_message: str,
        *,
        code: str = "miniapp_error",
        http_status: int = 400,
        retryable: bool = False,
    ) -> None:
        super().__init__(public_message)
        self.code = code
        self.http_status = http_status
        self.retryable = retryable
        self.public_message = public_message

    def to_error_body(self) -> dict[str, Any]:
        return {
            "ok": False,
            "error": {
                "code": self.code,
                "message": self.public_message,
                "retryable": self.retryable,
            },
        }


class MiniAppValidationError(MiniAppError):
    """400 validation error for invalid mini-app manifests or upstream URLs."""

    def __init__(
        self,
        public_message: str,
        *,
        code: str = "invalid_app_manifest",
        http_status: int = 400,
        retryable: bool = False,
    ) -> None:
        super().__init__(
            public_message,
            code=code,
            http_status=http_status,
            retryable=retryable,
        )


def _has_control_chars(value: str) -> bool:
    for ch in value:
        code = ord(ch)
        if code < 0x20 or code == 0x7F or 0x202A <= code <= 0x202E or 0x2066 <= code <= 0x2069:
            return True
    return False


def validate_loopback_upstream_url(
    raw_url: str,
    *,
    forbidden_ports: frozenset[int] = DEFAULT_FORBIDDEN_PORTS,
) -> tuple[str, int]:
    """Allow only exact loopback IP literals http://127.0.0.1:<port> or http://[::1]:<port>."""
    if not isinstance(raw_url, str) or not raw_url or _has_control_chars(raw_url):
        raise MiniAppValidationError("upstreamUrl must be a valid loopback HTTP URL")

    match = _LOOPBACK_URL_RE.match(raw_url)
    if match is None:
        raise MiniAppValidationError(
            "upstreamUrl must be exact http://127.0.0.1:<port> or http://[::1]:<port> without path, query, fragment, or userinfo"
        )

    raw_host = match.group(1)
    host = "::1" if raw_host == "[::1]" else raw_host
    try:
        addr = ipaddress.ip_address(host)
    except ValueError as exc:
        raise MiniAppValidationError("upstreamUrl host must be a loopback IP literal") from exc

    if addr not in (ipaddress.IPv4Address("127.0.0.1"), ipaddress.IPv6Address("::1")):
        raise MiniAppValidationError("upstreamUrl host must be 127.0.0.1 or ::1")

    port = int(match.group(2))
    if port < 1024 or port > 65535:
        raise MiniAppValidationError("upstreamUrl port must be in range 1024..65535")
    if port in forbidden_ports:
        raise MiniAppValidationError("upstreamUrl port is reserved by companion server")

    return host, port


def _validate_existing_dir(raw_dir: Any, field_name: str) -> Path:
    if not isinstance(raw_dir, str) or not raw_dir.strip() or "\x00" in raw_dir:
        raise MiniAppValidationError(f"{field_name} must be a non-empty local directory path")
    expanded = os.path.expanduser(raw_dir.strip())
    if not os.path.exists(expanded):
        raise MiniAppValidationError(f"{field_name} directory does not exist")
    real_path = Path(os.path.realpath(expanded))
    if not real_path.is_dir():
        raise MiniAppValidationError(f"{field_name} must point to an existing directory")
    return real_path


def _is_sensitive_static_root(real_path: Path) -> bool:
    if real_path.parent == real_path:
        return True

    home_real = Path(os.path.realpath(str(Path.home())))
    if real_path == home_real:
        return True

    for sub in _SENSITIVE_HOME_SUBDIRS:
        candidate = Path(os.path.realpath(str(home_real / sub)))
        if real_path == candidate or real_path.is_relative_to(candidate):
            return True

    if os.name == "nt":
        norm = str(real_path).lower().rstrip("\\/")
        win_dir = os.environ.get("WINDIR", "C:\\Windows").lower().rstrip("\\/")
        if norm == win_dir or norm.startswith(win_dir + "\\"):
            return True
        return False

    posix_str = real_path.as_posix().rstrip("/") or "/"
    if posix_str in _SENSITIVE_POSIX_EXACT:
        return True

    # Allow subdirectories inside OS temporary roots while rejecting sensitive system trees.
    temp_roots = [
        Path(os.path.realpath("/tmp")),
        Path(os.path.realpath("/var/folders")),
        Path(os.path.realpath(tempfile.gettempdir())),
    ]
    for tmp_root in temp_roots:
        if real_path != tmp_root and real_path.is_relative_to(tmp_root):
            return False

    for prefix in _SENSITIVE_POSIX_PREFIXES:
        prefix_real = Path(os.path.realpath(prefix))
        if real_path == prefix_real or real_path.is_relative_to(prefix_real):
            return True

    return False


def _validate_static_dir(raw_dir: Any) -> str:
    if not isinstance(raw_dir, str) or not raw_dir.strip() or "\x00" in raw_dir:
        raise MiniAppValidationError("staticDir must be a non-empty local directory path")
    expanded = os.path.expanduser(raw_dir.strip())
    candidate_real = Path(os.path.realpath(expanded))
    if _is_sensitive_static_root(candidate_real):
        raise MiniAppValidationError("staticDir points to a forbidden sensitive directory")
    if not os.path.exists(expanded) or not candidate_real.is_dir():
        raise MiniAppValidationError("staticDir must be an existing local directory")
    return str(candidate_real)


def _validate_health_path(raw: Any) -> str:
    if not isinstance(raw, str) or not raw or len(raw) > 256:
        raise MiniAppValidationError("healthPath must be a non-empty string starting with '/'")
    if not raw.startswith("/") or ".." in raw or "\\" in raw:
        raise MiniAppValidationError("healthPath must start with '/' and must not contain '..' or '\\'")
    for ch in raw:
        code = ord(ch)
        if code <= 0x20 or code == 0x7F:
            raise MiniAppValidationError("healthPath must not contain whitespace or control characters")
    return raw


def _validate_int_field(raw: Any, field_name: str) -> int:
    if isinstance(raw, bool) or not isinstance(raw, int):
        raise MiniAppValidationError(f"{field_name} must be an integer")
    return raw


@dataclass(frozen=True)
class MiniAppSpec:
    id: str
    title: str
    subtitle: str
    icon: str
    mode: Literal["static", "proxy"]
    static_dir: str | None
    spa_fallback: bool
    upstream_url: str | None
    start_cmd: tuple[str, ...] | None
    cwd: str | None
    env_allowlist: tuple[str, ...]
    health_path: str
    ready_timeout_sec: int
    idle_sleep_sec: int
    created_at_ms: int

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "id": self.id,
            "title": self.title,
            "subtitle": self.subtitle,
            "icon": self.icon,
            "mode": self.mode,
        }
        if self.mode == "static":
            out["staticDir"] = self.static_dir
            out["spaFallback"] = self.spa_fallback
        else:
            out["upstreamUrl"] = self.upstream_url
            if self.start_cmd is not None:
                out["startCmd"] = list(self.start_cmd)
                out["cwd"] = self.cwd
                out["envAllowlist"] = list(self.env_allowlist)
                out["healthPath"] = self.health_path
                out["readyTimeoutSec"] = self.ready_timeout_sec
                out["idleSleepSec"] = self.idle_sleep_sec
            else:
                out["healthPath"] = self.health_path
        out["createdAtMs"] = self.created_at_ms
        return out


def _pick_field(raw: Mapping[str, Any], camel: str, snake: str) -> tuple[bool, Any]:
    if camel in raw:
        return True, raw[camel]
    if snake in raw:
        return True, raw[snake]
    return False, None


def validate_app_spec(
    raw: Mapping[str, Any],
    *,
    forbidden_ports: frozenset[int] = DEFAULT_FORBIDDEN_PORTS,
    default_created_at_ms: int,
) -> MiniAppSpec:
    if not isinstance(raw, Mapping):
        raise MiniAppValidationError("app manifest entry must be a JSON object")

    app_id = raw.get("id")
    if not isinstance(app_id, str) or not _APP_ID_RE.match(app_id) or app_id in RESERVED_APP_IDS:
        raise MiniAppValidationError("id must match ^[a-z0-9][a-z0-9-]{1,47}$ and must not be reserved")

    title_raw = raw.get("title")
    if not isinstance(title_raw, str):
        raise MiniAppValidationError("title must be a non-empty string")
    title = title_raw.strip()
    if not (1 <= len(title) <= 64) or _has_control_chars(title):
        raise MiniAppValidationError("title must be 1..64 characters without control characters")

    subtitle_raw = raw.get("subtitle", "")
    if subtitle_raw is None:
        subtitle_raw = ""
    if not isinstance(subtitle_raw, str):
        raise MiniAppValidationError("subtitle must be a string")
    subtitle = subtitle_raw.strip()
    if len(subtitle) > 160 or _has_control_chars(subtitle):
        raise MiniAppValidationError("subtitle must be at most 160 characters without control characters")

    if "icon" in raw and raw["icon"] is not None:
        icon = raw["icon"]
        if (
            not isinstance(icon, str)
            or not _SF_SYMBOL_RE.match(icon)
            or ".." in icon
            or icon.endswith(".")
        ):
            raise MiniAppValidationError("icon must be a valid SF Symbol name")
    else:
        icon = DEFAULT_ICON

    mode = raw.get("mode")
    if mode not in ("static", "proxy"):
        raise MiniAppValidationError("mode must be 'static' or 'proxy'")

    has_static, static_val = _pick_field(raw, "staticDir", "static_dir")
    has_spa, spa_val = _pick_field(raw, "spaFallback", "spa_fallback")
    has_upstream, upstream_val = _pick_field(raw, "upstreamUrl", "upstream_url")
    has_cmd, cmd_val = _pick_field(raw, "startCmd", "start_cmd")
    has_cwd, cwd_val = _pick_field(raw, "cwd", "cwd")
    has_env, env_val = _pick_field(raw, "envAllowlist", "env_allowlist")
    has_health, health_val = _pick_field(raw, "healthPath", "health_path")
    has_ready, ready_val = _pick_field(raw, "readyTimeoutSec", "ready_timeout_sec")
    has_idle, idle_val = _pick_field(raw, "idleSleepSec", "idle_sleep_sec")
    has_created, created_val = _pick_field(raw, "createdAtMs", "created_at_ms")

    if has_created and created_val is not None:
        created_at_ms = _validate_int_field(created_val, "createdAtMs")
        if created_at_ms <= 0:
            raise MiniAppValidationError("createdAtMs must be a positive integer")
    else:
        created_at_ms = default_created_at_ms

    if mode == "static":
        if (has_upstream and upstream_val is not None) or (has_cmd and cmd_val is not None):
            raise MiniAppValidationError("static mode must not specify upstreamUrl or startCmd")
        if not has_static or static_val is None:
            raise MiniAppValidationError("static mode requires staticDir")
        static_dir = _validate_static_dir(static_val)
        if has_spa and spa_val is not None:
            if not isinstance(spa_val, bool):
                raise MiniAppValidationError("spaFallback must be a boolean")
            spa_fallback = spa_val
        else:
            spa_fallback = False
        return MiniAppSpec(
            id=app_id,
            title=title,
            subtitle=subtitle,
            icon=icon,
            mode="static",
            static_dir=static_dir,
            spa_fallback=spa_fallback,
            upstream_url=None,
            start_cmd=None,
            cwd=None,
            env_allowlist=(),
            health_path=DEFAULT_HEALTH_PATH,
            ready_timeout_sec=DEFAULT_READY_TIMEOUT_SEC,
            idle_sleep_sec=DEFAULT_IDLE_SLEEP_SEC,
            created_at_ms=created_at_ms,
        )

    # mode == "proxy"
    if has_static and static_val is not None:
        raise MiniAppValidationError("proxy mode must not specify staticDir")
    if not has_upstream or upstream_val is None:
        raise MiniAppValidationError("proxy mode requires upstreamUrl")

    host, port = validate_loopback_upstream_url(upstream_val, forbidden_ports=forbidden_ports)
    canonical_upstream = f"http://[{host}]:{port}" if host == "::1" else f"http://{host}:{port}"

    start_cmd: tuple[str, ...] | None = None
    cwd_str: str | None = None
    if has_cmd and cmd_val is not None:
        if isinstance(cmd_val, (str, bytes)) or not isinstance(cmd_val, (list, tuple)):
            raise MiniAppValidationError("startCmd must be a non-empty list of strings")
        if not (1 <= len(cmd_val) <= 32):
            raise MiniAppValidationError("startCmd length must be between 1 and 32")
        parts: list[str] = []
        for item in cmd_val:
            if not isinstance(item, str) or not item or "\x00" in item:
                raise MiniAppValidationError("every startCmd element must be a non-empty string without NUL")
            parts.append(item)
        start_cmd = tuple(parts)
        if not has_cwd or cwd_val is None:
            raise MiniAppValidationError("cwd is required when startCmd is configured")
        cwd_str = str(_validate_existing_dir(cwd_val, "cwd"))
    elif has_cwd and cwd_val is not None:
        cwd_str = str(_validate_existing_dir(cwd_val, "cwd"))

    if has_env and env_val is not None:
        if isinstance(env_val, (str, bytes)) or not isinstance(env_val, (list, tuple)):
            raise MiniAppValidationError("envAllowlist must be a list of environment variable names")
        if len(env_val) > 64:
            raise MiniAppValidationError("envAllowlist exceeds maximum size")
        env_keys: list[str] = []
        for key in env_val:
            if not isinstance(key, str) or not _ENV_KEY_RE.match(key):
                raise MiniAppValidationError("envAllowlist entries must be valid environment variable names")
            env_keys.append(key)
        env_allowlist = tuple(env_keys)
    else:
        env_allowlist = DEFAULT_ENV_ALLOWLIST

    health_path = (
        _validate_health_path(health_val) if (has_health and health_val is not None) else DEFAULT_HEALTH_PATH
    )

    if has_ready and ready_val is not None:
        ready_timeout_sec = _validate_int_field(ready_val, "readyTimeoutSec")
        if not (2 <= ready_timeout_sec <= 60):
            raise MiniAppValidationError("readyTimeoutSec must be in range 2..60")
    else:
        ready_timeout_sec = DEFAULT_READY_TIMEOUT_SEC

    if has_idle and idle_val is not None:
        idle_sleep_sec = _validate_int_field(idle_val, "idleSleepSec")
        if idle_sleep_sec != 0 and not (60 <= idle_sleep_sec <= 86400):
            raise MiniAppValidationError("idleSleepSec must be 0 or in range 60..86400")
    else:
        idle_sleep_sec = DEFAULT_IDLE_SLEEP_SEC

    return MiniAppSpec(
        id=app_id,
        title=title,
        subtitle=subtitle,
        icon=icon,
        mode="proxy",
        static_dir=None,
        spa_fallback=False,
        upstream_url=canonical_upstream,
        start_cmd=start_cmd,
        cwd=cwd_str,
        env_allowlist=env_allowlist,
        health_path=health_path,
        ready_timeout_sec=ready_timeout_sec,
        idle_sleep_sec=idle_sleep_sec,
        created_at_ms=created_at_ms,
    )


class MiniAppRegistry:
    """Thread-safe, flock-protected 0600 atomic manifest store for registered mini-apps."""

    def __init__(
        self,
        manifest_path: str | Path,
        *,
        forbidden_ports: frozenset[int] = DEFAULT_FORBIDDEN_PORTS,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._manifest_path = Path(manifest_path)
        self._lock_path = self._manifest_path.with_name(f".{self._manifest_path.name}.lock")
        self._forbidden_ports = frozenset(forbidden_ports)
        self._clock = clock
        self._lock = threading.RLock()
        self._apps: dict[str, MiniAppSpec] = {}
        self._load_if_exists()

    @property
    def manifest_path(self) -> Path:
        return self._manifest_path

    def _ensure_parent_dir(self) -> None:
        parent = self._manifest_path.parent
        existed = parent.exists()
        parent.mkdir(parents=True, exist_ok=True)
        if not existed and os.name == "posix":
            try:
                os.chmod(parent, 0o700)
            except OSError:
                pass

    def _acquire_file_lock(self) -> int | None:
        if fcntl is None:
            return None
        self._ensure_parent_dir()
        fd = os.open(str(self._lock_path), os.O_RDWR | os.O_CREAT, 0o600)
        try:
            os.chmod(self._lock_path, 0o600)
        except OSError:
            pass
        fcntl.flock(fd, fcntl.LOCK_EX)
        return fd

    def _release_file_lock(self, fd: int | None) -> None:
        if fd is None:
            return
        try:
            if fcntl is not None:
                fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)

    def _load_if_exists(self) -> None:
        with self._lock:
            if not self._manifest_path.is_file():
                self._apps = {}
                return
            fd = self._acquire_file_lock()
            try:
                self._load_locked()
            finally:
                self._release_file_lock(fd)

    def _load_locked(self) -> None:
        if not self._manifest_path.is_file():
            self._apps = {}
            return
        raw_text = self._manifest_path.read_text(encoding="utf-8")
        doc = json.loads(raw_text)
        if not isinstance(doc, Mapping) or doc.get("schemaVersion") != SCHEMA_VERSION:
            raise MiniAppValidationError("unsupported mini-app manifest schemaVersion")
        raw_entries = doc.get("apps", [])
        if not isinstance(raw_entries, list):
            raise MiniAppValidationError("manifest apps field must be a list")
        loaded: dict[str, MiniAppSpec] = {}
        now_ms = int(self._clock() * 1000)
        for item in raw_entries:
            spec = validate_app_spec(
                item,
                forbidden_ports=self._forbidden_ports,
                default_created_at_ms=now_ms,
            )
            loaded[spec.id] = spec
        self._apps = loaded

    def _save_locked(self) -> None:
        self._ensure_parent_dir()
        payload = {
            "schemaVersion": SCHEMA_VERSION,
            "apps": [spec.to_dict() for spec in self._apps.values()],
        }
        encoded = (json.dumps(payload, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
        parent = self._manifest_path.parent
        tmp_path: Path | None = None
        fd: int | None = None
        try:
            fd, tmp_name = tempfile.mkstemp(
                prefix=f".{self._manifest_path.name}.",
                suffix=".tmp",
                dir=str(parent),
            )
            tmp_path = Path(tmp_name)
            if os.name == "posix":
                os.fchmod(fd, 0o600)
            os.write(fd, encoded)
            os.fsync(fd)
            os.close(fd)
            fd = None
            os.replace(str(tmp_path), str(self._manifest_path))
            if os.name == "posix":
                os.chmod(self._manifest_path, 0o600)
        except BaseException:
            if fd is not None:
                os.close(fd)
            if tmp_path is not None and tmp_path.exists():
                try:
                    tmp_path.unlink()
                except OSError:
                    pass
            raise

    def list_apps(self) -> list[MiniAppSpec]:
        with self._lock:
            return list(self._apps.values())

    def get_app(self, app_id: str) -> MiniAppSpec | None:
        with self._lock:
            return self._apps.get(app_id)

    def register_app(self, raw: Mapping[str, Any], *, overwrite: bool = True) -> MiniAppSpec:
        with self._lock:
            fd = self._acquire_file_lock()
            try:
                if self._manifest_path.is_file():
                    self._load_locked()
                now_ms = int(self._clock() * 1000)
                spec = validate_app_spec(
                    raw,
                    forbidden_ports=self._forbidden_ports,
                    default_created_at_ms=now_ms,
                )
                exists = spec.id in self._apps
                if exists and not overwrite:
                    raise MiniAppValidationError(f"mini-app {spec.id!r} already exists")
                if not exists and len(self._apps) >= MAX_REGISTERED_APPS:
                    raise MiniAppValidationError(
                        f"maximum number of registered mini-apps ({MAX_REGISTERED_APPS}) reached"
                    )
                self._apps[spec.id] = spec
                self._save_locked()
                return spec
            finally:
                self._release_file_lock(fd)

    def remove_app(self, app_id: str) -> bool:
        with self._lock:
            fd = self._acquire_file_lock()
            try:
                if self._manifest_path.is_file():
                    self._load_locked()
                if app_id not in self._apps:
                    return False
                del self._apps[app_id]
                self._save_locked()
                return True
            finally:
                self._release_file_lock(fd)

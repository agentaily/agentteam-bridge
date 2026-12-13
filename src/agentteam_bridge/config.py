"""Configuration store, error hierarchy, header guards, and LAN tokens for AgentTeam Bridge."""
from __future__ import annotations

import base64
from dataclasses import dataclass, field
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import tempfile
import threading
import time
from typing import Any, Callable, Mapping, Sequence
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from agentteam_e2ee.crypto import generate_x25519_keypair
from agentteam_e2ee.pairing import compute_node_pub_fp16

try:
    import fcntl
except ImportError:  # pragma: no cover - Windows fallback
    fcntl = None  # type: ignore[assignment]

DEFAULT_LAN_HOST: str = "0.0.0.0"
DEFAULT_LAN_PORT: int = 47890
DEFAULT_CONTROL_HOST: str = "127.0.0.1"
DEFAULT_CONTROL_PORT: int = 47891
DEFAULT_AGENT_DISPLAY_NAME: str = "My Agent"
LAN_TOKEN_PREFIX: str = "at_lan_v1."

SENSITIVE_SINGLE_HEADERS: frozenset[str] = frozenset(
    {
        "authorization",
        "x-agentteam-local-token",
        "x-agentteam-event-timestamp",
        "x-agentteam-event-signature",
        "x-akong-protocol-version",
        "x-agentteam-node-id",
        "x-agentteam-device-id",
        "content-length",
        "host",
        "range",
    }
)

_BIDI_CONTROL_CODEPOINTS: frozenset[int] = frozenset(
    list(range(0x202A, 0x202F)) + list(range(0x2066, 0x206A))
)
_REDACTED_PLACEHOLDER: str = "***REDACTED***"
_SENSITIVE_KEY_TOKENS: tuple[str, ...] = (
    "token",
    "secret",
    "password",
    "passwd",
    "apikey",
    "api_key",
    "private_key",
    "priv_key",
    "authorization",
    "credential",
)


def _is_sensitive_key(key: str) -> bool:
    low = str(key or "").lower()
    return any(tok in low for tok in _SENSITIVE_KEY_TOKENS)


def redact_config_value(obj: Any) -> Any:
    """Recursively redact secret-looking string values in config mappings/lists."""
    if isinstance(obj, Mapping):
        out: dict[str, Any] = {}
        for k, v in obj.items():
            ks = str(k)
            if isinstance(v, str) and v and _is_sensitive_key(ks):
                out[ks] = _REDACTED_PLACEHOLDER
            else:
                out[ks] = redact_config_value(v)
        return out
    if isinstance(obj, list):
        return [redact_config_value(it) for it in obj]
    if isinstance(obj, tuple):
        return [redact_config_value(it) for it in obj]
    return obj


def redact_url_for_display(raw_url: str) -> str:
    """Strip userinfo and sensitive query params from a URL for 0-Secret display."""
    text = str(raw_url or "").strip()
    if not text:
        return ""
    try:
        sp = urlsplit(text)
    except ValueError:
        return _REDACTED_PLACEHOLDER
    host = sp.hostname or ""
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    try:
        port_part = f":{sp.port}" if sp.port is not None else ""
    except ValueError:
        port_part = ""
    netloc = f"{host}{port_part}" if host else ""
    safe_qs = [(k, v) for k, v in parse_qsl(sp.query, keep_blank_values=True) if not _is_sensitive_key(k)]
    return urlunsplit((sp.scheme, netloc, sp.path, urlencode(safe_qs), ""))


class CompanionError(Exception):
    """Base structured fail-closed error for Companion surfaces."""

    default_code: str = "internal_error"
    default_status: int = 500
    default_retryable: bool = False

    def __init__(
        self,
        public_message: str = "Request failed",
        *,
        code: str | None = None,
        http_status: int | None = None,
        retryable: bool | None = None,
    ) -> None:
        super().__init__(public_message)
        self.code = code or self.default_code
        self.http_status = int(self.default_status if http_status is None else http_status)
        self.retryable = bool(self.default_retryable if retryable is None else retryable)
        self.public_message = str(public_message)

    def to_error_body(self) -> dict[str, Any]:
        return {
            "ok": False,
            "error": {
                "code": self.code,
                "message": self.public_message,
                "retryable": self.retryable,
            },
        }


class CompanionValidationError(CompanionError):
    default_code = "invalid_request"
    default_status = 400


class CompanionAuthError(CompanionError):
    default_code = "unauthorized"
    default_status = 401


class CompanionForbiddenError(CompanionError):
    default_code = "forbidden"
    default_status = 403


class CompanionNotFoundError(CompanionError):
    default_code = "not_found"
    default_status = 404


class CompanionConflictError(CompanionError):
    default_code = "cas_conflict"
    default_status = 409


class CompanionGoneError(CompanionError):
    default_code = "pair_code_expired"
    default_status = 410


class CompanionPayloadTooLargeError(CompanionError):
    default_code = "payload_too_large"
    default_status = 413


class CompanionUnavailableError(CompanionError):
    default_code = "service_unavailable"
    default_status = 503
    default_retryable = True


def validate_agent_display_name(raw: Any) -> str:
    """Validate display name: trimmed 1..32 Unicode chars, zero control/bidi chars."""
    if not isinstance(raw, str):
        raise CompanionValidationError(
            "agentDisplayName must be a string",
            code="invalid_agent_display_name",
        )
    cleaned = raw.strip()
    if not (1 <= len(cleaned) <= 32):
        raise CompanionValidationError(
            "agentDisplayName must be 1..32 characters",
            code="invalid_agent_display_name",
        )
    for ch in cleaned:
        cp = ord(ch)
        if cp < 0x20 or cp == 0x7F or cp in _BIDI_CONTROL_CODEPOINTS:
            raise CompanionValidationError(
                "agentDisplayName contains forbidden control characters",
                code="invalid_agent_display_name",
            )
    return cleaned


def _iter_header_pairs(headers: Any) -> list[tuple[str, str]]:
    if headers is None:
        return []
    if hasattr(headers, "raw_items") and callable(headers.raw_items):
        return [(str(k), str(v)) for k, v in headers.raw_items()]
    if hasattr(headers, "items") and callable(headers.items):
        if isinstance(headers, Mapping):
            # Preserve repeated headers if HTTPMessage/Message supports get_all
            if hasattr(headers, "get_all") and callable(headers.get_all):
                out: list[tuple[str, str]] = []
                seen: set[str] = set()
                for k in headers.keys():
                    kl = str(k).lower()
                    if kl in seen:
                        continue
                    seen.add(kl)
                    vals = headers.get_all(k) or []
                    for v in vals:
                        out.append((str(k), str(v)))
                return out
            return [(str(k), str(v)) for k, v in headers.items()]
        return [(str(k), str(v)) for k, v in headers.items()]
    if isinstance(headers, Sequence):
        return [(str(k), str(v)) for k, v in headers]
    return []


def check_duplicate_sensitive_headers(headers: Any) -> None:
    """Reject any duplicate occurrence of security-sensitive single headers (400)."""
    counts: dict[str, int] = {}
    for k, _ in _iter_header_pairs(headers):
        kl = k.strip().lower()
        if kl in SENSITIVE_SINGLE_HEADERS:
            counts[kl] = counts.get(kl, 0) + 1
            if counts[kl] > 1:
                raise CompanionValidationError(
                    f"Duplicate sensitive header: {kl}",
                    code="duplicate_header",
                )


def get_single_header(headers: Any, name: str) -> str | None:
    """Return single header value (case-insensitive); raise duplicate_header on repeats."""
    target = name.strip().lower()
    matches: list[str] = []
    for k, v in _iter_header_pairs(headers):
        if k.strip().lower() == target:
            matches.append(v)
    if len(matches) > 1:
        raise CompanionValidationError(
            f"Duplicate header: {target}",
            code="duplicate_header",
        )
    return matches[0] if matches else None


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(raw: str) -> bytes:
    pad = "=" * ((4 - (len(raw) % 4)) % 4)
    return base64.urlsafe_b64decode((raw + pad).encode("ascii"))


def mint_lan_token(
    *,
    secret_hex: str,
    node_id: str,
    device_id: str,
    clock: Callable[[], float] = time.time,
) -> str:
    """Mint signed LAN access token: at_lan_v1.<b64url(payload)>.<hmac_sha256_hex>."""
    key = bytes.fromhex(secret_hex)
    payload = {
        "v": 1,
        "nodeId": str(node_id),
        "deviceId": str(device_id),
        "iat": int(clock()),
        "jti": secrets.token_hex(8),
    }
    payload_b64 = _b64url_encode(
        json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    )
    sig = hmac.new(key, payload_b64.encode("ascii"), hashlib.sha256).hexdigest()
    return f"{LAN_TOKEN_PREFIX}{payload_b64}.{sig}"


def verify_lan_token(
    token: str,
    *,
    secret_hex: str,
    expected_node_id: str,
) -> dict[str, Any]:
    """Verify LAN access token using constant-time HMAC comparison."""
    if not isinstance(token, str) or not token.startswith(LAN_TOKEN_PREFIX):
        raise CompanionAuthError("Invalid LAN token format", code="unauthorized")
    rest = token[len(LAN_TOKEN_PREFIX) :]
    parts = rest.split(".")
    if len(parts) != 2 or not parts[0] or not parts[1]:
        raise CompanionAuthError("Malformed LAN token", code="unauthorized")
    payload_b64, presented_sig = parts
    try:
        key = bytes.fromhex(secret_hex)
    except ValueError as exc:
        raise CompanionAuthError("Invalid server token secret", code="unauthorized") from exc
    expected_sig = hmac.new(key, payload_b64.encode("ascii"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(presented_sig, expected_sig):
        raise CompanionAuthError("LAN token signature mismatch", code="unauthorized")
    try:
        payload = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
    except Exception as exc:
        raise CompanionAuthError("LAN token payload invalid", code="unauthorized") from exc
    if not isinstance(payload, dict) or payload.get("v") != 1:
        raise CompanionAuthError("LAN token version invalid", code="unauthorized")
    if payload.get("nodeId") != expected_node_id or not str(payload.get("deviceId") or "").strip():
        raise CompanionAuthError("LAN token scope mismatch", code="unauthorized")
    return payload


def ensure_dir_0700(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    if os.name == "posix":
        os.chmod(path, 0o700)


def atomic_write_text_0600(path: Path, text: str) -> None:
    """Atomically write UTF-8 text with POSIX 0600 permissions and optional flock."""
    ensure_dir_0700(path.parent)
    lock_path = path.parent / f".{path.name}.lock"
    lock_fd = None
    try:
        if fcntl is not None:
            lock_fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o600)
            fcntl.flock(lock_fd, fcntl.LOCK_EX)
        fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
        tmp_path = Path(tmp_name)
        try:
            if os.name == "posix":
                os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(text)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp_path, path)
            if os.name == "posix":
                os.chmod(path, 0o600)
        except Exception:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
            raise
    finally:
        if lock_fd is not None:
            try:
                if fcntl is not None:
                    fcntl.flock(lock_fd, fcntl.LOCK_UN)
            finally:
                os.close(lock_fd)


@dataclass
class CompanionConfig:
    schema_version: int = 1
    node_id: str = ""
    agent_display_name: str = DEFAULT_AGENT_DISPLAY_NAME
    lan_host: str = DEFAULT_LAN_HOST
    lan_port: int = DEFAULT_LAN_PORT
    control_host: str = DEFAULT_CONTROL_HOST
    control_port: int = DEFAULT_CONTROL_PORT
    adapter: str = "cli_exec"
    adapter_config: dict[str, Any] = field(default_factory=dict)
    node_x25519_priv_b64: str = ""
    node_x25519_pub_b64: str = ""
    lan_token_secret_hex: str = ""
    relay_url: str = ""
    relay_token: str = ""
    bonjour_enabled: bool = True
    events: dict[str, Any] = field(default_factory=lambda: {"lanIngestEnabled": False})
    mcp: dict[str, Any] = field(default_factory=lambda: {"enabled": False})

    @property
    def mcp_enabled(self) -> bool:
        return bool((self.mcp or {}).get("enabled", False))

    @property
    def lan_event_ingest_enabled(self) -> bool:
        return bool((self.events or {}).get("lanIngestEnabled", False))

    @property
    def lan_event_rate_limit_per_min(self) -> int:
        try:
            return max(1, int((self.events or {}).get("rateLimitPerMin", 60)))
        except (TypeError, ValueError):
            return 60

    def node_pub_fp16(self) -> str:
        raw = base64.b64decode(self.node_x25519_pub_b64.encode("ascii"), validate=True)
        return compute_node_pub_fp16(raw)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schemaVersion": int(self.schema_version),
            "nodeId": self.node_id,
            "agentDisplayName": self.agent_display_name,
            "lanHost": self.lan_host,
            "lanPort": int(self.lan_port),
            "controlHost": self.control_host,
            "controlPort": int(self.control_port),
            "adapter": self.adapter,
            "adapterConfig": dict(self.adapter_config),
            "nodeX25519PrivB64": self.node_x25519_priv_b64,
            "nodeX25519PubB64": self.node_x25519_pub_b64,
            "lanTokenSecretHex": self.lan_token_secret_hex,
            "relayUrl": self.relay_url,
            "relayToken": self.relay_token,
            "bonjourEnabled": bool(self.bonjour_enabled),
            "events": dict(self.events or {"lanIngestEnabled": False}),
            "mcp": {"enabled": self.mcp_enabled},
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> CompanionConfig:
        raw_events = data.get("events")
        events_dict = dict(raw_events) if isinstance(raw_events, Mapping) else {"lanIngestEnabled": False}
        raw_mcp = data.get("mcp")
        mcp_dict = {"enabled": bool(raw_mcp.get("enabled", False))} if isinstance(raw_mcp, Mapping) else {"enabled": False}
        return cls(
            schema_version=int(data.get("schemaVersion", 1)),
            node_id=str(data.get("nodeId") or ""),
            agent_display_name=validate_agent_display_name(
                data.get("agentDisplayName", DEFAULT_AGENT_DISPLAY_NAME)
            ),
            lan_host=str(data.get("lanHost") or DEFAULT_LAN_HOST),
            lan_port=int(data.get("lanPort", DEFAULT_LAN_PORT)),
            control_host=str(data.get("controlHost") or DEFAULT_CONTROL_HOST),
            control_port=int(data.get("controlPort", DEFAULT_CONTROL_PORT)),
            adapter=str(data.get("adapter") or "cli_exec"),
            adapter_config=dict(data.get("adapterConfig") or {}),
            node_x25519_priv_b64=str(data.get("nodeX25519PrivB64") or ""),
            node_x25519_pub_b64=str(data.get("nodeX25519PubB64") or ""),
            lan_token_secret_hex=str(data.get("lanTokenSecretHex") or ""),
            relay_url=str(data.get("relayUrl") or ""),
            relay_token=str(data.get("relayToken") or ""),
            bonjour_enabled=bool(data.get("bonjourEnabled", True)),
            events=events_dict,
            mcp=mcp_dict,
        )


def redact_config_for_display(cfg: CompanionConfig) -> dict[str, Any]:
    """Build a 0-PII / 0-Secret display dictionary from CompanionConfig."""
    from . import __version__

    return {
        "ok": True,
        "version": __version__,
        "nodeId": cfg.node_id,
        "agentDisplayName": cfg.agent_display_name,
        "adapter": cfg.adapter,
        "adapterConfig": redact_config_value(dict(cfg.adapter_config or {})),
        "lanHost": cfg.lan_host,
        "lanPort": int(cfg.lan_port),
        "controlHost": cfg.control_host,
        "controlPort": int(cfg.control_port),
        "relayUrl": redact_url_for_display(cfg.relay_url),
        "relayTokenConfigured": bool(str(cfg.relay_token or "").strip()),
        "bonjourEnabled": bool(cfg.bonjour_enabled),
        "events": redact_config_value(dict(cfg.events or {"lanIngestEnabled": False})),
        "mcp": {"enabled": cfg.mcp_enabled},
    }


class ConfigStore:
    """Atomic 0600 configuration and local control token manager."""

    def __init__(
        self,
        data_dir: str | Path | None = None,
        *,
        clock: Callable[[], float] = time.time,
        keypair_generator: Callable[[], tuple[bytes, bytes]] | None = None,
        control_port_override: int | None = None,
    ) -> None:
        if data_dir is not None:
            resolved = Path(data_dir).expanduser()
        else:
            env_home = os.environ.get("AGENTTEAM_HOME", "").strip()
            resolved = Path(env_home).expanduser() if env_home else (Path.home() / ".agentteam")
        self.data_dir = resolved
        self.config_path = self.data_dir / "config.json"
        self.local_token_path = self.data_dir / "local-agent.token"
        self.event_ingest_token_path = self.data_dir / "event-ingest.token"
        self.control_port_override: int | None = control_port_override
        self._clock = clock
        self._keypair_generator = keypair_generator
        self._lock = threading.RLock()

    def resolve_control_port(
        self,
        cfg: CompanionConfig | None = None,
        *,
        allow_zero: bool = False,
    ) -> int:
        """Resolve effective control port with precedence: override > env > config > default."""
        min_port = 0 if allow_zero else 1
        if self.control_port_override is not None:
            port = int(self.control_port_override)
        else:
            raw_env = os.environ.get("AGENTTEAM_CONTROL_PORT", "").strip()
            if raw_env:
                try:
                    port = int(raw_env)
                except ValueError as exc:
                    raise ValueError("Invalid AGENTTEAM_CONTROL_PORT") from exc
            elif cfg is not None:
                port = int(cfg.control_port)
            else:
                port = DEFAULT_CONTROL_PORT
        if not (min_port <= port <= 65535):
            raise ValueError(f"Control port must be between {min_port} and 65535")
        return port

    def _generate_keypair(self) -> tuple[bytes, bytes]:
        if self._keypair_generator is not None:
            return self._keypair_generator()
        return generate_x25519_keypair()

    def load_or_init(
        self,
        *,
        agent_display_name: str | None = None,
        adapter: str | None = None,
        adapter_config: Mapping[str, Any] | None = None,
    ) -> CompanionConfig:
        with self._lock:
            ensure_dir_0700(self.data_dir)
            if self.config_path.is_file():
                cfg = self.load()
                changed = False
                if agent_display_name is not None:
                    cfg.agent_display_name = validate_agent_display_name(agent_display_name)
                    changed = True
                if adapter is not None:
                    cfg.adapter = str(adapter)
                    changed = True
                if adapter_config is not None:
                    cfg.adapter_config = dict(adapter_config)
                    changed = True
                if changed:
                    self.save(cfg)
                self.load_or_create_local_token()
                return cfg

            display_name = validate_agent_display_name(
                DEFAULT_AGENT_DISPLAY_NAME if agent_display_name is None else agent_display_name
            )
            priv_raw, pub_raw = self._generate_keypair()
            compute_node_pub_fp16(pub_raw)
            cfg = CompanionConfig(
                schema_version=1,
                node_id=f"node_{secrets.token_hex(8)}",
                agent_display_name=display_name,
                lan_host=DEFAULT_LAN_HOST,
                lan_port=DEFAULT_LAN_PORT,
                control_host=DEFAULT_CONTROL_HOST,
                control_port=DEFAULT_CONTROL_PORT,
                adapter=str(adapter or "cli_exec"),
                adapter_config=dict(adapter_config or {}),
                node_x25519_priv_b64=base64.b64encode(priv_raw).decode("ascii"),
                node_x25519_pub_b64=base64.b64encode(pub_raw).decode("ascii"),
                lan_token_secret_hex=secrets.token_hex(32),
            )
            self.save(cfg)
            self.load_or_create_local_token()
            return cfg

    def load(self) -> CompanionConfig:
        with self._lock:
            if not self.config_path.is_file():
                raise CompanionNotFoundError("AgentTeam Bridge config not initialized", code="not_found")
            raw = json.loads(self.config_path.read_text(encoding="utf-8"))
            if not isinstance(raw, Mapping):
                raise CompanionValidationError("Corrupted config.json")
            return CompanionConfig.from_dict(raw)

    def save(self, cfg: CompanionConfig) -> CompanionConfig:
        with self._lock:
            validate_agent_display_name(cfg.agent_display_name)
            serialized = json.dumps(cfg.to_dict(), ensure_ascii=False, indent=2) + "\n"
            atomic_write_text_0600(self.config_path, serialized)
            return cfg

    def update_config(
        self,
        *,
        agent_display_name: str | None = None,
        relay_url: str | None = None,
        relay_token: str | None = None,
        adapter: str | None = None,
        adapter_config: Mapping[str, Any] | None = None,
        mcp_enabled: bool | None = None,
    ) -> CompanionConfig:
        with self._lock:
            cfg = self.load()
            if agent_display_name is not None:
                cfg.agent_display_name = validate_agent_display_name(agent_display_name)
            if relay_url is not None:
                cfg.relay_url = str(relay_url).strip()
            if relay_token is not None:
                cfg.relay_token = str(relay_token).strip()
            if adapter is not None:
                cfg.adapter = str(adapter).strip()
            if adapter_config is not None:
                cfg.adapter_config = dict(adapter_config)
            if mcp_enabled is not None:
                cfg.mcp = {"enabled": bool(mcp_enabled)}
            return self.save(cfg)

    def load_or_create_local_token(self) -> str:
        with self._lock:
            ensure_dir_0700(self.data_dir)
            if self.local_token_path.is_file():
                tok = self.local_token_path.read_text(encoding="utf-8").strip()
                if tok:
                    if os.name == "posix":
                        os.chmod(self.local_token_path, 0o600)
                    return tok
            tok = f"at_loc_v1.{secrets.token_hex(24)}"
            atomic_write_text_0600(self.local_token_path, tok + "\n")
            return tok

    def verify_local_token(self, presented: str | None) -> bool:
        if not presented or not isinstance(presented, str):
            return False
        expected = self.load_or_create_local_token()
        return hmac.compare_digest(presented.strip(), expected)

    def load_or_create_event_ingest_token(self) -> str:
        with self._lock:
            ensure_dir_0700(self.data_dir)
            if self.event_ingest_token_path.is_file():
                tok = self.event_ingest_token_path.read_text(encoding="utf-8").strip()
                if tok:
                    if os.name == "posix":
                        os.chmod(self.event_ingest_token_path, 0o600)
                    return tok
            tok = f"at_evt_v1.{secrets.token_hex(24)}"
            atomic_write_text_0600(self.event_ingest_token_path, tok + "\n")
            return tok

    def verify_event_ingest_token(self, presented: str | None) -> bool:
        if not presented or not isinstance(presented, str):
            return False
        expected = self.load_or_create_event_ingest_token()
        return hmac.compare_digest(presented.strip(), expected)

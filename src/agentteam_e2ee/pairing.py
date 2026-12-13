"""Pairing primitives, URI codec, fingerprint verification, and single-use ticket manager."""
from __future__ import annotations

from collections import OrderedDict
from dataclasses import dataclass, replace
import hmac
import re
import secrets
import threading
import time
from typing import Callable
from urllib.parse import parse_qs, quote, unquote, urlsplit

from .crypto import E2EEError, compute_pub_fp16, decode_key_b64

PAIR_URI_SCHEME: str = "agentteam"
PAIR_URI_HOST: str = "pair"
PAIR_URI_VERSION: str = "1"
DEFAULT_PAIR_TTL_SEC: int = 180
SHORT_CODE_ALPHABET: str = "23456789ABCDEFGHJKMNPQRSTUVWXYZ"

_SHORT_CODE_CHARS: frozenset[str] = frozenset(SHORT_CODE_ALPHABET)
_HEX_32_RE = re.compile(r"^[0-9a-fA-F]{32}$")
_HEX_16_RE = re.compile(r"^[0-9a-fA-F]{16}$")
_PORT_RE = re.compile(r"^[0-9]{1,5}$")
_WS_OR_HYPHEN_RE = re.compile(r"[\s-]+")
_CONV_SEGMENT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._@-]{0,127}$")
DEFAULT_CONVERSATION_ID: str = "dm:default"


class PairingError(E2EEError):
    """Base error for AgentTeam pairing protocol operations."""

    def __init__(self, message: str, *, code: str = "pairing_error", http_status: int = 400) -> None:
        super().__init__(message, code=code, http_status=http_status)


class InvalidPairUriError(PairingError):
    """Raised when a pairing URI or its parameters fail strict validation."""

    def __init__(self, message: str = "Invalid pairing URI") -> None:
        super().__init__(message, code="invalid_request", http_status=400)


class InvalidPairCodeError(PairingError):
    """Raised when a pairing code or short code is malformed or unknown."""

    def __init__(self, message: str = "Invalid pair code") -> None:
        super().__init__(message, code="invalid_pair_code", http_status=401)


class PairingFingerprintMismatchError(PairingError):
    """Raised when a node public key does not match the expected SHA-256 fingerprint."""

    def __init__(self, message: str = "Node public key fingerprint mismatch") -> None:
        super().__init__(message, code="invalid_public_key", http_status=401)


class PairCodeExpiredError(PairingError):
    """Raised when a pairing code has exceeded its TTL."""

    def __init__(self, message: str = "Pair code expired") -> None:
        super().__init__(message, code="pair_code_expired", http_status=410)


class PairCodeConsumedError(PairingError):
    """Raised when a single-use pairing code is replayed after redemption."""

    def __init__(self, message: str = "Pair code already consumed") -> None:
        super().__init__(message, code="pair_code_consumed", http_status=410)


@dataclass(frozen=True)
class PairTicket:
    pair_code: str
    short_code: str
    created_at_ms: int
    expires_at_ms: int
    consumed: bool = False
    conversation_id: str = DEFAULT_CONVERSATION_ID


@dataclass(frozen=True)
class ParsedPairUri:
    version: str
    host: str
    port: int
    pair_code: str
    fp16: str
    host_label: str


def compute_node_pub_fp16(node_pub_raw: bytes) -> str:
    """Compute the 16-char lowercase hex SHA-256 fingerprint of a 32-byte non-zero X25519 key."""
    return compute_pub_fp16(node_pub_raw)


def verify_node_pub_fingerprint(node_pub_b64: str, expected_fp16: str) -> bytes:
    """Decode node_pub_b64 and verify its SHA-256 fp16 in constant time."""
    if not isinstance(expected_fp16, str):
        raise PairingFingerprintMismatchError("Expected fp16 must be a string")
    expected_norm = expected_fp16.strip().lower()
    if not _HEX_16_RE.fullmatch(expected_norm):
        raise PairingFingerprintMismatchError("Expected fp16 must be 16 hex characters")
    raw = decode_key_b64(node_pub_b64)
    actual_fp16 = compute_node_pub_fp16(raw)
    if not hmac.compare_digest(actual_fp16, expected_norm):
        raise PairingFingerprintMismatchError("Node public key fingerprint mismatch")
    return raw


def normalize_short_code(raw: str) -> str:
    """Strip whitespace/hyphens, uppercase, and validate 8 chars from SHORT_CODE_ALPHABET."""
    if not isinstance(raw, str):
        raise InvalidPairCodeError("Short code must be a string")
    cleaned = _WS_OR_HYPHEN_RE.sub("", raw).upper()
    if len(cleaned) != 8 or any(ch not in _SHORT_CODE_CHARS for ch in cleaned):
        raise InvalidPairCodeError("Invalid short pair code")
    return cleaned


def _validate_host(host: str) -> str:
    if not isinstance(host, str):
        raise InvalidPairUriError("Host must be a string")
    cleaned = host.strip()
    if not (1 <= len(cleaned) <= 253):
        raise InvalidPairUriError("Host length must be 1..253")
    if any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in cleaned):
        raise InvalidPairUriError("Host contains whitespace or control characters")
    return cleaned


def _validate_port(port: int) -> int:
    if not isinstance(port, int) or isinstance(port, bool) or not (1 <= port <= 65535):
        raise InvalidPairUriError("Port must be an integer in 1..65535")
    return port


def _validate_pair_code_hex(pair_code: str) -> str:
    if not isinstance(pair_code, str) or not _HEX_32_RE.fullmatch(pair_code.strip()):
        raise InvalidPairUriError("pair_code must be 32 hex characters")
    return pair_code.strip().lower()


def _validate_fp16_hex(fp16: str) -> str:
    if not isinstance(fp16, str) or not _HEX_16_RE.fullmatch(fp16.strip()):
        raise InvalidPairUriError("fp16 must be 16 hex characters")
    return fp16.strip().lower()


def _validate_host_label(host_label: str) -> str:
    if not isinstance(host_label, str):
        raise InvalidPairUriError("host_label must be a string")
    cleaned = host_label.strip()
    if len(cleaned) > 128:
        raise InvalidPairUriError("host_label exceeds 128 characters")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in cleaned):
        raise InvalidPairUriError("host_label contains control characters")
    return cleaned


def _validate_dm_conversation_id(conversation_id: str) -> str:
    if not isinstance(conversation_id, str) or not conversation_id or len(conversation_id) > 128 or conversation_id != conversation_id.strip():
        raise PairingError("Invalid conversation_id", code="invalid_conversation_id", http_status=400)
    parts = conversation_id.split(":")
    if len(parts) != 2 or parts[0] != "dm" or not parts[1]:
        raise PairingError("Only dm:* conversation_id is permitted", code="invalid_conversation_id", http_status=400)
    seg = parts[1]
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F or ch.isspace() for ch in seg) or not _CONV_SEGMENT_RE.fullmatch(seg):
        raise PairingError("Invalid dm conversation_id segment", code="invalid_conversation_id", http_status=400)
    dec = seg
    for _ in range(3):
        nxt = unquote(dec)
        if nxt == dec:
            break
        dec = nxt
    if any(("\x00" in c or ".." in c or "/" in c or "\\" in c or ":" in c or "vault" in c.lower()) for c in (seg, dec)):
        raise PairingError("Forbidden token in conversation_id", code="invalid_conversation_id", http_status=400)
    return conversation_id


def validate_pair_envelope_params(
    *, host: str, port: int, node_pub_raw: bytes, host_label: str = ""
) -> tuple[str, int, str, str]:
    """Validate pairing host, port, node public key, and label without issuing a ticket."""
    return _validate_host(host), _validate_port(port), compute_node_pub_fp16(node_pub_raw), _validate_host_label(host_label)


def encode_pair_uri(
    *,
    host: str,
    port: int,
    pair_code: str,
    fp16: str,
    host_label: str = "",
) -> str:
    """Validate pairing parameters and build agentteam://pair?v=1&h=...&p=...&c=...&fp=...&n=..."""
    h = _validate_host(host)
    p = _validate_port(port)
    c = _validate_pair_code_hex(pair_code)
    fp = _validate_fp16_hex(fp16)
    label = _validate_host_label(host_label)
    return (
        f"{PAIR_URI_SCHEME}://{PAIR_URI_HOST}"
        f"?v={PAIR_URI_VERSION}"
        f"&h={quote(h, safe='')}"
        f"&p={p}"
        f"&c={c}"
        f"&fp={fp}"
        f"&n={quote(label, safe='')}"
    )


def decode_pair_uri(uri: str) -> ParsedPairUri:
    """Strictly parse and validate an agentteam://pair URI."""
    if not isinstance(uri, str) or not uri.strip():
        raise InvalidPairUriError("Pairing URI must be a non-empty string")
    parsed = urlsplit(uri.strip())
    if parsed.scheme != PAIR_URI_SCHEME:
        raise InvalidPairUriError(f"Unsupported pairing URI scheme: {parsed.scheme!r}")
    if parsed.netloc != PAIR_URI_HOST:
        raise InvalidPairUriError(f"Unsupported pairing URI host: {parsed.netloc!r}")
    if parsed.path not in ("", "/"):
        raise InvalidPairUriError("Unexpected path in pairing URI")
    if parsed.fragment:
        raise InvalidPairUriError("Unexpected fragment in pairing URI")

    params = parse_qs(parsed.query, keep_blank_values=True, strict_parsing=False)

    def _single(name: str, *, required: bool = True) -> str:
        values = params.get(name)
        if not values:
            if required:
                raise InvalidPairUriError(f"Missing required parameter: {name}")
            return ""
        if len(values) != 1:
            raise InvalidPairUriError(f"Duplicate parameter: {name}")
        return values[0]

    version = _single("v")
    if version != PAIR_URI_VERSION:
        raise InvalidPairUriError(f"Unsupported pairing URI version: {version!r}")

    host = _validate_host(_single("h"))
    port_raw = _single("p").strip()
    if not _PORT_RE.fullmatch(port_raw):
        raise InvalidPairUriError("Invalid port in pairing URI")
    port = _validate_port(int(port_raw))
    pair_code = _validate_pair_code_hex(_single("c"))
    fp16 = _validate_fp16_hex(_single("fp"))
    host_label = _validate_host_label(_single("n", required=False))

    return ParsedPairUri(
        version=version,
        host=host,
        port=port,
        pair_code=pair_code,
        fp16=fp16,
        host_label=host_label,
    )


class PairingManager:
    """Thread-safe single-use pairing ticket manager with TTL and constant-time matching."""

    def __init__(
        self,
        *,
        clock: Callable[[], float] = time.time,
        default_ttl_sec: int = DEFAULT_PAIR_TTL_SEC,
        max_history: int = 1024,
    ) -> None:
        self._clock = clock
        self._default_ttl_sec = max(1, int(default_ttl_sec))
        self._max_history = max(16, int(max_history))
        self._lock = threading.Lock()
        self._tickets: OrderedDict[str, PairTicket] = OrderedDict()

    @staticmethod
    def _make_short_code() -> str:
        chars = "".join(secrets.choice(SHORT_CODE_ALPHABET) for _ in range(8))
        return f"{chars[:4]}-{chars[4:]}"

    def create_pair_code(self, *, ttl_sec: int | None = None, conversation_id: str = DEFAULT_CONVERSATION_ID) -> PairTicket:
        """Issue a fresh single-use PairTicket bounded by TTL and bound to a dm:* conversation."""
        valid_cid = _validate_dm_conversation_id(conversation_id)
        ttl = self._default_ttl_sec if ttl_sec is None else max(1, min(600, int(ttl_sec)))
        now_ms = int(self._clock() * 1000)
        ticket = PairTicket(
            pair_code=secrets.token_hex(16),
            short_code=self._make_short_code(),
            created_at_ms=now_ms,
            expires_at_ms=now_ms + ttl * 1000,
            consumed=False,
            conversation_id=valid_cid,
        )
        with self._lock:
            self._tickets[ticket.pair_code] = ticket
            while len(self._tickets) > self._max_history:
                self._tickets.popitem(last=False)
        return ticket

    def redeem(self, raw_code: str) -> PairTicket:
        """Atomically redeem a ticket by full hex pair_code or normalized short_code."""
        if not isinstance(raw_code, str) or not raw_code.strip():
            raise InvalidPairCodeError("Invalid pair code")
        cand_full = raw_code.strip().lower()
        cand_short = _WS_OR_HYPHEN_RE.sub("", raw_code).upper()
        now_ms = int(self._clock() * 1000)

        with self._lock:
            matched: PairTicket | None = None
            for ticket in self._tickets.values():
                t_short = ticket.short_code.replace("-", "").upper()
                hit_full = hmac.compare_digest(cand_full, ticket.pair_code)
                hit_short = hmac.compare_digest(cand_short, t_short)
                if hit_full or hit_short:
                    matched = ticket
            if matched is None:
                raise InvalidPairCodeError("Invalid pair code")
            if matched.consumed:
                raise PairCodeConsumedError("Pair code already consumed")
            if now_ms > matched.expires_at_ms:
                raise PairCodeExpiredError("Pair code expired")
            redeemed = replace(matched, consumed=True)
            self._tickets[matched.pair_code] = redeemed
            return redeemed

    def revoke_pending(self) -> int:
        """Atomically invalidate all unconsumed pairing tickets; return count revoked."""
        revoked = 0
        with self._lock:
            for code, ticket in list(self._tickets.items()):
                if not ticket.consumed:
                    self._tickets[code] = replace(ticket, consumed=True)
                    revoked += 1
        return revoked

    def build_pair_envelope(
        self, *, host: str, port: int, node_pub_raw: bytes, host_label: str = "",
        ttl_sec: int | None = None, conversation_id: str = DEFAULT_CONVERSATION_ID,
    ) -> tuple[PairTicket, str, str]:
        """Validate host/key parameters, issue a ticket, and return (ticket, fp16, pair_uri)."""
        valid_cid = _validate_dm_conversation_id(conversation_id)
        valid_host, valid_port, fp16, valid_label = validate_pair_envelope_params(
            host=host, port=port, node_pub_raw=node_pub_raw, host_label=host_label
        )
        ticket = self.create_pair_code(ttl_sec=ttl_sec, conversation_id=valid_cid)
        pair_uri = encode_pair_uri(
            host=valid_host,
            port=valid_port,
            pair_code=ticket.pair_code,
            fp16=fp16,
            host_label=valid_label,
        )
        return ticket, fp16, pair_uri


__all__ = [
    "DEFAULT_PAIR_TTL_SEC",
    "InvalidPairCodeError",
    "InvalidPairUriError",
    "PAIR_URI_HOST",
    "PAIR_URI_SCHEME",
    "PAIR_URI_VERSION",
    "PairCodeConsumedError",
    "PairCodeExpiredError",
    "PairTicket",
    "PairingError",
    "PairingFingerprintMismatchError",
    "PairingManager",
    "ParsedPairUri",
    "SHORT_CODE_ALPHABET",
    "compute_node_pub_fp16",
    "decode_pair_uri",
    "encode_pair_uri",
    "normalize_short_code",
    "validate_pair_envelope_params",
    "verify_node_pub_fingerprint",
]

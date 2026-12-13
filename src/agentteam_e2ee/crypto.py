"""Byte-level E2EE cryptography for AgentTeam v1 (X25519 + HKDF-SHA256 + AES-256-GCM).

Supports two byte-identical backends with strict fail-closed semantics:
  1. "cryptography" (preferred when installed)
  2. "openssl_ctypes" (pure stdlib ctypes binding to OpenSSL 3/4 libcrypto)

If neither backend is available (or backend="none"), all cryptographic operations
fail closed with E2EEBackendUnavailableError (HTTP 503, code="e2ee_backend_unavailable").
"""
from __future__ import annotations

import base64
import ctypes
import ctypes.util
from dataclasses import dataclass
from enum import IntEnum
import hashlib
import hmac
import os
import struct
import sys
import threading
from typing import Any, Literal

PROTOCOL_VERSION = 0x01
HEADER_LEN = 16
NONCE_LEN = 12
TAG_LEN = 16
DIR_C2P = 1
DIR_P2C = 2
MAX_FRAME_PLAINTEXT_BYTES = 1024 * 1024

_MIN_PAYLOAD_LEN = NONCE_LEN + TAG_LEN
_MAX_PAYLOAD_LEN = NONCE_LEN + MAX_FRAME_PLAINTEXT_BYTES + TAG_LEN
_HEADER_STRUCT = struct.Struct(">BBIIIH")
_NONCE_STRUCT = struct.Struct(">IQ")
_ALL_ZERO_32 = b"\x00" * 32

_EVP_PKEY_X25519 = 1034
_EVP_CTRL_GCM_SET_IVLEN = 0x9
_EVP_CTRL_GCM_GET_TAG = 0x10
_EVP_CTRL_GCM_SET_TAG = 0x11

_OPENSSL_PROTOS: tuple[tuple[str, tuple[Any, ...], Any], ...] = (
    ("EVP_PKEY_new_raw_private_key", (ctypes.c_int, ctypes.c_void_p, ctypes.c_char_p, ctypes.c_size_t), ctypes.c_void_p),
    ("EVP_PKEY_new_raw_public_key", (ctypes.c_int, ctypes.c_void_p, ctypes.c_char_p, ctypes.c_size_t), ctypes.c_void_p),
    ("EVP_PKEY_get_raw_public_key", (ctypes.c_void_p, ctypes.c_char_p, ctypes.POINTER(ctypes.c_size_t)), ctypes.c_int),
    ("EVP_PKEY_free", (ctypes.c_void_p,), None),
    ("EVP_PKEY_CTX_new", (ctypes.c_void_p, ctypes.c_void_p), ctypes.c_void_p),
    ("EVP_PKEY_CTX_free", (ctypes.c_void_p,), None),
    ("EVP_PKEY_derive_init", (ctypes.c_void_p,), ctypes.c_int),
    ("EVP_PKEY_derive_set_peer", (ctypes.c_void_p, ctypes.c_void_p), ctypes.c_int),
    ("EVP_PKEY_derive", (ctypes.c_void_p, ctypes.c_char_p, ctypes.POINTER(ctypes.c_size_t)), ctypes.c_int),
    ("EVP_aes_256_gcm", (), ctypes.c_void_p),
    ("EVP_CIPHER_CTX_new", (), ctypes.c_void_p),
    ("EVP_CIPHER_CTX_free", (ctypes.c_void_p,), None),
    ("EVP_EncryptInit_ex", (ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p), ctypes.c_int),
    ("EVP_EncryptUpdate", (ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_int), ctypes.c_char_p, ctypes.c_int), ctypes.c_int),
    ("EVP_EncryptFinal_ex", (ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_int)), ctypes.c_int),
    ("EVP_DecryptInit_ex", (ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p), ctypes.c_int),
    ("EVP_DecryptUpdate", (ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_int), ctypes.c_char_p, ctypes.c_int), ctypes.c_int),
    ("EVP_DecryptFinal_ex", (ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_int)), ctypes.c_int),
    ("EVP_CIPHER_CTX_ctrl", (ctypes.c_void_p, ctypes.c_int, ctypes.c_int, ctypes.c_void_p), ctypes.c_int),
)
_OPENSSL_REQUIRED_SYMBOLS = tuple(name for name, _, _ in _OPENSSL_PROTOS)


class E2EEError(Exception):
    """Base error for AgentTeam E2EE operations."""

    def __init__(self, message: str, *, code: str = "e2ee_error", http_status: int = 500) -> None:
        super().__init__(message)
        self.code = code
        self.http_status = http_status


class E2EEBackendUnavailableError(E2EEError):
    """Raised fail-closed when no usable X25519/AES-256-GCM backend is available."""

    def __init__(self, message: str = "No E2EE cryptographic backend is available") -> None:
        super().__init__(message, code="e2ee_backend_unavailable", http_status=503)


class E2EEProtocolError(E2EEError):
    """Raised when a key, parameter, or 16-byte wire header violates protocol rules."""

    def __init__(
        self,
        message: str,
        *,
        code: str = "invalid_header",
        http_status: int = 400,
    ) -> None:
        super().__init__(message, code=code, http_status=http_status)


class E2EEAuthenticationError(E2EEError):
    """Raised when AEAD tag verification, nonce binding, or MAC authentication fails."""

    def __init__(self, message: str = "AEAD authentication failed") -> None:
        super().__init__(message, code="authentication_failed", http_status=401)


class E2EEReplayError(E2EEError):
    """Raised when a frame sequence number is not strictly greater than last_recv_seq."""

    def __init__(self, message: str = "Replayed or out-of-order frame sequence") -> None:
        super().__init__(message, code="replay_detected", http_status=401)


class FrameType(IntEnum):
    HTTP_REQ_HEAD = 1
    HTTP_REQ_BODY = 2
    HTTP_RES_HEAD = 3
    HTTP_RES_BODY = 4
    WS_DATA = 5
    STREAM_CLOSE = 6
    PING_KEEPALIVE = 7


_VALID_FRAME_TYPES = frozenset(int(ft) for ft in FrameType)


@dataclass(frozen=True)
class FrameHeader:
    version: int
    frame_type: int
    stream_id: int
    seq: int
    payload_len: int
    rsv: int


@dataclass(frozen=True)
class SessionKeys:
    static_shared_secret: bytes
    eph_shared_secret: bytes
    salt: bytes
    key_c2p: bytes
    key_p2c: bytes


_BACKEND_LOCK = threading.Lock()
_CRYPTOGRAPHY_AVAILABLE: bool | None = None
_OPENSSL_LIB: ctypes.CDLL | None = None
_OPENSSL_PROBED = False


def _has_cryptography() -> bool:
    global _CRYPTOGRAPHY_AVAILABLE
    if _CRYPTOGRAPHY_AVAILABLE is not None:
        return _CRYPTOGRAPHY_AVAILABLE
    with _BACKEND_LOCK:
        if _CRYPTOGRAPHY_AVAILABLE is not None:
            return _CRYPTOGRAPHY_AVAILABLE
        try:
            from cryptography.hazmat.primitives.asymmetric.x25519 import (  # noqa: F401
                X25519PrivateKey,
                X25519PublicKey,
            )
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # noqa: F401

            _CRYPTOGRAPHY_AVAILABLE = True
        except Exception:
            _CRYPTOGRAPHY_AVAILABLE = False
        return _CRYPTOGRAPHY_AVAILABLE


def _configure_openssl_prototypes(lib: ctypes.CDLL) -> None:
    for name, argtypes, restype in _OPENSSL_PROTOS:
        fn = getattr(lib, name)
        fn.argtypes = list(argtypes)
        fn.restype = restype


def _get_openssl_lib() -> ctypes.CDLL | None:
    global _OPENSSL_LIB, _OPENSSL_PROBED
    if _OPENSSL_PROBED:
        return _OPENSSL_LIB
    with _BACKEND_LOCK:
        if _OPENSSL_PROBED:
            return _OPENSSL_LIB
        candidates: list[str] = []
        found = ctypes.util.find_library("crypto")
        # On macOS, dlopen("/usr/lib/libcrypto.dylib") intentionally aborts the process.
        if found and not (sys.platform == "darwin" and found.startswith("/usr/lib/libcrypto")):
            candidates.append(found)
        candidates.extend(
            [
                "/opt/homebrew/opt/openssl@3/lib/libcrypto.3.dylib",
                "/usr/local/opt/openssl@3/lib/libcrypto.3.dylib",
                "libcrypto.3.dylib",
                "libcrypto.so.3",
                "libcrypto.so.4",
                "libcrypto-3-x64.dll",
            ]
        )
        seen: set[str] = set()
        for candidate in candidates:
            if not candidate or candidate in seen:
                continue
            seen.add(candidate)
            try:
                lib = ctypes.CDLL(candidate)
            except OSError:
                continue
            if all(hasattr(lib, sym) for sym in _OPENSSL_REQUIRED_SYMBOLS):
                _configure_openssl_prototypes(lib)
                _OPENSSL_LIB = lib
                break
        _OPENSSL_PROBED = True
        return _OPENSSL_LIB


def resolve_crypto_backend(preferred: str = "auto") -> str:
    """Resolve active E2EE backend or fail closed with E2EEBackendUnavailableError."""
    if preferred == "none":
        raise E2EEBackendUnavailableError("E2EE backend explicitly disabled (fail-closed)")
    if preferred == "cryptography":
        if _has_cryptography():
            return "cryptography"
        raise E2EEBackendUnavailableError("Requested 'cryptography' backend is not installed")
    if preferred == "openssl_ctypes":
        if _get_openssl_lib() is not None:
            return "openssl_ctypes"
        raise E2EEBackendUnavailableError("Requested 'openssl_ctypes' backend is not available")
    if preferred == "auto":
        if _has_cryptography():
            return "cryptography"
        if _get_openssl_lib() is not None:
            return "openssl_ctypes"
        raise E2EEBackendUnavailableError("Neither 'cryptography' nor OpenSSL 3/4 libcrypto is available")
    raise E2EEBackendUnavailableError(f"Unsupported E2EE backend: {preferred!r}")


def _validate_raw_key_32(raw: Any, *, allow_zero: bool = False, label: str = "key") -> bytes:
    if not isinstance(raw, (bytes, bytearray)):
        raise E2EEProtocolError(f"{label} must be bytes", code="invalid_public_key", http_status=400)
    data = bytes(raw)
    if len(data) != 32:
        raise E2EEProtocolError(f"{label} must be exactly 32 bytes", code="invalid_public_key", http_status=400)
    if not allow_zero and data == _ALL_ZERO_32:
        raise E2EEProtocolError(f"{label} must not be all-zero", code="invalid_public_key", http_status=400)
    return data


def _encode_node_id(node_id: str) -> bytes:
    if not isinstance(node_id, str):
        raise E2EEProtocolError("node_id must be str")
    raw = node_id.encode("utf-8")
    if not (1 <= len(raw) <= 64):
        raise E2EEProtocolError("node_id UTF-8 length must be in 1..64")
    return raw


def _validate_session_epoch(session_epoch: int) -> int:
    if not isinstance(session_epoch, int) or isinstance(session_epoch, bool) or not (1 <= session_epoch <= 0xFFFFFFFF):
        raise E2EEProtocolError("session_epoch must be uint32 >= 1")
    return session_epoch


def _openssl_x25519_public_from_private(priv_raw: bytes) -> bytes:
    lib = _get_openssl_lib()
    if lib is None:
        raise E2EEBackendUnavailableError()
    pkey = lib.EVP_PKEY_new_raw_private_key(_EVP_PKEY_X25519, None, priv_raw, 32)
    if not pkey:
        raise E2EEProtocolError("OpenSSL rejected X25519 private key", code="invalid_public_key", http_status=400)
    try:
        pub_buf = ctypes.create_string_buffer(32)
        pub_len = ctypes.c_size_t(32)
        rc = lib.EVP_PKEY_get_raw_public_key(pkey, pub_buf, ctypes.byref(pub_len))
        if rc != 1 or pub_len.value != 32:
            raise E2EEProtocolError("Failed to derive X25519 public key", code="invalid_public_key", http_status=400)
        return pub_buf.raw[:32]
    finally:
        lib.EVP_PKEY_free(pkey)


def _openssl_x25519_shared_secret(priv_raw: bytes, peer_pub_raw: bytes) -> bytes:
    lib = _get_openssl_lib()
    if lib is None:
        raise E2EEBackendUnavailableError()
    pkey = lib.EVP_PKEY_new_raw_private_key(_EVP_PKEY_X25519, None, priv_raw, 32)
    if not pkey:
        raise E2EEProtocolError("OpenSSL rejected X25519 private key", code="invalid_public_key", http_status=400)
    peer = None
    ctx = None
    try:
        peer = lib.EVP_PKEY_new_raw_public_key(_EVP_PKEY_X25519, None, peer_pub_raw, 32)
        if not peer:
            raise E2EEProtocolError("OpenSSL rejected X25519 peer public key", code="invalid_public_key", http_status=400)
        ctx = lib.EVP_PKEY_CTX_new(pkey, None)
        if not ctx:
            raise E2EEBackendUnavailableError("OpenSSL EVP_PKEY_CTX_new failed")
        if lib.EVP_PKEY_derive_init(ctx) != 1:
            raise E2EEProtocolError("OpenSSL EVP_PKEY_derive_init failed", code="invalid_public_key", http_status=400)
        if lib.EVP_PKEY_derive_set_peer(ctx, peer) != 1:
            raise E2EEProtocolError("OpenSSL EVP_PKEY_derive_set_peer failed", code="invalid_public_key", http_status=400)
        secret_buf = ctypes.create_string_buffer(32)
        secret_len = ctypes.c_size_t(32)
        if lib.EVP_PKEY_derive(ctx, secret_buf, ctypes.byref(secret_len)) != 1 or secret_len.value != 32:
            raise E2EEProtocolError("X25519 key agreement failed", code="invalid_public_key", http_status=400)
        return secret_buf.raw[:32]
    finally:
        if ctx:
            lib.EVP_PKEY_CTX_free(ctx)
        if peer:
            lib.EVP_PKEY_free(peer)
        lib.EVP_PKEY_free(pkey)


def _openssl_aes256_gcm_encrypt(key: bytes, nonce: bytes, plaintext: bytes, aad: bytes) -> bytes:
    lib = _get_openssl_lib()
    if lib is None:
        raise E2EEBackendUnavailableError()
    ctx = lib.EVP_CIPHER_CTX_new()
    if not ctx:
        raise E2EEBackendUnavailableError("OpenSSL EVP_CIPHER_CTX_new failed")
    try:
        if lib.EVP_EncryptInit_ex(ctx, lib.EVP_aes_256_gcm(), None, None, None) != 1:
            raise E2EEError("OpenSSL GCM init failed")
        if lib.EVP_CIPHER_CTX_ctrl(ctx, _EVP_CTRL_GCM_SET_IVLEN, len(nonce), None) != 1:
            raise E2EEError("OpenSSL GCM set IV len failed")
        if lib.EVP_EncryptInit_ex(ctx, None, None, key, nonce) != 1:
            raise E2EEError("OpenSSL GCM set key/iv failed")
        outlen = ctypes.c_int(0)
        if aad:
            if lib.EVP_EncryptUpdate(ctx, None, ctypes.byref(outlen), aad, len(aad)) != 1:
                raise E2EEError("OpenSSL GCM AAD update failed")
        ct_buf = ctypes.create_string_buffer(len(plaintext) + 16)
        ct_len = 0
        if plaintext:
            if lib.EVP_EncryptUpdate(ctx, ct_buf, ctypes.byref(outlen), plaintext, len(plaintext)) != 1:
                raise E2EEError("OpenSSL GCM encrypt update failed")
            ct_len = outlen.value
        final_len = ctypes.c_int(0)
        tail_ptr = ctypes.c_void_p(ctypes.addressof(ct_buf) + ct_len)
        if lib.EVP_EncryptFinal_ex(ctx, tail_ptr, ctypes.byref(final_len)) != 1:
            raise E2EEError("OpenSSL GCM encrypt final failed")
        tag_buf = ctypes.create_string_buffer(TAG_LEN)
        if lib.EVP_CIPHER_CTX_ctrl(ctx, _EVP_CTRL_GCM_GET_TAG, TAG_LEN, tag_buf) != 1:
            raise E2EEError("OpenSSL GCM get tag failed")
        return ct_buf.raw[: ct_len + final_len.value] + tag_buf.raw[:TAG_LEN]
    finally:
        lib.EVP_CIPHER_CTX_free(ctx)


def _openssl_aes256_gcm_decrypt(key: bytes, nonce: bytes, ciphertext_and_tag: bytes, aad: bytes) -> bytes:
    if len(ciphertext_and_tag) < TAG_LEN:
        raise E2EEAuthenticationError("Ciphertext shorter than 16-byte GCM tag")
    lib = _get_openssl_lib()
    if lib is None:
        raise E2EEBackendUnavailableError()
    ciphertext = ciphertext_and_tag[:-TAG_LEN]
    tag = ciphertext_and_tag[-TAG_LEN:]
    ctx = lib.EVP_CIPHER_CTX_new()
    if not ctx:
        raise E2EEBackendUnavailableError("OpenSSL EVP_CIPHER_CTX_new failed")
    try:
        if lib.EVP_DecryptInit_ex(ctx, lib.EVP_aes_256_gcm(), None, None, None) != 1:
            raise E2EEError("OpenSSL GCM decrypt init failed")
        if lib.EVP_CIPHER_CTX_ctrl(ctx, _EVP_CTRL_GCM_SET_IVLEN, len(nonce), None) != 1:
            raise E2EEError("OpenSSL GCM set IV len failed")
        if lib.EVP_DecryptInit_ex(ctx, None, None, key, nonce) != 1:
            raise E2EEError("OpenSSL GCM set key/iv failed")
        outlen = ctypes.c_int(0)
        if aad:
            if lib.EVP_DecryptUpdate(ctx, None, ctypes.byref(outlen), aad, len(aad)) != 1:
                raise E2EEAuthenticationError("OpenSSL GCM AAD update failed")
        pt_buf = ctypes.create_string_buffer(len(ciphertext) + 16)
        pt_len = 0
        if ciphertext:
            if lib.EVP_DecryptUpdate(ctx, pt_buf, ctypes.byref(outlen), ciphertext, len(ciphertext)) != 1:
                raise E2EEAuthenticationError("OpenSSL GCM decrypt update failed")
            pt_len = outlen.value
        tag_buf = ctypes.create_string_buffer(tag, TAG_LEN)
        if lib.EVP_CIPHER_CTX_ctrl(ctx, _EVP_CTRL_GCM_SET_TAG, TAG_LEN, tag_buf) != 1:
            raise E2EEAuthenticationError("OpenSSL GCM set tag failed")
        final_len = ctypes.c_int(0)
        tail_ptr = ctypes.c_void_p(ctypes.addressof(pt_buf) + pt_len)
        if lib.EVP_DecryptFinal_ex(ctx, tail_ptr, ctypes.byref(final_len)) <= 0:
            raise E2EEAuthenticationError("AEAD tag verification failed")
        return pt_buf.raw[: pt_len + final_len.value]
    finally:
        lib.EVP_CIPHER_CTX_free(ctx)


def generate_x25519_keypair(*, backend: str = "auto") -> tuple[bytes, bytes]:
    """Generate a fresh 32-byte X25519 (private_raw, public_raw) keypair."""
    resolved = resolve_crypto_backend(backend)
    if resolved == "cryptography":
        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

        priv_obj = X25519PrivateKey.generate()
        return priv_obj.private_bytes_raw(), priv_obj.public_key().public_bytes_raw()
    priv_raw = os.urandom(32)
    pub_raw = _openssl_x25519_public_from_private(priv_raw)
    return priv_raw, pub_raw


def x25519_public_from_private(priv_raw: bytes, *, backend: str = "auto") -> bytes:
    """Derive 32-byte X25519 public key from 32-byte raw private key."""
    priv = _validate_raw_key_32(priv_raw, allow_zero=True, label="private_key")
    resolved = resolve_crypto_backend(backend)
    if resolved == "cryptography":
        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

        return X25519PrivateKey.from_private_bytes(priv).public_key().public_bytes_raw()
    return _openssl_x25519_public_from_private(priv)


def x25519_shared_secret(priv_raw: bytes, peer_pub_raw: bytes, *, backend: str = "auto") -> bytes:
    """Compute 32-byte X25519 shared secret and reject all-zero low-order points (RFC 7748 §6.1)."""
    priv = _validate_raw_key_32(priv_raw, allow_zero=True, label="private_key")
    peer = _validate_raw_key_32(peer_pub_raw, allow_zero=False, label="peer_public_key")
    resolved = resolve_crypto_backend(backend)
    if resolved == "cryptography":
        from cryptography.hazmat.primitives.asymmetric.x25519 import (
            X25519PrivateKey,
            X25519PublicKey,
        )

        try:
            secret = X25519PrivateKey.from_private_bytes(priv).exchange(X25519PublicKey.from_public_bytes(peer))
        except ValueError as exc:
            raise E2EEProtocolError("Low-order X25519 point rejected", code="invalid_public_key", http_status=400) from exc
    else:
        secret = _openssl_x25519_shared_secret(priv, peer)
    if len(secret) != 32 or secret == _ALL_ZERO_32:
        raise E2EEProtocolError("Low-order X25519 point rejected", code="invalid_public_key", http_status=400)
    return secret


def encode_key_b64(raw: bytes) -> str:
    """Encode a 32-byte key/MAC as standard padded Base64 (44 ASCII characters)."""
    data = _validate_raw_key_32(raw, allow_zero=True, label="key_bytes")
    return base64.b64encode(data).decode("ascii")


def decode_key_b64(b64: str) -> bytes:
    """Strictly decode a 44-char standard Base64 string into a non-zero 32-byte key/MAC."""
    if not isinstance(b64, str) or len(b64) != 44:
        raise E2EEProtocolError("Base64 key must be 44 ASCII chars", code="invalid_public_key", http_status=400)
    try:
        raw = base64.b64decode(b64.encode("ascii"), validate=True)
    except Exception as exc:
        raise E2EEProtocolError("Invalid Base64 key encoding", code="invalid_public_key", http_status=400) from exc
    return _validate_raw_key_32(raw, allow_zero=False, label="decoded_key")


def compute_pub_fp16(pub_raw: bytes) -> str:
    """Compute the 16-char lowercase hex SHA-256 fingerprint of a 32-byte X25519 public key."""
    pub = _validate_raw_key_32(pub_raw, allow_zero=False, label="public_key")
    return hashlib.sha256(pub).hexdigest()[:16]


def hkdf_sha256(ikm: bytes, *, salt: bytes, info: bytes, length: int = 32) -> bytes:
    """Pure stdlib RFC 5869 HKDF-SHA256."""
    hash_len = 32
    if not isinstance(length, int) or length <= 0 or length > 255 * hash_len:
        raise ValueError(f"Invalid HKDF output length: {length}")
    actual_salt = salt if salt else _ALL_ZERO_32
    prk = hmac.new(actual_salt, ikm, hashlib.sha256).digest()
    okm = bytearray()
    block = b""
    counter = 1
    while len(okm) < length:
        block = hmac.new(prk, block + info + bytes((counter,)), hashlib.sha256).digest()
        okm.extend(block)
        counter += 1
    return bytes(okm[:length])


def compute_rekey_client_mac(
    *,
    static_ss: bytes,
    node_id: str,
    session_epoch: int,
    client_eph_pub: bytes,
    client_static_pub: bytes,
    node_static_pub: bytes,
) -> bytes:
    """Compute the 32-byte HMAC-SHA256 authentication tag for rekey_init."""
    ss = _validate_raw_key_32(static_ss, allow_zero=False, label="static_ss")
    node_id_bytes = _encode_node_id(node_id)
    epoch = _validate_session_epoch(session_epoch)
    c_e = _validate_raw_key_32(client_eph_pub, allow_zero=False, label="client_eph_pub")
    c_s = _validate_raw_key_32(client_static_pub, allow_zero=False, label="client_static_pub")
    n_s = _validate_raw_key_32(node_static_pub, allow_zero=False, label="node_static_pub")
    msg = (
        b"agentteam-e2ee-v1|rekey-client|"
        + struct.pack(">H", len(node_id_bytes))
        + node_id_bytes
        + struct.pack(">I", epoch)
        + c_e
        + c_s
        + n_s
    )
    return hmac.new(ss, msg, hashlib.sha256).digest()


def compute_rekey_node_mac(
    *,
    static_ss: bytes,
    node_id: str,
    session_epoch: int,
    client_eph_pub: bytes,
    node_eph_pub: bytes,
    client_static_pub: bytes,
    node_static_pub: bytes,
) -> bytes:
    """Compute the 32-byte HMAC-SHA256 authentication tag for rekey_ack."""
    ss = _validate_raw_key_32(static_ss, allow_zero=False, label="static_ss")
    node_id_bytes = _encode_node_id(node_id)
    epoch = _validate_session_epoch(session_epoch)
    c_e = _validate_raw_key_32(client_eph_pub, allow_zero=False, label="client_eph_pub")
    n_e = _validate_raw_key_32(node_eph_pub, allow_zero=False, label="node_eph_pub")
    c_s = _validate_raw_key_32(client_static_pub, allow_zero=False, label="client_static_pub")
    n_s = _validate_raw_key_32(node_static_pub, allow_zero=False, label="node_static_pub")
    msg = (
        b"agentteam-e2ee-v1|rekey-node|"
        + struct.pack(">H", len(node_id_bytes))
        + node_id_bytes
        + struct.pack(">I", epoch)
        + c_e
        + n_e
        + c_s
        + n_s
    )
    return hmac.new(ss, msg, hashlib.sha256).digest()


def derive_session_keys(
    *,
    local_static_priv: bytes,
    peer_static_pub: bytes,
    local_eph_priv: bytes,
    peer_eph_pub: bytes,
    client_eph_pub: bytes,
    node_eph_pub: bytes,
    node_id: str,
    session_epoch: int,
    backend: str = "auto",
) -> SessionKeys:
    """Derive forward-secret bidirectional session keys via dual X25519 + HKDF-SHA256."""
    resolved = resolve_crypto_backend(backend)
    node_id_bytes = _encode_node_id(node_id)
    epoch = _validate_session_epoch(session_epoch)
    c_e = _validate_raw_key_32(client_eph_pub, allow_zero=False, label="client_eph_pub")
    n_e = _validate_raw_key_32(node_eph_pub, allow_zero=False, label="node_eph_pub")

    static_ss = x25519_shared_secret(local_static_priv, peer_static_pub, backend=resolved)
    eph_ss = x25519_shared_secret(local_eph_priv, peer_eph_pub, backend=resolved)

    salt_input = (
        b"agentteam-e2ee-v1|salt|"
        + struct.pack(">H", len(node_id_bytes))
        + node_id_bytes
        + struct.pack(">I", epoch)
        + c_e
        + n_e
    )
    salt = hashlib.sha256(salt_input).digest()
    ikm = static_ss + eph_ss
    key_c2p = hkdf_sha256(ikm, salt=salt, info=b"agentteam-e2ee-v1|key|c2p", length=32)
    key_p2c = hkdf_sha256(ikm, salt=salt, info=b"agentteam-e2ee-v1|key|p2c", length=32)
    return SessionKeys(
        static_shared_secret=static_ss,
        eph_shared_secret=eph_ss,
        salt=salt,
        key_c2p=key_c2p,
        key_p2c=key_p2c,
    )


def _validate_header_fields(
    version: int, ft: int, stream_id: int, seq: int, payload_len: int, rsv: int
) -> None:
    if version != PROTOCOL_VERSION:
        raise E2EEProtocolError(f"Unsupported E2EE version: {version}")
    if ft not in _VALID_FRAME_TYPES:
        raise E2EEProtocolError(f"Invalid frame_type: {ft}")
    if not (0 <= stream_id <= 0xFFFFFFFF):
        raise E2EEProtocolError(f"Invalid stream_id: {stream_id}")
    if ft == int(FrameType.PING_KEEPALIVE) and stream_id != 0:
        raise E2EEProtocolError("PING_KEEPALIVE must use stream_id=0")
    if not (1 <= seq <= 0xFFFFFFFF):
        raise E2EEProtocolError(f"Invalid seq (must be >= 1): {seq}")
    if not (_MIN_PAYLOAD_LEN <= payload_len <= _MAX_PAYLOAD_LEN):
        raise E2EEProtocolError(f"Invalid payload_len: {payload_len}")
    if rsv != 0:
        raise E2EEProtocolError(f"Non-zero reserved bits rejected: {rsv}")


def build_frame_header(
    *,
    frame_type: int,
    stream_id: int,
    seq: int,
    payload_len: int,
    version: int = PROTOCOL_VERSION,
    rsv: int = 0x0000,
) -> bytes:
    """Serialize and validate the 16-byte plaintext E2EE routing header."""
    ft = int(frame_type)
    _validate_header_fields(version, ft, stream_id, seq, payload_len, rsv)
    return _HEADER_STRUCT.pack(version, ft, stream_id, seq, payload_len, rsv)


def parse_frame_header(raw: bytes) -> FrameHeader:
    """Parse and strictly validate the 16-byte plaintext E2EE routing header."""
    if not isinstance(raw, (bytes, bytearray, memoryview)) or len(raw) < HEADER_LEN:
        raise E2EEProtocolError("Frame shorter than 16-byte header")
    version, ft, stream_id, seq, payload_len, rsv = _HEADER_STRUCT.unpack_from(raw, 0)
    _validate_header_fields(version, ft, stream_id, seq, payload_len, rsv)
    return FrameHeader(
        version=version,
        frame_type=FrameType(ft),
        stream_id=stream_id,
        seq=seq,
        payload_len=payload_len,
        rsv=rsv,
    )


def build_nonce(dir_id: int, seq: int) -> bytes:
    """Build the 12-byte AES-256-GCM nonce: uint32_be(dir_id) || uint64_be(seq)."""
    if dir_id not in (DIR_C2P, DIR_P2C):
        raise E2EEProtocolError(f"Invalid direction id: {dir_id}")
    if not (1 <= seq <= 0xFFFFFFFF):
        raise E2EEProtocolError(f"Invalid seq for nonce: {seq}")
    return _NONCE_STRUCT.pack(dir_id, seq)


def build_aad(header_16b: bytes, node_id: str, session_epoch: int) -> bytes:
    """Build AEAD AAD: header(16B) || uint16_be(len(node_id)) || node_id || uint32_be(epoch)."""
    if not isinstance(header_16b, (bytes, bytearray)) or len(header_16b) != HEADER_LEN:
        raise E2EEProtocolError("header_16b must be exactly 16 bytes")
    node_id_bytes = _encode_node_id(node_id)
    epoch = _validate_session_epoch(session_epoch)
    return bytes(header_16b) + struct.pack(">H", len(node_id_bytes)) + node_id_bytes + struct.pack(">I", epoch)


class E2EESession:
    """Stateful directional AES-256-GCM framing session with anti-DoS replay protection."""

    def __init__(
        self,
        *,
        role: Literal["client", "node"],
        node_id: str,
        session_epoch: int,
        key_c2p: bytes,
        key_p2c: bytes,
        backend: str = "auto",
    ) -> None:
        if role not in ("client", "node"):
            raise E2EEProtocolError(f"Invalid role: {role!r}")
        self._backend = resolve_crypto_backend(backend)
        self._role = role
        self._node_id = node_id
        _encode_node_id(node_id)
        self._session_epoch = _validate_session_epoch(session_epoch)
        c2p = _validate_raw_key_32(key_c2p, allow_zero=False, label="key_c2p")
        p2c = _validate_raw_key_32(key_p2c, allow_zero=False, label="key_p2c")

        if role == "client":
            self._send_dir = DIR_C2P
            self._send_key = c2p
            self._recv_dir = DIR_P2C
            self._recv_key = p2c
        else:
            self._send_dir = DIR_P2C
            self._send_key = p2c
            self._recv_dir = DIR_C2P
            self._recv_key = c2p

        self._send_seq = 0
        self._last_recv_seq = 0
        self._lock = threading.Lock()

        self._send_aead: Any = None
        self._recv_aead: Any = None
        if self._backend == "cryptography":
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM

            self._send_aead = AESGCM(self._send_key)
            self._recv_aead = AESGCM(self._recv_key)

    @property
    def backend(self) -> str:
        return self._backend

    @property
    def last_recv_seq(self) -> int:
        with self._lock:
            return self._last_recv_seq

    def seal_frame(
        self,
        *,
        frame_type: int,
        stream_id: int,
        plaintext: bytes,
        seq: int | None = None,
    ) -> bytes:
        """Encrypt and frame plaintext into header(16B) || nonce(12B) || ct || tag(16B)."""
        if not isinstance(plaintext, (bytes, bytearray)):
            raise E2EEProtocolError("plaintext must be bytes")
        pt = bytes(plaintext)
        if len(pt) > MAX_FRAME_PLAINTEXT_BYTES:
            raise E2EEProtocolError("Plaintext exceeds MAX_FRAME_PLAINTEXT_BYTES")

        with self._lock:
            if seq is None:
                if self._send_seq >= 0xFFFFFFFF:
                    raise E2EEProtocolError("Sequence counter exhausted; rekey required")
                self._send_seq += 1
                use_seq = self._send_seq
            else:
                if not (1 <= seq <= 0xFFFFFFFF):
                    raise E2EEProtocolError(f"Invalid explicit seq: {seq}")
                use_seq = seq
                if seq > self._send_seq:
                    self._send_seq = seq

            payload_len = NONCE_LEN + len(pt) + TAG_LEN
            header = build_frame_header(
                frame_type=frame_type,
                stream_id=stream_id,
                seq=use_seq,
                payload_len=payload_len,
            )
            nonce = build_nonce(self._send_dir, use_seq)
            aad = build_aad(header, self._node_id, self._session_epoch)
            if self._backend == "cryptography":
                ct_and_tag = self._send_aead.encrypt(nonce, pt, aad)
            else:
                ct_and_tag = _openssl_aes256_gcm_encrypt(self._send_key, nonce, pt, aad)
            return header + nonce + ct_and_tag

    def open_frame(self, raw_frame: bytes) -> tuple[FrameHeader, bytes]:
        """Verify header, replay order, nonce, and AEAD tag; update last_recv_seq ONLY on success."""
        if not isinstance(raw_frame, (bytes, bytearray)):
            raise E2EEProtocolError("raw_frame must be bytes")
        frame = bytes(raw_frame)
        header = parse_frame_header(frame)
        if len(frame) != HEADER_LEN + header.payload_len:
            raise E2EEProtocolError("Wire frame length does not match header.payload_len")

        header_bytes = frame[:HEADER_LEN]
        wire_body = frame[HEADER_LEN:]
        nonce = wire_body[:NONCE_LEN]
        ct_and_tag = wire_body[NONCE_LEN:]

        with self._lock:
            if header.seq <= self._last_recv_seq:
                raise E2EEReplayError(
                    f"Replay detected: seq {header.seq} <= last_recv_seq {self._last_recv_seq}"
                )
            expected_nonce = build_nonce(self._recv_dir, header.seq)
            if not hmac.compare_digest(nonce, expected_nonce):
                raise E2EEAuthenticationError("Wire nonce does not match expected (dir_id, seq)")
            aad = build_aad(header_bytes, self._node_id, self._session_epoch)

            if self._backend == "cryptography":
                try:
                    plaintext = self._recv_aead.decrypt(nonce, ct_and_tag, aad)
                except Exception as exc:
                    raise E2EEAuthenticationError("AEAD tag verification failed") from exc
            else:
                plaintext = _openssl_aes256_gcm_decrypt(self._recv_key, nonce, ct_and_tag, aad)

            # Anti-DoS invariant: advance last_recv_seq strictly AFTER AEAD authentication succeeds.
            self._last_recv_seq = header.seq
            return header, plaintext


__all__ = [
    "DIR_C2P", "DIR_P2C", "HEADER_LEN", "MAX_FRAME_PLAINTEXT_BYTES", "NONCE_LEN", "PROTOCOL_VERSION", "TAG_LEN",
    "E2EEAuthenticationError", "E2EEBackendUnavailableError", "E2EEError", "E2EEProtocolError", "E2EEReplayError",
    "E2EESession", "FrameHeader", "FrameType", "SessionKeys",
    "build_aad", "build_frame_header", "build_nonce", "compute_pub_fp16",
    "compute_rekey_client_mac", "compute_rekey_node_mac", "decode_key_b64", "derive_session_keys",
    "encode_key_b64", "generate_x25519_keypair", "hkdf_sha256", "parse_frame_header",
    "resolve_crypto_backend", "x25519_public_from_private", "x25519_shared_secret",
]

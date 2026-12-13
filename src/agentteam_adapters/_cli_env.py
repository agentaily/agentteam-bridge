"""Companion secret environment isolation policy for CliExecAdapter (TD-465)."""
from __future__ import annotations

from contextlib import contextmanager
import threading
from typing import Iterator, Sequence

DEFAULT_ENV_DENY_PREFIXES: tuple[str, ...] = (
    "AGENTTEAM_PAIR_",
    "AGENTTEAM_PAIRING_",
    "AGENTTEAM_RELAY_",
    "AGENTTEAM_LAN_",
    "AGENTTEAM_LOCAL_TOKEN",
    "AGENTTEAM_EVENT_INGEST_",
    "AGENTTEAM_NODE_",
    "AGENTTEAM_INTERNAL_",
    "AGENTTEAM_SECRET",
    "AGENTTEAM_TOKEN",
    "AGENTTEAM_CREDENTIAL",
    "AGENTTEAM_PRIVATE_KEY",
)

_COMPANION_SECRET_TOKENS: tuple[str, ...] = (
    "SECRET",
    "TOKEN",
    "CREDENTIAL",
    "PASSWD",
    "PASSWORD",
    "PRIVATE_KEY",
    "PRIV_KEY",
    "X25519",
    "PAIR",
)


def is_isolated_companion_env_key(key: str, *, extra_denylist: Sequence[str] = ()) -> bool:
    """Return True if an environment key belongs to isolated Companion secrets or extra_denylist."""
    up = str(key or "").strip().upper()
    if not up:
        return False
    if up.startswith("AGENTTEAM_"):
        if any(up.startswith(prefix) for prefix in DEFAULT_ENV_DENY_PREFIXES):
            return True
        suffix = up[len("AGENTTEAM_") :]
        if any(tok in suffix for tok in _COMPANION_SECRET_TOKENS):
            return True
    for raw_rule in extra_denylist:
        rule = str(raw_rule or "").strip().upper()
        if not rule:
            continue
        if rule.endswith("_"):
            if up.startswith(rule):
                return True
        elif up == rule:
            return True
    return False


class KeyedRefLockPool:
    """Thread-safe keyed mutex pool that prunes idle locks when reference count drops to zero."""

    def __init__(self) -> None:
        self._guard = threading.Lock()
        self._locks: dict[str, threading.Lock] = {}
        self._refs: dict[str, int] = {}

    def __len__(self) -> int:
        with self._guard:
            return len(self._locks)

    @contextmanager
    def acquire(self, key: str) -> Iterator[None]:
        with self._guard:
            lk = self._locks.get(key)
            if lk is None:
                lk = threading.Lock()
                self._locks[key] = lk
            self._refs[key] = self._refs.get(key, 0) + 1
        lk.acquire()
        try:
            yield
        finally:
            lk.release()
            with self._guard:
                rem = self._refs.get(key, 1) - 1
                if rem <= 0:
                    self._refs.pop(key, None)
                    self._locks.pop(key, None)
                else:
                    self._refs[key] = rem


__all__ = ["DEFAULT_ENV_DENY_PREFIXES", "KeyedRefLockPool", "is_isolated_companion_env_key"]

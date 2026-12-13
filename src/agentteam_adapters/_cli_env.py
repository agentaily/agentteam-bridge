"""Companion secret environment isolation policy for CliExecAdapter (TD-465)."""
from __future__ import annotations

from typing import Sequence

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


__all__ = ["DEFAULT_ENV_DENY_PREFIXES", "is_isolated_companion_env_key"]

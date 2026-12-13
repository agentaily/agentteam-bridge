"""CLI helpers for loopback control requests, structured 0-PII errors, pairing, and device management."""
from __future__ import annotations

import argparse
import http.client
import json
import os
import sys
from typing import Any, Mapping
from urllib.parse import quote

from .config import ConfigStore


def resolve_conversation_id_arg(raw_arg: str | None, *, default: str = "dm:default") -> str:
    """Resolve conversation ID with priority: explicit --conversation > AGENTTEAM_CONVERSATION_ID > default."""
    if raw_arg is not None and str(raw_arg).strip():
        return str(raw_arg).strip()
    env_val = os.environ.get("AGENTTEAM_CONVERSATION_ID", "").strip()
    if env_val:
        return env_val
    return default


class CliArgumentConflictError(ValueError):
    """Raised when mutually exclusive or conflicting CLI arguments are provided."""


class ControlPlaneUnreachableError(OSError):
    """Typed OSError raised when loopback control plane cannot be reached."""

    def __init__(self, host: str, port: int, reason: str = "connection_failed") -> None:
        self.host = str(host)
        self.port = int(port)
        self.reason = str(reason)
        super().__init__(f"Cannot reach AgentTeam Bridge control plane on {self.host}:{self.port} ({self.reason})")


def emit_cli_error(
    code: str,
    message: str,
    *,
    hint: str = "",
    exit_code: int = 1,
    extra: Mapping[str, Any] | None = None,
) -> int:
    """Emit a single-line 0-PII structured JSON error envelope to stderr and return exit_code."""
    err_obj: dict[str, Any] = {"code": str(code), "message": str(message)}
    if hint:
        err_obj["hint"] = str(hint)
    payload: dict[str, Any] = {"ok": False, "error": err_obj}
    if extra:
        payload.update(extra)
    print(json.dumps(payload, ensure_ascii=False), file=sys.stderr)
    return int(exit_code)


def resolve_control_port_from_args(args: argparse.Namespace) -> int | None:
    """Resolve explicit CLI --control-port override, rejecting mismatched top-level vs start flags."""
    top_port = getattr(args, "control_port", None)
    start_port = getattr(args, "start_control_port", None)
    if top_port is not None and start_port is not None and int(top_port) != int(start_port):
        raise CliArgumentConflictError(
            "Top-level --control-port and `start --control-port` must not specify different ports"
        )
    if start_port is not None:
        return int(start_port)
    if top_port is not None:
        return int(top_port)
    return None


def control_request(
    config_store: ConfigStore,
    method: str,
    path: str,
    body: Mapping[str, Any] | None = None,
    *,
    timeout: float = 30.0,
    control_port: int | None = None,
) -> tuple[int, dict[str, Any]]:
    """Send an authenticated JSON request to the local loopback control plane."""
    cfg = config_store.load()
    if control_port is not None:
        eff_port = int(control_port)
        if not (1 <= eff_port <= 65535):
            raise ValueError("Control port must be between 1 and 65535")
    else:
        eff_port = config_store.resolve_control_port(cfg)
    token = config_store.load_or_create_local_token()
    conn = http.client.HTTPConnection(cfg.control_host, eff_port, timeout=timeout)
    try:
        headers: dict[str, str] = {"X-AgentTeam-Local-Token": token}
        raw_body: bytes | None = None
        if body is not None:
            raw_body = json.dumps(body, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            headers["Content-Type"] = "application/json"
            headers["Content-Length"] = str(len(raw_body))
        conn.request(method, path, body=raw_body, headers=headers)
        resp = conn.getresponse()
        raw = resp.read()
    except (OSError, http.client.HTTPException, TimeoutError) as exc:
        raise ControlPlaneUnreachableError(cfg.control_host, eff_port, reason=type(exc).__name__) from exc
    finally:
        conn.close()

    if not raw:
        return resp.status, {}
    try:
        parsed = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return resp.status, {
            "ok": False,
            "error": {
                "code": "invalid_control_response",
                "message": "Control plane returned non-JSON response",
            },
        }
    return resp.status, (parsed if isinstance(parsed, dict) else {})


def cmd_pair(args: argparse.Namespace, cfg_store: ConfigStore) -> int:
    payload: dict[str, Any] = {"ttlSec": int(args.ttl)}
    if args.lan_host:
        payload["lanHost"] = args.lan_host
    if getattr(args, "revoke_pending", False):
        payload["revokePending"] = True
    if getattr(args, "new", False):
        payload["newConversation"] = True
    if getattr(args, "name", ""):
        payload["title"] = str(args.name)
    if getattr(args, "cwd", ""):
        payload["cwd"] = str(args.cwd)
    if getattr(args, "workspace", ""):
        payload["workspaceRoot"] = str(args.workspace)
    if getattr(args, "workspace_data_dir", ""):
        payload["dataDirOverride"] = str(args.workspace_data_dir)
    if getattr(args, "session_id", ""):
        payload["cliSessionId"] = str(args.session_id)
    if getattr(args, "conversation", ""):
        payload["conversationId"] = str(args.conversation)
    st, data = control_request(cfg_store, "POST", "/local/v1/pair/create", payload)
    if st != 201:
        print(json.dumps(data, ensure_ascii=False), file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(data, ensure_ascii=False, indent=2))
    else:
        print(data.get("asciiQr", ""))
        print(f"\nShort Code : {data.get('shortCode', '')}")
        print(f"Pair URI   : {data.get('pairUri', '')}")
        print(f"Fingerprint: {data.get('fp', '')}")
        if data.get("conversationId"):
            print(f"Conversation: {data['conversationId']} ({data.get('conversationTitle', '')})")
        if data.get("revokedPendingCount"):
            print(f"Revoked Old: {data['revokedPendingCount']}")
    return 0


def cmd_conversations(args: argparse.Namespace, cfg_store: ConfigStore) -> int:
    action = getattr(args, "conversations_action", None)
    as_json = bool(getattr(args, "json", False))
    if action == "list":
        st, data = control_request(cfg_store, "GET", "/local/v1/conversations")
        if st != 200:
            print(json.dumps(data, ensure_ascii=False), file=sys.stderr)
            return 1
        if as_json:
            print(json.dumps(data, ensure_ascii=False, indent=2))
        else:
            items = data.get("items") or []
            if not items:
                print("No active conversations.")
            for it in items:
                print(
                    f"{it.get('conversationId', '')}\t{it.get('title', '')}\t"
                    f"cwd={it.get('cwdLabel', '')}\tseq={it.get('latestSeq', 0)}\t"
                    f"phase={it.get('livePhase', 'idle')}"
                )
        return 0
    if action == "remove":
        cid = str(args.conversation_id)
        st, data = control_request(cfg_store, "DELETE", f"/local/v1/conversations/{quote(cid, safe='')}")
        if st != 200:
            print(json.dumps(data, ensure_ascii=False), file=sys.stderr)
            return 1
        if as_json:
            print(json.dumps(data, ensure_ascii=False, indent=2))
        else:
            print(f"Unbound {data.get('conversationId', cid)} (wasActive={data.get('wasActive')})")
        return 0
    return 2


def cmd_devices(args: argparse.Namespace, cfg_store: ConfigStore) -> int:
    action = args.devices_action
    as_json = bool(getattr(args, "json", False))
    if action == "list":
        st, data = control_request(cfg_store, "GET", "/local/v1/devices")
        if st != 200:
            print(json.dumps(data, ensure_ascii=False), file=sys.stderr)
            return 1
        if as_json:
            print(json.dumps(data, ensure_ascii=False, indent=2))
        else:
            items = data.get("items") or []
            if not items:
                print("No paired devices.")
            for it in items:
                print(
                    f"{it.get('deviceId', '')}\t{it.get('status', '')}\t"
                    f"ws={it.get('activeWsCount', 0)}\trelay={it.get('relayActive', False)}\t"
                    f"{it.get('deviceName', '')}"
                )
        return 0

    if action == "revoke":
        st, data = control_request(cfg_store, "POST", "/local/v1/devices/revoke", {"deviceId": args.device_id})
        if st != 200:
            print(json.dumps(data, ensure_ascii=False), file=sys.stderr)
            return 1
        if as_json:
            print(json.dumps(data, ensure_ascii=False, indent=2))
        else:
            print(
                f"Revoked {data.get('deviceId', '')} "
                f"(wasActive={data.get('wasActive')}, disconnectedWs={data.get('disconnectedWs')}, "
                f"disconnectedRelay={data.get('disconnectedRelay')})"
            )
        return 0

    if action == "revoke-all":
        st, data = control_request(cfg_store, "POST", "/local/v1/devices/revoke-all", {})
        if st != 200:
            print(json.dumps(data, ensure_ascii=False), file=sys.stderr)
            return 1
        if as_json:
            print(json.dumps(data, ensure_ascii=False, indent=2))
        else:
            print(
                f"Revoked {data.get('revokedCount', 0)} active device(s) "
                f"(disconnectedWs={data.get('disconnectedWs')}, disconnectedRelay={data.get('disconnectedRelay')})"
            )
        return 0

    return 2


__all__ = [
    "CliArgumentConflictError",
    "ControlPlaneUnreachableError",
    "cmd_conversations",
    "cmd_devices",
    "cmd_pair",
    "control_request",
    "emit_cli_error",
    "resolve_control_port_from_args",
    "resolve_conversation_id_arg",
]

"""CLI subcommands (`agentteam session` & `agentteam index`) for sessions, workspace bind, and index rebuild."""
from __future__ import annotations

import argparse
import json
import math
import os
import sys
from typing import Any
from urllib.parse import urlencode

from ._cli_devices import (
    ControlPlaneUnreachableError,
    control_request,
    emit_cli_error,
    resolve_conversation_id_arg,
)
from ._workspace_bind import offline_session_bind, offline_session_config
from .config import DEFAULT_AGENT_DISPLAY_NAME, ConfigStore
from .index_rebuilder import IndexRebuilder


def _emit_control_result(status: int, data: dict[str, Any], *, ok_statuses: tuple[int, ...] = (200,)) -> int:
    if status not in ok_statuses:
        print(json.dumps(data, ensure_ascii=False), file=sys.stderr)
        return 1
    print(json.dumps(data, ensure_ascii=False, indent=2))
    return 0


def _build_bind_payload(args: argparse.Namespace) -> dict[str, Any]:
    payload: dict[str, Any] = {}
    if getattr(args, "new", False):
        payload["newConversation"] = True
    if str(getattr(args, "conversation", "") or "").strip():
        payload["conversationId"] = str(args.conversation).strip()
    if str(getattr(args, "name", "") or "").strip():
        payload["title"] = str(args.name).strip()
    if str(getattr(args, "workspace", "") or "").strip():
        payload["workspaceRoot"] = str(args.workspace).strip()
    if str(getattr(args, "cwd", "") or "").strip():
        payload["cwd"] = str(args.cwd).strip()
    if str(getattr(args, "workspace_data_dir", "") or "").strip():
        payload["dataDirOverride"] = str(args.workspace_data_dir).strip()
    if str(getattr(args, "session_id", "") or "").strip():
        payload["cliSessionId"] = str(args.session_id).strip()
    if str(getattr(args, "adapter", "") or "").strip():
        payload["adapterKind"] = str(args.adapter).strip()
    if str(getattr(args, "adapter_preset", "") or "").strip():
        payload["adapterPreset"] = str(args.adapter_preset).strip()
    if getattr(args, "relocate", False):
        payload["relocate"] = True
    if getattr(args, "force_switch_workspace", False):
        payload["forceSwitchWorkspace"] = True
    return payload


def cmd_session(args: argparse.Namespace, cfg_store: ConfigStore) -> int:
    action = getattr(args, "session_action", None)
    if action == "bind":
        payload = _build_bind_payload(args)
        if getattr(args, "offline", False):
            cfg = cfg_store.load() if cfg_store.config_path.is_file() else None
            eff_name = cfg.agent_display_name if cfg is not None else DEFAULT_AGENT_DISPLAY_NAME
            eff_adapter = cfg.adapter if cfg is not None else "webhook_pull"
            created, binding = offline_session_bind(
                cfg_store.data_dir, payload, eff_display_name=eff_name, eff_adapter=eff_adapter
            )
            print(json.dumps({"ok": True, "created": created, "binding": binding}, ensure_ascii=False, indent=2))
            return 0
        st, data = control_request(cfg_store, "POST", "/local/v1/session/bind", payload)
        return _emit_control_result(st, data, ok_statuses=(200, 201))

    if action == "show":
        raw_conv = getattr(args, "conversation", None)
        show_all = bool(getattr(args, "all", False))
        if show_all and raw_conv is not None:
            return emit_cli_error(
                "conflicting_arguments",
                "--conversation and --all are mutually exclusive",
                exit_code=2,
            )
        if getattr(args, "offline", False):
            eff_conv = None if show_all else resolve_conversation_id_arg(raw_conv)
            doc = offline_session_config(cfg_store.data_dir, conversation_id=eff_conv, all_bindings=show_all)
            print(json.dumps(doc, ensure_ascii=False, indent=2))
            return 0
        if show_all:
            qs = urlencode({"all": "1"})
        else:
            qs = urlencode({"conversationId": resolve_conversation_id_arg(raw_conv)})
        st, data = control_request(cfg_store, "GET", f"/local/v1/session/config?{qs}")
        return _emit_control_result(st, data)

    if action == "status":
        conv_id = resolve_conversation_id_arg(getattr(args, "conversation", None))
        qs = urlencode({"conversationId": conv_id})
        st, data = control_request(cfg_store, "GET", f"/local/v1/session/status?{qs}")
        return _emit_control_result(st, data)

    if action == "handoff":
        conv_id = resolve_conversation_id_arg(getattr(args, "conversation", None))
        grace = float(getattr(args, "grace", 10.0))
        if not math.isfinite(grace) or not (0.1 <= grace <= 60.0):
            return emit_cli_error(
                "invalid_request", "--grace must be between 0.1 and 60.0 seconds", exit_code=2
            )
        reason = str(getattr(args, "reason", "") or "")
        body: dict[str, Any] = {"conversationId": conv_id, "graceSec": grace}
        if reason:
            body["reason"] = reason
        st, data = control_request(
            cfg_store, "POST", "/local/v1/session/handoff", body, timeout=max(15.0, grace + 10.0)
        )
        return _emit_control_result(st, data)

    if action == "reclaim":
        conv_id = resolve_conversation_id_arg(getattr(args, "conversation", None))
        sid = str(getattr(args, "session_id", "") or "").strip()
        body = {"conversationId": conv_id}
        if sid:
            body["cliSessionId"] = sid
        st, data = control_request(cfg_store, "POST", "/local/v1/session/reclaim", body)
        return _emit_control_result(st, data)

    if action == "rebind":
        conv_id = resolve_conversation_id_arg(getattr(args, "conversation", None))
        sid = str(getattr(args, "session_id", "") or "").strip()
        if not sid:
            return emit_cli_error("invalid_request", "--session-id is required for rebind", exit_code=2)
        st, data = control_request(
            cfg_store, "POST", "/local/v1/session/rebind", {"conversationId": conv_id, "cliSessionId": sid}
        )
        return _emit_control_result(st, data)

    if action == "reset":
        raw_conv = getattr(args, "conversation", None)
        reset_all = bool(getattr(args, "all", False))
        if reset_all and raw_conv is not None:
            return emit_cli_error(
                "conflicting_arguments", "--conversation and --all are mutually exclusive", exit_code=2
            )
        body = {} if reset_all else {"conversationId": resolve_conversation_id_arg(raw_conv)}
        st, data = control_request(cfg_store, "POST", "/local/v1/session/reset", body)
        return _emit_control_result(st, data)

    return 2


def _daemon_pid_alive(cfg_store: ConfigStore) -> bool:
    pid_path = cfg_store.data_dir / "bridge.pid"
    if not pid_path.is_file():
        return False
    try:
        pid = int(pid_path.read_text(encoding="utf-8").strip())
        if pid <= 0:
            return False
        os.kill(pid, 0)
        return True
    except (OSError, ValueError):
        return False


def cmd_index(args: argparse.Namespace, cfg_store: ConfigStore) -> int:
    action = getattr(args, "index_action", None)
    if action != "rebuild":
        return 2
    strict = bool(getattr(args, "strict", False))
    daemon_alive = _daemon_pid_alive(cfg_store)
    should_try_http = cfg_store.config_path.is_file() and (
        cfg_store.control_port_override is not None or daemon_alive
    )
    if should_try_http:
        try:
            st, data = control_request(cfg_store, "POST", "/local/v1/index/rebuild", {"strict": strict}, timeout=60.0)
            return _emit_control_result(st, data)
        except ControlPlaneUnreachableError:
            if daemon_alive:
                raise
    elif daemon_alive:
        return emit_cli_error(
            "daemon_unreachable",
            "Bridge daemon is running; refusing unsafe offline index rebuild.",
            hint="Stop the daemon or pass --control-port to rebuild via control plane.",
            exit_code=1,
        )
    report = IndexRebuilder(cfg_store.data_dir).rebuild(strict=strict, trigger="cli_manual")
    print(json.dumps(report.to_dict(), ensure_ascii=False, indent=2))
    return 0


__all__ = ["cmd_index", "cmd_session"]

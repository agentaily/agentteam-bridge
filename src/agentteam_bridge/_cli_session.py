"""CLI subcommands (`agentteam session`) for headless <-> interactive terminal handoff."""
from __future__ import annotations

import argparse
import json
import math
import sys
from typing import Any
from urllib.parse import urlencode

from ._cli_devices import control_request, emit_cli_error
from .config import ConfigStore


def _emit_control_result(status: int, data: dict[str, Any], *, ok_status: int = 200) -> int:
    if status != ok_status:
        print(json.dumps(data, ensure_ascii=False), file=sys.stderr)
        return 1
    print(json.dumps(data, ensure_ascii=False, indent=2))
    return 0


def cmd_session(args: argparse.Namespace, cfg_store: ConfigStore) -> int:
    action = getattr(args, "session_action", None)
    if action == "status":
        conv_id = str(getattr(args, "conversation", "dm:default") or "dm:default").strip() or "dm:default"
        qs = urlencode({"conversationId": conv_id})
        st, data = control_request(cfg_store, "GET", f"/local/v1/session/status?{qs}")
        return _emit_control_result(st, data)

    if action == "handoff":
        conv_id = str(getattr(args, "conversation", "dm:default") or "dm:default").strip() or "dm:default"
        grace = float(getattr(args, "grace", 10.0))
        if not math.isfinite(grace) or not (0.1 <= grace <= 60.0):
            return emit_cli_error(
                "invalid_request",
                "--grace must be between 0.1 and 60.0 seconds",
                exit_code=2,
            )
        reason = str(getattr(args, "reason", "") or "")
        body: dict[str, Any] = {"conversationId": conv_id, "graceSec": grace}
        if reason:
            body["reason"] = reason
        st, data = control_request(
            cfg_store,
            "POST",
            "/local/v1/session/handoff",
            body,
            timeout=max(15.0, grace + 10.0),
        )
        return _emit_control_result(st, data)

    if action == "reclaim":
        conv_id = str(getattr(args, "conversation", "dm:default") or "dm:default").strip() or "dm:default"
        sid = str(getattr(args, "session_id", "") or "").strip()
        body = {"conversationId": conv_id}
        if sid:
            body["cliSessionId"] = sid
        st, data = control_request(cfg_store, "POST", "/local/v1/session/reclaim", body)
        return _emit_control_result(st, data)

    if action == "reset":
        raw_conv = getattr(args, "conversation", None)
        reset_all = bool(getattr(args, "all", False))
        if reset_all and raw_conv is not None:
            return emit_cli_error(
                "conflicting_arguments",
                "--conversation and --all are mutually exclusive",
                exit_code=2,
            )
        if reset_all:
            body = {}
        else:
            eff_conv = (str(raw_conv).strip() or "dm:default") if raw_conv is not None else "dm:default"
            body = {"conversationId": eff_conv}
        st, data = control_request(cfg_store, "POST", "/local/v1/session/reset", body)
        return _emit_control_result(st, data)

    return 2


__all__ = ["cmd_session"]

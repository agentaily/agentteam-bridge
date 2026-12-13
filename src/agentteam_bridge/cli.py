"""Standard CLI entrypoint (`agentteam`) for AgentTeam Bridge."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import shutil
import signal
import sys
import threading
from typing import Any, Sequence
from urllib.parse import urlencode

from agentteam_adapters import ADAPTER_KINDS, AUTO_PRESET_ORDER, CLI_PRESETS, create_adapter
from agentteam_e2ee.crypto import resolve_crypto_backend
from agentteam_e2ee.pairing import PairingManager
from agentteam_proxy import StaticAppServer

from . import __version__
from ._cli_devices import (
    CliArgumentConflictError, ControlPlaneUnreachableError, cmd_conversations, cmd_devices,
    cmd_pair, control_request, emit_cli_error, resolve_control_port_from_args, resolve_conversation_id_arg,
)
from ._cli_documents import cmd_document
from ._cli_mcp import cmd_mcp
from ._cli_parser import build_parser
from ._cli_send import cmd_send, load_json_or_file
from ._cli_session import cmd_index, cmd_session
from ._cli_skill import cmd_skill
from ._relay_bridge import CompanionRelayRunner
from .bonjour import BonjourAdvertiser
from .config import (
    DEFAULT_CONTROL_HOST, DEFAULT_CONTROL_PORT, DEFAULT_LAN_HOST, DEFAULT_LAN_PORT,
    CompanionError, CompanionNotFoundError, CompanionValidationError, ConfigStore,
    redact_config_for_display, redact_config_value, validate_agent_display_name,
)
from .index_rebuilder import IndexRebuilder
from .lan_server import LanServer
from .live_status import LiveStatusStore
from .local_control_server import LocalControlServer
from .session_coordinator import SingleSessionCoordinator
from .store import CompanionStore
from .telemetry import ZeroPIITelemetry
from .workspace_storage import WorkspaceStorageManager


def _parse_env_bool(env_name: str) -> bool | None:
    raw = os.environ.get(env_name)
    if raw is None or raw.strip() == "":
        return None
    low = raw.strip().lower()
    if low in ("1", "true", "yes"):
        return True
    if low in ("0", "false", "no"):
        return False
    raise ValueError(f"Invalid {env_name} value; expected 1/true/yes or 0/false/no")


def _detect_auto_adapter() -> str:
    for preset_name in AUTO_PRESET_ORDER:
        if shutil.which(CLI_PRESETS[preset_name].binary):
            return "cli_exec"
    return "webhook_pull"


_control_request = control_request


def _cmd_init(args: argparse.Namespace, cfg_store: ConfigStore) -> int:
    chosen = _detect_auto_adapter() if args.adapter == "auto" else args.adapter
    cfg = cfg_store.load_or_init(
        agent_display_name=args.name,
        adapter=chosen,
    )
    out = {
        "ok": True,
        "nodeId": cfg.node_id,
        "agentDisplayName": cfg.agent_display_name,
        "adapter": cfg.adapter,
        "lanPort": cfg.lan_port,
        "controlPort": cfg.control_port,
    }
    print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0


def _cmd_config(args: argparse.Namespace, cfg_store: ConfigStore) -> int:
    if args.config_action == "show":
        cfg = cfg_store.load()
        print(json.dumps(redact_config_for_display(cfg), ensure_ascii=False, indent=2))
        return 0
    if args.config_action == "set-name":
        clean = validate_agent_display_name(args.display_name)
        try:
            st, body = _control_request(cfg_store, "PATCH", "/local/v1/config", {"agentDisplayName": clean})
            print(json.dumps(body, ensure_ascii=False))
            return 0 if st == 200 else 1
        except OSError:
            cfg = cfg_store.update_config(agent_display_name=clean)
            print(json.dumps({"ok": True, "nodeId": cfg.node_id, "agentDisplayName": cfg.agent_display_name}))
            return 0
    if args.config_action == "set-adapter":
        kind = str(args.kind or "").strip().lower()
        if kind not in ADAPTER_KINDS:
            return emit_cli_error("unknown_adapter", f"Unknown adapter kind: {kind}", exit_code=2)
        try:
            raw_cfg = load_json_or_file(args.config_json) if args.config_json else {}
            if not isinstance(raw_cfg, dict):
                raise ValueError("adapter config JSON must be an object")
            create_adapter(kind, raw_cfg)
        except Exception as exc:
            return emit_cli_error("invalid_request", str(exc), exit_code=2)
        if cfg_store.config_path.is_file():
            cfg = cfg_store.update_config(adapter=kind, adapter_config=raw_cfg)
        else:
            cfg = cfg_store.load_or_init(adapter=kind, adapter_config=raw_cfg)
        print(
            json.dumps(
                {
                    "ok": True,
                    "adapter": cfg.adapter,
                    "adapterConfig": redact_config_value(cfg.adapter_config),
                    "restartRequired": True,
                },
                ensure_ascii=False,
            )
        )
        return 0
    if args.config_action == "set-mcp":
        enable = bool(getattr(args, "enable", False))
        disable = bool(getattr(args, "disable", False))
        if enable == disable:
            return emit_cli_error("invalid_request", "Specify exactly one of --enable or --disable.", exit_code=2)
        if not cfg_store.config_path.is_file():
            cfg_store.load_or_init()
        cfg = cfg_store.update_config(mcp_enabled=enable)
        print(
            json.dumps(
                {"ok": True, "mcp": {"enabled": cfg.mcp_enabled}, "restartRequired": True},
                ensure_ascii=False,
            )
        )
        return 0
    return 2


def _cmd_start(args: argparse.Namespace, cfg_store: ConfigStore) -> int:
    if cfg_store.config_path.is_file():
        cfg = cfg_store.load()
        cfg_store.load_or_create_local_token()
    else:
        cfg = cfg_store.load_or_init()

    raw_name = (
        args.agent_display_name
        if getattr(args, "agent_display_name", None) is not None
        else os.environ.get("AGENTTEAM_DISPLAY_NAME", "")
    )
    if str(raw_name).strip():
        display_name_override: str | None = validate_agent_display_name(raw_name)
        eff_display_name = display_name_override
    else:
        display_name_override = None
        eff_display_name = cfg.agent_display_name

    lan_host = args.lan_host or cfg.lan_host or DEFAULT_LAN_HOST
    lan_port = int(args.lan_port if args.lan_port is not None else cfg.lan_port)
    control_port = cfg_store.resolve_control_port(cfg, allow_zero=True)

    raw_adapter = getattr(args, "adapter", None) or os.environ.get("AGENTTEAM_ADAPTER", "").strip()
    adapter_override: str | None = str(raw_adapter).strip() if raw_adapter else None
    eff_adapter = adapter_override or cfg.adapter
    eff_adapter_cfg = dict(cfg.adapter_config)
    raw_acfg = getattr(args, "adapter_config_json", None)
    if raw_acfg:
        parsed_acfg = load_json_or_file(raw_acfg)
        if not isinstance(parsed_acfg, dict):
            raise ValueError("--adapter-config-json must be a JSON object")
        eff_adapter_cfg = parsed_acfg
    env_mcp = _parse_env_bool("AGENTTEAM_MCP_ENABLED")
    if getattr(args, "mcp", False):
        eff_mcp_enabled = True
    elif env_mcp is not None:
        eff_mcp_enabled = env_mcp
    else:
        eff_mcp_enabled = cfg.mcp_enabled

    eff_relay_url = (
        ""
        if getattr(args, "no_relay", False)
        else (
            getattr(args, "relay_url", None)
            or os.environ.get("AGENTTEAM_RELAY_URL", "").strip()
            or cfg.relay_url
        )
    )
    eff_relay_token = (
        ""
        if getattr(args, "no_relay", False)
        else (
            getattr(args, "relay_token", None)
            or os.environ.get("AGENTTEAM_RELAY_TOKEN", "").strip()
            or cfg.relay_token
        )
    )

    telemetry = ZeroPIITelemetry()
    rebuilder = IndexRebuilder(cfg_store.data_dir, telemetry=telemetry)
    rebuilder.ensure_ready()
    store = CompanionStore(cfg_store.data_dir / "cache" / "index.db")
    live_status = LiveStatusStore()
    pairing = PairingManager()
    forbidden_ports = frozenset({lan_port, control_port, DEFAULT_LAN_PORT, DEFAULT_CONTROL_PORT})
    ws_mgr = WorkspaceStorageManager(
        cfg_store.data_dir, store, forbidden_ports=forbidden_ports, telemetry=telemetry
    )
    store.ensure_default_binding(title=eff_display_name, adapter_kind=eff_adapter)
    static_srv = StaticAppServer(telemetry_cb=telemetry.emit)

    lan_holder: list[LanServer | None] = [None]

    def _slot_lookup(inv_id: str) -> Any:
        srv = lan_holder[0]
        return srv.get_settlement_slot(inv_id) if srv is not None else None

    adapter = create_adapter(
        eff_adapter,
        eff_adapter_cfg,
        live_status=live_status,
        settlement_lookup=_slot_lookup,
        session_store_path=cfg_store.data_dir / "cli_sessions.json",
        lock_dir=cfg_store.data_dir / "locks",
    )
    coordinator = SingleSessionCoordinator(adapter, telemetry=telemetry)
    lan_srv = LanServer(
        host=lan_host,
        port=lan_port,
        config_store=cfg_store,
        store=store,
        live_status=live_status,
        pairing=pairing,
        adapter=adapter,
        static_server=static_srv,
        coordinator=coordinator,
        workspace_storage=ws_mgr,
        telemetry=telemetry,
        agent_display_name_override=display_name_override,
        adapter_override=adapter_override,
    )
    lan_holder[0] = lan_srv
    relay_runner = CompanionRelayRunner(
        config_store=cfg_store,
        store=store,
        lan_server=lan_srv,
        telemetry=telemetry,
        relay_url=eff_relay_url,
        relay_token=eff_relay_token,
    )
    lan_srv.set_relay_bridge(relay_runner)
    ctrl_srv = LocalControlServer(
        host=DEFAULT_CONTROL_HOST,
        port=control_port,
        config_store=cfg_store,
        store=store,
        live_status=live_status,
        pairing=pairing,
        adapter=adapter,
        lan_server=lan_srv,
        coordinator=coordinator,
        workspace_storage=ws_mgr,
        relay_runner=relay_runner,
        telemetry=telemetry,
        agent_display_name_override=display_name_override,
        adapter_override=adapter_override,
        mcp_enabled=eff_mcp_enabled,
    )

    _, bound_lan_port = lan_srv.start()
    _, bound_ctrl_port = ctrl_srv.start()
    relay_runner.start()

    bonjour = BonjourAdvertiser(
        instance_name=eff_display_name,
        port=bound_lan_port,
        node_id=cfg.node_id,
        node_pub_fp16=cfg.node_pub_fp16(),
        enabled=cfg.bonjour_enabled and not args.no_bonjour,
    )
    bonjour.start()

    pid_path = cfg_store.data_dir / "bridge.pid"
    pid_path.write_text(f"{os.getpid()}\n", encoding="utf-8")
    if os.name == "posix":
        os.chmod(pid_path, 0o600)

    stop_ev = threading.Event()

    def _handle_sig(_signum: int, _frame: Any) -> None:
        stop_ev.set()

    signal.signal(signal.SIGTERM, _handle_sig)
    signal.signal(signal.SIGINT, _handle_sig)

    print(
        json.dumps(
            {
                "ok": True,
                "version": __version__,
                "nodeId": cfg.node_id,
                "agentDisplayName": eff_display_name,
                "lanPort": bound_lan_port,
                "controlPort": bound_ctrl_port,
                "adapter": eff_adapter,
                "relayState": relay_runner.state,
                "mcpEnabled": eff_mcp_enabled,
            },
            ensure_ascii=False,
        ),
        flush=True,
    )
    try:
        while not stop_ev.is_set():
            stop_ev.wait(timeout=5.0)
            ws_mgr.sweep_idle_all()
    finally:
        bonjour.stop()
        relay_runner.stop()
        ws_mgr.shutdown_all()
        ctrl_srv.stop()
        lan_srv.stop()
        try:
            store.set_index_meta("canonical_fingerprint", rebuilder.compute_canonical_fingerprint())
        except Exception as exc:
            telemetry.emit(
                "at_canonical_write_result",
                {
                    "resourceKind": "index_meta",
                    "storageTier": "machine",
                    "outcome": "error",
                    "errorCode": str(getattr(exc, "code", "") or type(exc).__name__),
                },
            )
        store.close()
        telemetry.close()
        pid_path.unlink(missing_ok=True)
    return 0


def _cmd_stop(cfg_store: ConfigStore) -> int:
    pid_path = cfg_store.data_dir / "bridge.pid"
    if not pid_path.is_file():
        return emit_cli_error("bridge_not_running", "AgentTeam Bridge daemon is not running.", exit_code=1)
    try:
        raw_pid = pid_path.read_text(encoding="utf-8").strip()
        pid = int(raw_pid)
        if pid <= 0:
            raise ValueError("Non-positive PID")
    except (OSError, ValueError):
        pid_path.unlink(missing_ok=True)
        return emit_cli_error(
            "stale_pid_cleaned",
            "Removed invalid bridge PID file.",
            hint="AgentTeam Bridge daemon is not running.",
            exit_code=1,
            extra={"stalePidCleaned": True},
        )
    try:
        os.kill(pid, signal.SIGTERM)
    except ProcessLookupError:
        pid_path.unlink(missing_ok=True)
        return emit_cli_error(
            "stale_pid_cleaned",
            "AgentTeam Bridge process is not running; removed stale PID file.",
            exit_code=1,
            extra={"stalePidCleaned": True, "stalePid": pid},
        )
    except OSError:
        return emit_cli_error("stop_failed", "Unable to signal AgentTeam Bridge process.", exit_code=1)
    print(json.dumps({"ok": True, "stoppedPid": pid}))
    return 0


def _cmd_doctor(cfg_store: ConfigStore) -> int:
    report: dict[str, Any] = {
        "ok": True,
        "version": __version__,
        "pythonVersion": sys.version.split()[0],
        "platform": sys.platform,
        "configInitialized": cfg_store.config_path.is_file(),
        "localTokenPresent": cfg_store.local_token_path.is_file(),
        "mcpConfigEnabled": False,
        "daemonMcpEnabled": None,
    }
    try:
        report["e2eeBackend"] = resolve_crypto_backend()
    except Exception:
        report["e2eeBackend"] = "unavailable"
    if cfg_store.config_path.is_file():
        cfg = cfg_store.load()
        report["nodeId"] = cfg.node_id
        report["agentDisplayName"] = cfg.agent_display_name
        report["adapter"] = cfg.adapter
        report["mcpConfigEnabled"] = cfg.mcp_enabled
        ad = create_adapter(cfg.adapter, cfg.adapter_config)
        ok, detail = ad.detect()
        report["adapterReady"] = ok
        report["adapterDetail"] = detail
        try:
            st, health = _control_request(cfg_store, "GET", "/local/v1/health", timeout=2.0)
            report["daemonRunning"] = st == 200
            report["daemonHealth"] = health
            if st == 200:
                report["daemonMcpEnabled"] = bool(health.get("mcpEnabled", False))
        except OSError:
            report["daemonRunning"] = False
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


_cmd_pair = cmd_pair
_cmd_send = cmd_send
_cmd_devices = cmd_devices
_cmd_conversations = cmd_conversations
_cmd_document = cmd_document
_cmd_skill = cmd_skill
_cmd_session = cmd_session
_cmd_index = cmd_index
_cmd_mcp = cmd_mcp


def _cmd_status(args: argparse.Namespace, cfg_store: ConfigStore) -> int:
    if args.phase is None:
        if args.activity or args.detail or args.tool_name or args.pid is not None or args.ttl is not None:
            return emit_cli_error(
                "invalid_request",
                "--phase is required when reporting live status flags.",
                exit_code=2,
            )
        cfg = cfg_store.load() if cfg_store.config_path.is_file() else None
        eff_port = cfg_store.resolve_control_port(cfg)
        if cfg is not None:
            try:
                st, health = _control_request(cfg_store, "GET", "/local/v1/health", timeout=2.0)
                if st == 200:
                    out = dict(health)
                    out.update(
                        {
                            "ok": True,
                            "running": True,
                            "version": health.get("version", __version__),
                            "mcpEnabled": bool(health.get("mcpEnabled", False)),
                            "controlPort": health.get("controlPort", eff_port),
                        }
                    )
                    print(json.dumps(out, ensure_ascii=False, indent=2))
                    return 0
            except OSError:
                pass
        print(
            json.dumps(
                {"ok": True, "running": False, "version": __version__, "controlPort": eff_port},
                ensure_ascii=False,
                indent=2,
            )
        )
        return 0

    eff_conv = resolve_conversation_id_arg(getattr(args, "conversation", None))
    body: dict[str, Any] = {
        "phase": args.phase,
        "activity": args.activity or "",
        "detail": args.detail or "",
        "ttlSec": 30.0 if args.ttl is None else args.ttl,
        "conversationId": eff_conv,
    }
    if args.tool_name:
        body["toolName"] = args.tool_name
    if args.pid is not None:
        body["pid"] = args.pid
    st, data = _control_request(cfg_store, "POST", "/local/v1/status", body)
    print(json.dumps(data, ensure_ascii=False))
    return 0 if st == 200 else 1


def _cmd_subagent(args: argparse.Namespace, cfg_store: ConfigStore) -> int:
    eff_conv = resolve_conversation_id_arg(getattr(args, "conversation", None))
    body: dict[str, Any] = {
        "id": args.id,
        "role": args.role,
        "status": args.status,
        "activity": args.activity or "",
        "detail": args.detail or "",
        "model": args.model or "",
        "branch": args.branch or "",
        "conversationId": eff_conv,
    }
    if args.depth is not None:
        body["depth"] = args.depth
    if args.parent_id:
        body["parentId"] = args.parent_id
    if args.parent_role:
        body["parentRole"] = args.parent_role
    if args.tool_name:
        body["toolName"] = args.tool_name
    if args.pid is not None:
        body["pid"] = args.pid
    st, data = _control_request(cfg_store, "POST", "/local/v1/subagent", body)
    print(json.dumps(data, ensure_ascii=False))
    return 0 if st == 200 else 1


def _cmd_app(args: argparse.Namespace, cfg_store: ConfigStore) -> int:
    act = args.app_action
    eff_conv = resolve_conversation_id_arg(getattr(args, "conversation", None))
    qs = f"?{urlencode({'conversationId': eff_conv})}" if eff_conv != "dm:default" else ""
    if act == "list":
        st, data = _control_request(cfg_store, "GET", f"/local/v1/apps{qs}")
        print(json.dumps(data, ensure_ascii=False, indent=2))
        return 0 if st == 200 else 1
    if act == "remove":
        st, data = _control_request(cfg_store, "DELETE", f"/local/v1/apps/{args.id}{qs}")
        print(json.dumps(data, ensure_ascii=False))
        return 0 if st == 200 else 1
    if act == "status":
        st, data = _control_request(cfg_store, "GET", f"/local/v1/apps{qs}")
        if st != 200:
            print(json.dumps(data, ensure_ascii=False))
            return 1
        found = next((it for it in data.get("items", []) if it.get("id") == args.id), None)
        print(json.dumps({"ok": found is not None, "item": found}, ensure_ascii=False, indent=2))
        return 0 if found is not None else 1
    if act == "register":
        manifest: dict[str, Any] = {
            "id": args.id,
            "title": args.title,
            "subtitle": args.subtitle or "",
            "icon": args.icon or "square.grid.2x2",
        }
        if args.static_dir:
            manifest["mode"] = "static"
            manifest["staticDir"] = args.static_dir
            manifest["spaFallback"] = bool(args.spa_fallback)
        elif args.upstream:
            manifest["mode"] = "proxy"
            manifest["upstreamUrl"] = args.upstream
            if args.start_cmd_json:
                manifest["startCmd"] = json.loads(args.start_cmd_json)
            if args.cwd:
                manifest["cwd"] = args.cwd
            manifest["healthPath"] = args.health_path
            manifest["idleSleepSec"] = int(args.idle_sleep)
        else:
            return emit_cli_error("invalid_request", "Either --static-dir or --upstream is required.", exit_code=2)
        st, data = _control_request(cfg_store, "POST", f"/local/v1/apps{qs}", manifest)
        print(json.dumps(data, ensure_ascii=False))
        return 0 if st == 201 else 1
    return 2


def _cmd_inbox(args: argparse.Namespace, cfg_store: ConfigStore) -> int:
    if args.inbox_action == "pull":
        wait_sec = max(0.0, min(60.0, float(args.wait)))
        qs_params: dict[str, Any] = {"timeout": wait_sec}
        eff_conv = resolve_conversation_id_arg(getattr(args, "conversation", None), default="")
        if eff_conv:
            qs_params["conversationId"] = eff_conv
        st, data = _control_request(
            cfg_store,
            "GET",
            f"/local/v1/inbox/pull?{urlencode(qs_params)}",
            timeout=wait_sec + 10.0,
        )
        print(json.dumps(data, ensure_ascii=False))
        return 0 if st == 200 else 1
    if args.inbox_action == "ack":
        st, data = _control_request(cfg_store, "POST", "/local/v1/inbox/ack", {"invocationId": args.id})
        print(json.dumps(data, ensure_ascii=False))
        return 0 if st == 200 else 1
    return 2


def _dispatch_command(args: argparse.Namespace, cfg_store: ConfigStore) -> int:
    cmd = args.command
    if cmd == "init":
        return _cmd_init(args, cfg_store)
    if cmd == "config":
        return _cmd_config(args, cfg_store)
    if cmd == "start":
        return _cmd_start(args, cfg_store)
    if cmd == "stop":
        return _cmd_stop(cfg_store)
    if cmd == "doctor":
        return _cmd_doctor(cfg_store)
    if cmd == "pair":
        return _cmd_pair(args, cfg_store)
    if cmd == "devices":
        return _cmd_devices(args, cfg_store)
    if cmd == "conversations":
        return _cmd_conversations(args, cfg_store)
    if cmd == "send":
        return _cmd_send(args, cfg_store)
    if cmd == "status":
        return _cmd_status(args, cfg_store)
    if cmd == "subagent":
        return _cmd_subagent(args, cfg_store)
    if cmd == "app":
        return _cmd_app(args, cfg_store)
    if cmd == "document":
        return _cmd_document(args, cfg_store)
    if cmd == "inbox":
        return _cmd_inbox(args, cfg_store)
    if cmd == "skill":
        return _cmd_skill(args)
    if cmd == "session":
        return _cmd_session(args, cfg_store)
    if cmd == "index":
        return _cmd_index(args, cfg_store)
    if cmd == "mcp":
        return _cmd_mcp(args, cfg_store)
    return 2


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    try:
        eff_ctrl_override = resolve_control_port_from_args(args)
        cfg_store = ConfigStore(args.data_dir, control_port_override=eff_ctrl_override)
        return _dispatch_command(args, cfg_store)
    except CliArgumentConflictError as exc:
        return emit_cli_error("conflicting_arguments", str(exc), exit_code=2)
    except ControlPlaneUnreachableError as exc:
        return emit_cli_error(
            "daemon_unreachable",
            f"Cannot reach AgentTeam Bridge control plane on {exc.host}:{exc.port}",
            hint="Start the daemon with `agentteam start` or override via --control-port / AGENTTEAM_CONTROL_PORT.",
            exit_code=1,
        )
    except CompanionNotFoundError as exc:
        return emit_cli_error("not_initialized", str(exc), hint="Run `agentteam init` first.", exit_code=1)
    except (CompanionValidationError, ValueError) as exc:
        return emit_cli_error("invalid_request", str(exc), exit_code=2)
    except CompanionError as exc:
        return emit_cli_error(exc.code, exc.public_message, exit_code=1)


if __name__ == "__main__":
    raise SystemExit(main())

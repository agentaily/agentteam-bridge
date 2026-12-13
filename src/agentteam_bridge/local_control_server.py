"""Strict loopback-only local control surface (127.0.0.1:47891) for AgentTeam Bridge CLI & Agents."""
from __future__ import annotations

import base64
from http.server import BaseHTTPRequestHandler
import re
import socket
import threading
import time
from typing import Any, Callable, Sequence
from urllib.parse import parse_qs, unquote, urlsplit
import uuid

from agentteam_adapters.base import AgentAdapter
from agentteam_adapters.session_store import validate_conversation_id
from agentteam_e2ee.pairing import PairingManager, validate_pair_envelope_params
from agentteam_proxy import MiniAppRegistry, ProcessSupervisor

from . import __version__
from ._conversations_routes import (
    build_conversations_list_payload, check_dm_conversation_access, prepare_pair_binding,
    rebind_conversation_session, unbind_conversation,
)
from ._documents_routes import dispatch_documents_local_route
from ._http_common import (
    CompanionThreadingHTTPServer, detect_lan_ip, error_response_tuple,
    json_response_tuple, parse_json_body, read_bounded_body,
)
from ._lan_devices import has_active_paired_devices, reset_adapter_session
from ._lan_media import handle_local_apps_route, handle_media_upload
from ._markdown_assets import ingest_markdown_blocks, resolve_optional_dir
from ._mcp_protocol import McpSessionStore, guard_mcp_http_request, handle_mcp_http
from ._mcp_tools import BridgeMcpDispatcher, InProcessBridgeFacade
from ._store_bindings import DEFAULT_CONVERSATION_ID, serialize_binding_public
from .config import (
    CompanionAuthError, CompanionConflictError, CompanionError, CompanionForbiddenError,
    CompanionNotFoundError, CompanionUnavailableError, CompanionValidationError, ConfigStore,
    check_duplicate_sensitive_headers, get_single_header,
)
from .documents_store import MAX_DOCUMENT_LOCAL_BODY_BYTES, DocumentStore, validate_doc_id
from .events_ingest import MAX_EVENT_BODY_BYTES, handle_local_event_ingest
from .index_rebuilder import IndexRebuilder
from .lan_server import LanServer
from .live_status import LiveStatusStore
from .protocol_v1 import MAX_JSON_BODY_BYTES, derive_reply_client_msg_id
from .qr_ascii import render_ascii_qr
from .session_coordinator import SingleSessionCoordinator
from .store import MAX_MEDIA_BYTES, CompanionStore
from .telemetry import ZeroPIITelemetry

_PROXY_FORBIDDEN_HEADERS: tuple[str, ...] = ("x-forwarded-for", "x-forwarded-host", "forwarded")
_CONV_DEL_RE = re.compile(r"^/local/v1/conversations/([^/]+)$")
_CLIENT_MSG_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9:._-]{0,95}$")


class LocalControlServer:
    """Loopback-only HTTP control plane for local agent CLI and hooks."""

    def __init__(
        self,
        *,
        host: str = "127.0.0.1",
        port: int = 47891,
        config_store: ConfigStore,
        store: CompanionStore,
        live_status: LiveStatusStore,
        pairing: PairingManager,
        adapter: AgentAdapter,
        lan_server: LanServer | None = None,
        miniapp_registry: MiniAppRegistry | None = None,
        supervisor: ProcessSupervisor | None = None,
        document_store: DocumentStore | None = None,
        coordinator: SingleSessionCoordinator | None = None,
        workspace_storage: Any = None,
        relay_runner: Any = None,
        telemetry: ZeroPIITelemetry | None = None,
        agent_display_name_override: str | None = None,
        adapter_override: str | None = None,
        mcp_enabled: bool = False,
        clock: Callable[[], float] = time.time,
    ) -> None:
        if host not in ("127.0.0.1", "::1"):
            raise ValueError(f"LocalControlServer forbids non-loopback host: {host!r}")
        self.host = host
        self.port = int(port)
        self.config_store = config_store
        self.store = store
        self.live_status = live_status
        self.pairing = pairing
        self.adapter = adapter
        self.lan_server = lan_server
        self.miniapp_registry = miniapp_registry
        self.supervisor = supervisor
        self.document_store = document_store
        self.workspace_storage = workspace_storage
        if coordinator is not None:
            self.coordinator = coordinator
            self._owns_coordinator = False
        elif lan_server is not None:
            self.coordinator = lan_server.coordinator
            self._owns_coordinator = False
        else:
            self.coordinator = SingleSessionCoordinator(adapter, telemetry=telemetry, clock=clock)
            self._owns_coordinator = True
        self.relay_runner = relay_runner
        self.telemetry = telemetry
        self._override_lock = threading.Lock()
        self._agent_display_name_override: str | None = agent_display_name_override
        self._adapter_override: str | None = adapter_override
        self.mcp_enabled: bool = bool(mcp_enabled)
        self._mcp_sessions = McpSessionStore()
        self._mcp_dispatcher = BridgeMcpDispatcher(InProcessBridgeFacade(self))
        self._clock = clock
        self._httpd: CompanionThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.bound_port: int = self.port

    def _effective_display_name(self, cfg: Any) -> str:
        with self._override_lock:
            ov = self._agent_display_name_override
        return ov if ov else cfg.agent_display_name

    def _effective_adapter(self, cfg: Any) -> str:
        with self._override_lock:
            ov = self._adapter_override
        return ov if ov else cfg.adapter

    def _guard_and_authenticate(self, headers: Any) -> None:
        for hdr in _PROXY_FORBIDDEN_HEADERS:
            if get_single_header(headers, hdr) is not None:
                raise CompanionForbiddenError(
                    "Proxy forwarding headers are forbidden on local control surface",
                    code="proxy_headers_forbidden",
                )
        check_duplicate_sensitive_headers(headers)
        token = get_single_header(headers, "x-agentteam-local-token")
        if not self.config_store.verify_local_token(token):
            raise CompanionAuthError("Invalid local control token", code="unauthorized")

    def _handle_pair_create(self, body: bytes) -> tuple[int, list[tuple[str, str]], bytes]:
        data = parse_json_body(body, allow_empty=True)
        ttl_sec = int(data["ttlSec"]) if data.get("ttlSec") is not None else 180
        raw_lan_host = data.get("lanHost")
        if raw_lan_host is not None and not isinstance(raw_lan_host, str):
            raise CompanionValidationError("lanHost must be a string", code="invalid_request")
        lan_host, cfg = (raw_lan_host or "").strip() or detect_lan_ip(), self.config_store.load()
        lan_port = int(self.lan_server.bound_port if self.lan_server is not None else cfg.lan_port)
        node_pub_raw = base64.b64decode(cfg.node_x25519_pub_b64.encode("ascii"), validate=True)
        host_label = socket.gethostname().split(".")[0] or "host"
        validate_pair_envelope_params(host=lan_host, port=lan_port, node_pub_raw=node_pub_raw, host_label=host_label)
        binding = prepare_pair_binding(
            self.store, self.adapter, data,
            eff_display_name=self._effective_display_name(cfg), eff_adapter=self._effective_adapter(cfg),
            telemetry=self.telemetry, workspace_storage=self.workspace_storage,
        )
        conv_id = str(binding["conversation_id"])
        revoked_pending_count = self.pairing.revoke_pending() if data.get("revokePending") is True else 0
        uri_label = str(binding["title"]) if conv_id != DEFAULT_CONVERSATION_ID else host_label
        ticket, fp, pair_uri = self.pairing.build_pair_envelope(
            host=lan_host, port=lan_port, node_pub_raw=node_pub_raw,
            host_label=uri_label, ttl_sec=ttl_sec, conversation_id=conv_id,
        )
        return json_response_tuple(
            201,
            {
                "ok": True, "pairCode": ticket.pair_code, "shortCode": ticket.short_code,
                "pairUri": pair_uri, "fp": fp, "expiresAtMs": ticket.expires_at_ms,
                "asciiQr": render_ascii_qr(pair_uri), "revokedPendingCount": revoked_pending_count,
                "conversationId": conv_id, "conversationTitle": str(binding["title"]),
                "binding": serialize_binding_public(binding, host_label=host_label),
            },
        )

    def _handle_devices_list(self) -> tuple[int, list[tuple[str, str]], bytes]:
        active_relay_did = self.relay_runner.active_device_id if self.relay_runner is not None else None
        items: list[dict[str, Any]] = []
        for dev in self.store.list_paired_devices():
            did = str(dev["device_id"])
            ws_cnt = self.lan_server.ws_registry.active_count_for_device(did) if self.lan_server is not None else 0
            items.append(
                {
                    "deviceId": did,
                    "deviceName": str(dev["device_name"]),
                    "status": str(dev["status"]),
                    "pairedAtMs": int(dev["paired_at_ms"]),
                    "lastSeenAtMs": int(dev["last_seen_at_ms"]),
                    "activeWsCount": ws_cnt,
                    "relayActive": bool(active_relay_did == did),
                }
            )
        return json_response_tuple(200, {"ok": True, "items": items})

    def _handle_devices_revoke(self, body: bytes) -> tuple[int, list[tuple[str, str]], bytes]:
        data = parse_json_body(body)
        device_id = str(data.get("deviceId") or "").strip()
        if not device_id:
            raise CompanionValidationError("deviceId is required")
        was_active = self.store.revoke_device(device_id)
        disconnected_ws = (
            self.lan_server.ws_registry.disconnect_device(device_id, reason="revoked")
            if self.lan_server is not None
            else 0
        )
        disconnected_relay = (
            bool(self.relay_runner.disconnect_device(device_id))
            if self.relay_runner is not None
            else False
        )
        if not has_active_paired_devices(self.store):
            reset_adapter_session(self.adapter)
            self.store.clear_binding_cli_session_id(None)
        return json_response_tuple(
            200,
            {
                "ok": True,
                "deviceId": device_id,
                "revoked": True,
                "wasActive": was_active,
                "disconnectedWs": disconnected_ws,
                "disconnectedRelay": disconnected_relay,
            },
        )

    def _handle_devices_revoke_all(self, body: bytes) -> tuple[int, list[tuple[str, str]], bytes]:
        parse_json_body(body, allow_empty=True)
        revoked_ids = self.store.revoke_all_devices()
        disconnected_ws = (
            self.lan_server.ws_registry.disconnect_all(reason="revoked")
            if self.lan_server is not None
            else 0
        )
        disconnected_relay = (
            bool(self.relay_runner.disconnect_all())
            if self.relay_runner is not None
            else False
        )
        reset_adapter_session(self.adapter)
        self.store.clear_binding_cli_session_id(None)
        return json_response_tuple(
            200,
            {
                "ok": True, "revokedCount": len(revoked_ids), "revokedDeviceIds": revoked_ids,
                "disconnectedWs": disconnected_ws, "disconnectedRelay": disconnected_relay,
            },
        )

    def _handle_session_reset(self, body: bytes) -> tuple[int, list[tuple[str, str]], bytes]:
        data = parse_json_body(body, allow_empty=True)
        raw_conv = data.get("conversationId")
        conv_id: str | None = None
        if raw_conv is not None:
            try:
                validate_conversation_id(raw_conv)
            except ValueError as exc:
                raise CompanionValidationError(str(exc), code="invalid_request") from exc
            conv_id = self._check_conv(raw_conv)
        reset_adapter_session(self.adapter, conversation_id=conv_id)
        self.store.clear_binding_cli_session_id(conv_id)
        return json_response_tuple(200, {"ok": True, "reset": True, "conversationId": conv_id})

    def _check_conv(self, raw_conv: Any, *, require_active: bool = True) -> str:
        eff = str(raw_conv or DEFAULT_CONVERSATION_ID).strip() or DEFAULT_CONVERSATION_ID
        return check_dm_conversation_access(
            self.store, eff, require_active=require_active, adapter=self.adapter, telemetry=self.telemetry
        )

    def _handle_session_status(self, query: dict[str, list[str]]) -> tuple[int, list[tuple[str, str]], bytes]:
        conv_id = self._check_conv((query.get("conversationId") or [DEFAULT_CONVERSATION_ID])[0])
        return json_response_tuple(200, self.coordinator.get_status(conv_id))

    def _handle_session_handoff(self, body: bytes) -> tuple[int, list[tuple[str, str]], bytes]:
        data = parse_json_body(body, allow_empty=True)
        conv_id = self._check_conv(data.get("conversationId"))
        grace_raw = data.get("graceSec", 10.0)
        try:
            grace_sec = float(grace_raw)
        except (TypeError, ValueError) as exc:
            raise CompanionValidationError("graceSec must be numeric") from exc
        reason = str(data.get("reason") or "")[:200]
        return json_response_tuple(200, self.coordinator.handoff(conv_id, grace_sec=grace_sec, reason=reason))

    def _handle_session_reclaim(self, body: bytes) -> tuple[int, list[tuple[str, str]], bytes]:
        data = parse_json_body(body, allow_empty=True)
        conv_id = self._check_conv(data.get("conversationId"))
        raw_sid = data.get("cliSessionId")
        cli_sid = str(raw_sid).strip() if raw_sid is not None else None
        out = self.coordinator.reclaim(conv_id, cli_session_id=cli_sid)
        if cli_sid:
            self.store.update_binding_cli_session_id(conv_id, cli_sid, ignore_missing=True)
        return json_response_tuple(200, out)

    def _handle_session_rebind(self, body: bytes) -> tuple[int, list[tuple[str, str]], bytes]:
        data = parse_json_body(body)
        return json_response_tuple(200, rebind_conversation_session(
            self.store, self.adapter, data.get("conversationId") or DEFAULT_CONVERSATION_ID,
            data.get("cliSessionId"), telemetry=self.telemetry,
        ))

    def _handle_patch_config(self, body: bytes) -> tuple[int, list[tuple[str, str]], bytes]:
        data = parse_json_body(body)
        updated = self.config_store.update_config(
            agent_display_name=data["agentDisplayName"] if "agentDisplayName" in data else None,
            relay_url=data["relayUrl"] if "relayUrl" in data else None,
            relay_token=data["relayToken"] if "relayToken" in data else None,
        )
        if "agentDisplayName" in data:
            with self._override_lock:
                self._agent_display_name_override = None
            if self.lan_server is not None:
                clear_fn = getattr(self.lan_server, "clear_display_name_override", None)
                if callable(clear_fn):
                    clear_fn()
                self.lan_server.broadcast_ws_event(
                    {
                        "type": "config_updated",
                        "nodeId": updated.node_id,
                        "agentDisplayName": updated.agent_display_name,
                    }
                )
        return json_response_tuple(
            200,
            {
                "ok": True,
                "nodeId": updated.node_id,
                "agentDisplayName": updated.agent_display_name,
            },
        )

    def _handle_send(self, body: bytes) -> tuple[int, list[tuple[str, str]], bytes]:
        data = parse_json_body(body)
        blocks = data.get("blocks")
        if blocks is None and isinstance(data.get("text"), str) and data["text"].strip():
            blocks = [{"type": "markdown_text", "payload": {"text": data["text"], "format": "markdown"}}]
        if not isinstance(blocks, list) or not blocks:
            raise CompanionValidationError("blocks must be a non-empty array")
        sender_role = str(data.get("senderRole") or "assistant").strip()
        if sender_role not in ("assistant", "system"):
            raise CompanionValidationError("senderRole must be assistant or system")
        conv_id = self._check_conv(data.get("conversationId"))
        if self.workspace_storage is not None:
            self.workspace_storage.resolve_for_conversation(conv_id, require_ready=True)
        base_dir = resolve_optional_dir(data.get("baseDir"), "baseDir")
        asset_root = resolve_optional_dir(data.get("assetRoot"), "assetRoot")
        blocks, embedded_assets = ingest_markdown_blocks(
            blocks, store=self.store, base_dir=base_dir, allowed_root=asset_root,
            conversation_id=(conv_id if self.workspace_storage is not None else None),
        )
        invocation_id = str(data.get("invocationId") or "").strip()
        if invocation_id and self.lan_server is not None:
            slot = self.lan_server.get_settlement_slot(invocation_id)
            if slot is not None and not slot.try_settle("async"):
                raise CompanionConflictError("Turn already settled synchronously", code="cas_conflict")

        cfg = self.config_store.load()
        reply_to_msg_id = str(data.get("replyToMsgId") or "").strip() or None
        raw_cmid = str(data.get("clientMsgId") or "").strip()
        if raw_cmid:
            if _CLIENT_MSG_ID_RE.fullmatch(raw_cmid) is None:
                raise CompanionValidationError("Invalid clientMsgId format", code="invalid_request")
            client_msg_id = raw_cmid
        elif reply_to_msg_id:
            client_msg_id = derive_reply_client_msg_id(reply_to_msg_id)
        else:
            prefix = "sys" if sender_role == "system" else "reply"
            client_msg_id = f"{prefix}:{uuid.uuid4().hex[:16]}"

        meta: dict[str, Any] = {}
        if data.get("noVoice") is True:
            meta["noVoice"] = True
        sender_id = "system" if sender_role == "system" else f"agent:{cfg.node_id}"
        res = self.store.append_message(
            conversation_id=conv_id,
            sender_id=sender_id,
            sender_role=sender_role,
            client_msg_id=client_msg_id,
            blocks=blocks,
            delivery_state="delivered",
            reply_to_msg_id=reply_to_msg_id,
            meta=meta or None,
        )
        sent_ws = self.lan_server.emit_sync_hint(res.latest_seq, conversation_id=conv_id) if self.lan_server is not None else 0
        if sent_ws == 0 and self.relay_runner is not None:
            wakeup_fn = getattr(self.relay_runner, "notify_wakeup", None)
            if callable(wakeup_fn):
                try:
                    wakeup_fn(conversation_id=conv_id, latest_seq=res.latest_seq)
                except Exception:
                    pass
        return json_response_tuple(
            201,
            {
                "ok": True,
                "deduplicated": res.deduplicated,
                "message": res.envelope,
                "latestSeq": res.latest_seq,
                "syncCursor": str(res.latest_seq),
                "embeddedAssets": embedded_assets,
            },
        )

    def _handle_status(self, body: bytes) -> tuple[int, list[tuple[str, str]], bytes]:
        data = parse_json_body(body)
        conv_id = self._check_conv(data.get("conversationId"))
        snap = self.live_status.update_status(
            phase=str(data.get("phase") or ""),
            activity=str(data.get("activity") or ""),
            detail=str(data.get("detail") or ""),
            ttl_sec=data.get("ttlSec"),
            tool_name=str(data.get("toolName") or ""),
            pid=data.get("pid"),
            conversation_id=conv_id,
        )
        if self.lan_server is not None:
            self.lan_server.broadcast_ws_event(
                {"type": "live_status_updated", "conversationId": conv_id, "phase": snap["phase"]}
            )
        return json_response_tuple(200, snap)

    def _handle_subagent(self, body: bytes) -> tuple[int, list[tuple[str, str]], bytes]:
        data = parse_json_body(body)
        conv_id = self._check_conv(data.get("conversationId"))
        rec = self.live_status.upsert_subagent(
            subagent_id=str(data.get("id") or ""),
            role=str(data.get("role") or ""),
            status=str(data.get("status") or ""),
            activity=str(data.get("activity") or ""),
            detail=str(data.get("detail") or ""),
            type_name=str(data.get("typeName") or "subagent"),
            model_label=str(data.get("model") or data.get("modelLabel") or ""),
            workspace_mode=str(data.get("workspaceMode") or ""),
            workspace_label=str(data.get("workspaceLabel") or ""),
            worktree_name=str(data.get("worktreeName") or ""),
            git_branch=str(data.get("branch") or data.get("gitBranch") or ""),
            depth=data.get("depth"),
            parent_id=str(data.get("parentId") or ""),
            parent_role=str(data.get("parentRole") or ""),
            tool_name=str(data.get("toolName") or ""),
            pid=data.get("pid"),
            conversation_id=conv_id,
        )
        if self.lan_server is not None:
            self.lan_server.broadcast_ws_event(
                {"type": "live_status_updated", "conversationId": conv_id, "subagentId": rec["id"]}
            )
        return json_response_tuple(200, {"ok": True, "item": rec})

    def _handle_apps(
        self, method: str, path: str, body: bytes, *, query: dict[str, list[str]] | None = None, headers: Any = None
    ) -> tuple[int, list[tuple[str, str]], bytes]:
        return handle_local_apps_route(
            method, path, query or {}, headers or (), body,
            workspace_storage=self.workspace_storage,
            miniapp_registry=self.miniapp_registry,
            supervisor=self.supervisor,
        )

    def _handle_session_bind(self, body: bytes) -> tuple[int, list[tuple[str, str]], bytes]:
        if self.workspace_storage is None:
            raise CompanionUnavailableError("Workspace storage unavailable", code="service_unavailable")
        data = parse_json_body(body)
        cfg = self.config_store.load()
        created, binding = self.workspace_storage.bind_conversation(
            data, eff_display_name=self._effective_display_name(cfg),
            eff_adapter=self._effective_adapter(cfg), adapter=self.adapter,
        )
        return json_response_tuple(201 if created else 200, {"ok": True, "created": created, "binding": binding})

    def _handle_session_config(self, query: dict[str, list[str]]) -> tuple[int, list[tuple[str, str]], bytes]:
        if self.workspace_storage is None:
            raise CompanionUnavailableError("Workspace storage unavailable", code="service_unavailable")
        all_flag = str((query.get("all") or [""])[0]).strip().lower() in ("1", "true", "yes")
        raw_cid = (query.get("conversationId") or [None])[0]
        return json_response_tuple(
            200, self.workspace_storage.get_session_config(conversation_id=raw_cid, all_bindings=all_flag)
        )

    def _handle_index_rebuild(self, body: bytes) -> tuple[int, list[tuple[str, str]], bytes]:
        data = parse_json_body(body, allow_empty=True)
        rep = IndexRebuilder(self.config_store.data_dir, clock=self._clock, telemetry=self.telemetry).rebuild(
            strict=bool(data.get("strict", False)), trigger="api_manual", store=self.store
        )
        return json_response_tuple(200, rep.to_dict())

    def _handle_health(self) -> tuple[int, list[tuple[str, str]], bytes]:
        self.store.health_check()
        cfg = self.config_store.load()
        if self.workspace_storage is not None:
            managed_count = self.workspace_storage.total_running_managed_apps()
            ws_hlth = self.workspace_storage.health_summary()
        else:
            managed_count = (
                sum(1 for st in self.supervisor.list_statuses() if getattr(st, "state", "") == "running")
                if (self.supervisor is not None and hasattr(self.supervisor, "list_statuses"))
                else 0
            )
            ws_hlth = {"indexStatus": "ready", "boundWorkspacesCount": 0, "degradedWorkspacesCount": 0}
        relay_state = "disconnected"
        if self.relay_runner is not None:
            raw_st = str(getattr(self.relay_runner, "state", "disconnected"))
            relay_state = "disconnected" if raw_st == "disabled" else raw_st
        paired_count = sum(1 for d in self.store.list_paired_devices() if d.get("status") == "active")
        return json_response_tuple(
            200,
            {
                "ok": True, "version": __version__, "mcpEnabled": self.mcp_enabled,
                "nodeId": cfg.node_id, "agentDisplayName": self._effective_display_name(cfg),
                "adapter": self._effective_adapter(cfg),
                "lanPort": self.lan_server.bound_port if self.lan_server is not None else cfg.lan_port,
                "controlPort": self.bound_port, "relayState": relay_state,
                "managedAppsCount": managed_count, "pairedDevicesCount": paired_count,
                "activeConversationsCount": self.store.count_active_bindings(),
                **ws_hlth,
            },
        )

    def _handle_mcp(self, method: str, headers: Any, body: bytes) -> tuple[int, list[tuple[str, str]], bytes]:
        return handle_mcp_http(
            method,
            headers,
            body,
            mcp_enabled=self.mcp_enabled,
            sessions=self._mcp_sessions,
            dispatcher=self._mcp_dispatcher,
        )

    def _dispatch(
        self,
        method: str,
        path_and_query: str,
        headers: Any,
        body: bytes,
    ) -> tuple[int, list[tuple[str, str]], bytes]:
        try:
            self._guard_and_authenticate(headers)
            split = urlsplit(path_and_query)
            path = split.path
            query = parse_qs(split.query, keep_blank_values=False)
            upper = method.upper()

            if upper == "GET" and path == "/local/v1/health":
                return self._handle_health()
            if upper == "POST" and path == "/local/v1/pair/create":
                return self._handle_pair_create(body)
            if upper == "GET" and path == "/local/v1/devices":
                return self._handle_devices_list()
            if upper == "POST" and path == "/local/v1/devices/revoke":
                return self._handle_devices_revoke(body)
            if upper == "POST" and path == "/local/v1/devices/revoke-all":
                return self._handle_devices_revoke_all(body)
            if upper == "GET" and path == "/local/v1/conversations":
                cfg = self.config_store.load()
                return json_response_tuple(200, build_conversations_list_payload(
                    self.store, self.live_status, self.coordinator, node_id=cfg.node_id,
                    default_adapter=self._effective_adapter(cfg), workspace_storage=self.workspace_storage,
                ))
            m_cdel = _CONV_DEL_RE.fullmatch(path)
            if m_cdel and upper == "DELETE":
                return json_response_tuple(200, unbind_conversation(
                    self.store, self.live_status, self.coordinator, self.adapter,
                    unquote(m_cdel.group(1)), lan_server=self.lan_server,
                    telemetry=self.telemetry, workspace_storage=self.workspace_storage,
                ))
            if upper == "POST" and path == "/local/v1/session/bind":
                return self._handle_session_bind(body)
            if upper == "GET" and path == "/local/v1/session/config":
                return self._handle_session_config(query)
            if upper == "POST" and path == "/local/v1/index/rebuild":
                return self._handle_index_rebuild(body)
            if upper == "POST" and path == "/local/v1/session/rebind":
                return self._handle_session_rebind(body)
            if upper == "POST" and path == "/local/v1/session/reset":
                return self._handle_session_reset(body)
            if upper == "GET" and path == "/local/v1/session/status":
                return self._handle_session_status(query)
            if upper == "POST" and path == "/local/v1/session/handoff":
                return self._handle_session_handoff(body)
            if upper == "POST" and path == "/local/v1/session/reclaim":
                return self._handle_session_reclaim(body)
            if upper == "POST" and path == "/local/v1/events/ingest":
                return handle_local_event_ingest(self.store, self.coordinator, body)
            if upper == "POST" and path == "/local/v1/media":
                return handle_media_upload(self.store, headers, body, query=query, workspace_storage=self.workspace_storage)
            if upper == "PATCH" and path == "/local/v1/config":
                return self._handle_patch_config(body)
            if upper == "POST" and path == "/local/v1/send":
                return self._handle_send(body)
            if upper == "POST" and path == "/local/v1/status":
                return self._handle_status(body)
            if upper == "POST" and path == "/local/v1/subagent":
                return self._handle_subagent(body)
            if path == "/local/v1/apps" or path.startswith("/local/v1/apps/"):
                return self._handle_apps(upper, path, body, query=query, headers=headers)
            if path == "/local/v1/documents" or path.startswith("/local/v1/documents/"):
                hdr_pairs = list(headers.items()) if hasattr(headers, "items") else list(headers or ())
                doc_resp = dispatch_documents_local_route(
                    self.document_store, upper, path, query, body, validate_doc_id_fn=validate_doc_id,
                    media_store=self.store, headers=hdr_pairs, workspace_storage=self.workspace_storage,
                )
                if doc_resp is not None:
                    return doc_resp
            if upper == "GET" and path == "/local/v1/inbox/pull":
                wait_sec = max(0.0, min(60.0, float((query.get("timeout") or ["25"])[0])))
                raw_cid = (query.get("conversationId") or [None])[0]
                conv_id = self._check_conv(raw_cid) if raw_cid else None
                pull_fn = getattr(self.adapter, "pull", None)
                items = (pull_fn(wait_sec=wait_sec, conversation_id=conv_id) if conv_id else pull_fn(wait_sec=wait_sec)) if callable(pull_fn) else []
                return json_response_tuple(200, {"ok": True, "items": items})
            if upper == "POST" and path == "/local/v1/inbox/ack":
                data = parse_json_body(body)
                inv_id = str(data.get("invocationId") or "").strip()
                if not inv_id:
                    raise CompanionValidationError("invocationId is required")
                ack_fn = getattr(self.adapter, "ack", None)
                acked = bool(ack_fn(inv_id)) if callable(ack_fn) else False
                return json_response_tuple(200, {"ok": True, "acked": acked})

            raise CompanionNotFoundError("Control endpoint not found", code="not_found")
        except Exception as exc:
            return error_response_tuple(exc)

    def _make_handler(self) -> type[BaseHTTPRequestHandler]:
        owner = self

        class _ControlHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt: str, *args: Any) -> None:
                return None

            def _send_raw(self, status: int, headers: Sequence[tuple[str, str]], body: bytes) -> None:
                self.send_response(status)
                for k, v in headers:
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Connection", "close")
                self.end_headers()
                if self.command != "HEAD" and body:
                    self.wfile.write(body)

            def _handle_any(self) -> None:
                try:
                    split = urlsplit(self.path)
                    if split.path == "/mcp":
                        guard_mcp_http_request(
                            self.headers,
                            bound_port=owner.bound_port,
                            verify_token=owner.config_store.verify_local_token,
                        )
                        body = read_bounded_body(self.rfile, self.headers, max_bytes=MAX_JSON_BODY_BYTES)
                        st, hdrs, raw = owner._handle_mcp(self.command, self.headers, body)
                        self._send_raw(st, hdrs, raw)
                        return
                    owner._guard_and_authenticate(self.headers)
                    if split.path == "/local/v1/media" and self.command == "POST":
                        max_body = MAX_MEDIA_BYTES + 10 * 1024 * 1024
                    elif split.path == "/local/v1/documents" and self.command == "POST":
                        max_body = MAX_DOCUMENT_LOCAL_BODY_BYTES
                    elif split.path == "/local/v1/events/ingest" and self.command == "POST":
                        max_body = MAX_EVENT_BODY_BYTES
                    else:
                        max_body = MAX_JSON_BODY_BYTES
                    body = read_bounded_body(self.rfile, self.headers, max_bytes=max_body)
                except Exception as exc:
                    st, hdrs, raw = error_response_tuple(exc)
                    self._send_raw(st, hdrs, raw)
                    return
                st, hdrs, raw = owner._dispatch(self.command, self.path, self.headers, body)
                self._send_raw(st, hdrs, raw)

            do_GET = _handle_any
            do_POST = _handle_any
            do_PATCH = _handle_any
            do_DELETE = _handle_any

        return _ControlHandler

    def start(self) -> tuple[str, int]:
        self._httpd = CompanionThreadingHTTPServer((self.host, self.port), self._make_handler())
        bound_host, bound_port = self._httpd.server_address[:2]
        self.bound_port = int(bound_port)
        self._thread = threading.Thread(
            target=self._httpd.serve_forever,
            kwargs={"poll_interval": 0.1},
            name="agentteam-local-control",
            daemon=True,
        )
        self._thread.start()
        return str(bound_host), self.bound_port

    def stop(self) -> None:
        if self._owns_coordinator:
            self.coordinator.stop()
        if self._httpd is not None:
            self._httpd.shutdown()
            self._httpd.server_close()
            self._httpd = None
        if self._thread is not None:
            self._thread.join(timeout=3.0)
            self._thread = None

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
from agentteam_e2ee.pairing import PairingManager
from agentteam_proxy import MiniAppRegistry, ProcessSupervisor

from . import __version__
from ._http_common import (
    CompanionThreadingHTTPServer,
    detect_lan_ip,
    error_response_tuple,
    json_response_tuple,
    parse_json_body,
    read_bounded_body,
)
from ._lan_devices import has_active_paired_devices, reset_adapter_session
from ._lan_media import handle_media_upload
from ._markdown_assets import ingest_markdown_blocks, resolve_optional_dir
from ._mcp_protocol import McpSessionStore, guard_mcp_http_request, handle_mcp_http
from ._mcp_tools import BridgeMcpDispatcher, InProcessBridgeFacade
from .config import (
    CompanionAuthError,
    CompanionConflictError,
    CompanionError,
    CompanionForbiddenError,
    CompanionNotFoundError,
    CompanionUnavailableError,
    CompanionValidationError,
    ConfigStore,
    check_duplicate_sensitive_headers,
    get_single_header,
)
from .lan_server import LanServer
from .documents_store import MAX_DOCUMENT_LOCAL_BODY_BYTES, DocumentStore, handle_documents_local_route
from .events_ingest import MAX_EVENT_BODY_BYTES, handle_local_event_ingest
from .live_status import LiveStatusStore
from .protocol_v1 import MAX_JSON_BODY_BYTES, derive_reply_client_msg_id
from .qr_ascii import render_ascii_qr
from .session_coordinator import SingleSessionCoordinator
from .store import MAX_MEDIA_BYTES, CompanionStore
from .telemetry import ZeroPIITelemetry

_PROXY_FORBIDDEN_HEADERS: tuple[str, ...] = ("x-forwarded-for", "x-forwarded-host", "forwarded")
_APP_DEL_RE = re.compile(r"^/local/v1/apps/([^/]+)$")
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
        if coordinator is not None:
            self.coordinator = coordinator
            self._owns_coordinator = False
        elif lan_server is not None:
            self.coordinator = lan_server.coordinator
            self._owns_coordinator = False
        else:
            self.coordinator = SingleSessionCoordinator(adapter, clock=clock)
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
        ttl_raw = data.get("ttlSec")
        ttl_sec = int(ttl_raw) if ttl_raw is not None else 180
        lan_host = str(data.get("lanHost") or "").strip() or detect_lan_ip()
        revoke_pending = data.get("revokePending") is True
        revoked_pending_count = self.pairing.revoke_pending() if revoke_pending else 0
        cfg = self.config_store.load()
        lan_port = self.lan_server.bound_port if self.lan_server is not None else cfg.lan_port
        node_pub_raw = base64.b64decode(cfg.node_x25519_pub_b64.encode("ascii"), validate=True)
        host_label = socket.gethostname().split(".")[0] or "host"
        ticket, fp, pair_uri = self.pairing.build_pair_envelope(
            host=lan_host,
            port=int(lan_port),
            node_pub_raw=node_pub_raw,
            host_label=host_label,
            ttl_sec=ttl_sec,
        )
        ascii_qr = render_ascii_qr(pair_uri)
        return json_response_tuple(
            201,
            {
                "ok": True,
                "pairCode": ticket.pair_code,
                "shortCode": ticket.short_code,
                "pairUri": pair_uri,
                "fp": fp,
                "expiresAtMs": ticket.expires_at_ms,
                "asciiQr": ascii_qr,
                "revokedPendingCount": revoked_pending_count,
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
        return json_response_tuple(
            200,
            {
                "ok": True,
                "revokedCount": len(revoked_ids),
                "revokedDeviceIds": revoked_ids,
                "disconnectedWs": disconnected_ws,
                "disconnectedRelay": disconnected_relay,
            },
        )

    def _handle_session_reset(self, body: bytes) -> tuple[int, list[tuple[str, str]], bytes]:
        data = parse_json_body(body, allow_empty=True)
        raw_conv = data.get("conversationId")
        conv_id: str | None = None
        if raw_conv is not None:
            try:
                conv_id = validate_conversation_id(raw_conv)
            except ValueError as exc:
                raise CompanionValidationError(str(exc), code="invalid_request") from exc
        reset_adapter_session(self.adapter, conversation_id=conv_id)
        return json_response_tuple(
            200,
            {"ok": True, "reset": True, "conversationId": conv_id},
        )

    def _handle_session_status(self, query: dict[str, list[str]]) -> tuple[int, list[tuple[str, str]], bytes]:
        conv_id = str((query.get("conversationId") or ["dm:default"])[0] or "dm:default").strip() or "dm:default"
        if conv_id != "dm:default":
            raise CompanionForbiddenError("Only dm:default conversation is permitted", code="forbidden_conversation_prefix")
        return json_response_tuple(200, self.coordinator.get_status(conv_id))

    def _handle_session_handoff(self, body: bytes) -> tuple[int, list[tuple[str, str]], bytes]:
        data = parse_json_body(body, allow_empty=True)
        conv_id = str(data.get("conversationId") or "dm:default").strip() or "dm:default"
        if conv_id != "dm:default":
            raise CompanionForbiddenError("Only dm:default conversation is permitted", code="forbidden_conversation_prefix")
        grace_raw = data.get("graceSec", 10.0)
        try:
            grace_sec = float(grace_raw)
        except (TypeError, ValueError) as exc:
            raise CompanionValidationError("graceSec must be numeric") from exc
        reason = str(data.get("reason") or "")[:200]
        return json_response_tuple(200, self.coordinator.handoff(conv_id, grace_sec=grace_sec, reason=reason))

    def _handle_session_reclaim(self, body: bytes) -> tuple[int, list[tuple[str, str]], bytes]:
        data = parse_json_body(body, allow_empty=True)
        conv_id = str(data.get("conversationId") or "dm:default").strip() or "dm:default"
        if conv_id != "dm:default":
            raise CompanionForbiddenError("Only dm:default conversation is permitted", code="forbidden_conversation_prefix")
        raw_sid = data.get("cliSessionId")
        cli_sid = str(raw_sid).strip() if raw_sid is not None else None
        return json_response_tuple(200, self.coordinator.reclaim(conv_id, cli_session_id=cli_sid))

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
        if not isinstance(blocks, list) or not blocks:
            raise CompanionValidationError("blocks must be a non-empty array")
        sender_role = str(data.get("senderRole") or "assistant").strip()
        if sender_role not in ("assistant", "system"):
            raise CompanionValidationError("senderRole must be assistant or system")
        base_dir = resolve_optional_dir(data.get("baseDir"), "baseDir")
        asset_root = resolve_optional_dir(data.get("assetRoot"), "assetRoot")
        blocks, embedded_assets = ingest_markdown_blocks(
            blocks, store=self.store, base_dir=base_dir, allowed_root=asset_root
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
            conversation_id="dm:default",
            sender_id=sender_id,
            sender_role=sender_role,
            client_msg_id=client_msg_id,
            blocks=blocks,
            delivery_state="delivered",
            reply_to_msg_id=reply_to_msg_id,
            meta=meta or None,
        )
        sent_ws = self.lan_server.emit_sync_hint(res.latest_seq) if self.lan_server is not None else 0
        if sent_ws == 0 and self.relay_runner is not None:
            wakeup_fn = getattr(self.relay_runner, "notify_wakeup", None)
            if callable(wakeup_fn):
                try:
                    wakeup_fn(conversation_id="dm:default", latest_seq=res.latest_seq)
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
        snap = self.live_status.update_status(
            phase=str(data.get("phase") or ""),
            activity=str(data.get("activity") or ""),
            detail=str(data.get("detail") or ""),
            ttl_sec=data.get("ttlSec"),
            tool_name=str(data.get("toolName") or ""),
            pid=data.get("pid"),
        )
        if self.lan_server is not None:
            self.lan_server.broadcast_ws_event({"type": "live_status_updated", "phase": snap["phase"]})
        return json_response_tuple(200, snap)

    def _handle_subagent(self, body: bytes) -> tuple[int, list[tuple[str, str]], bytes]:
        data = parse_json_body(body)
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
        )
        if self.lan_server is not None:
            self.lan_server.broadcast_ws_event({"type": "live_status_updated", "subagentId": rec["id"]})
        return json_response_tuple(200, {"ok": True, "item": rec})

    def _handle_apps(self, method: str, path: str, body: bytes) -> tuple[int, list[tuple[str, str]], bytes]:
        if self.miniapp_registry is None:
            raise CompanionUnavailableError("Mini-app registry unavailable", code="service_unavailable")
        if path == "/local/v1/apps":
            if method == "GET":
                items = []
                for spec in self.miniapp_registry.list_apps():
                    entry: dict[str, Any] = {
                        "id": spec.id,
                        "title": spec.title,
                        "subtitle": spec.subtitle,
                        "icon": spec.icon,
                        "mode": spec.mode,
                        "state": "static" if spec.mode == "static" else "unmanaged",
                    }
                    if self.supervisor is not None and spec.mode == "proxy" and spec.start_cmd:
                        entry["state"] = self.supervisor.get_status(spec.id).state
                    items.append(entry)
                return json_response_tuple(200, {"ok": True, "items": items})
            if method == "POST":
                data = parse_json_body(body)
                spec = self.miniapp_registry.register_app(data, overwrite=True)
                return json_response_tuple(
                    201,
                    {"ok": True, "app": {"id": spec.id, "title": spec.title, "mode": spec.mode}},
                )
        m_del = _APP_DEL_RE.fullmatch(path)
        if m_del and method == "DELETE":
            app_id = unquote(m_del.group(1))
            if self.supervisor is not None:
                self.supervisor.stop_app(app_id)
            removed = self.miniapp_registry.remove_app(app_id)
            return json_response_tuple(200, {"ok": True, "deleted": removed, "id": app_id})
        raise CompanionNotFoundError("Not found", code="not_found")

    def _handle_health(self) -> tuple[int, list[tuple[str, str]], bytes]:
        cfg = self.config_store.load()
        managed_count = 0
        if self.supervisor is not None and hasattr(self.supervisor, "list_statuses"):
            managed_count = sum(
                1 for st in self.supervisor.list_statuses() if getattr(st, "state", "") == "running"
            )
        relay_state = "disconnected"
        if self.relay_runner is not None:
            raw_st = str(getattr(self.relay_runner, "state", "disconnected"))
            relay_state = "disconnected" if raw_st == "disabled" else raw_st
        paired_count = sum(1 for d in self.store.list_paired_devices() if d.get("status") == "active")
        return json_response_tuple(
            200,
            {
                "ok": True,
                "version": __version__,
                "mcpEnabled": self.mcp_enabled,
                "nodeId": cfg.node_id,
                "agentDisplayName": self._effective_display_name(cfg),
                "adapter": self._effective_adapter(cfg),
                "lanPort": self.lan_server.bound_port if self.lan_server is not None else cfg.lan_port,
                "controlPort": self.bound_port,
                "relayState": relay_state,
                "managedAppsCount": managed_count,
                "pairedDevicesCount": paired_count,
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
                return handle_media_upload(self.store, headers, body)
            if upper == "PATCH" and path == "/local/v1/config":
                return self._handle_patch_config(body)
            if upper == "POST" and path == "/local/v1/send":
                return self._handle_send(body)
            if upper == "POST" and path == "/local/v1/status":
                return self._handle_status(body)
            if upper == "POST" and path == "/local/v1/subagent":
                return self._handle_subagent(body)
            if path == "/local/v1/apps" or path.startswith("/local/v1/apps/"):
                return self._handle_apps(upper, path, body)
            if path == "/local/v1/documents" or path.startswith("/local/v1/documents/"):
                doc_resp = handle_documents_local_route(
                    self.document_store, upper, path, query, body, media_store=self.store
                )
                if doc_resp is not None:
                    return doc_resp
            if upper == "GET" and path == "/local/v1/inbox/pull":
                timeout_raw = (query.get("timeout") or ["25"])[0]
                wait_sec = max(0.0, min(60.0, float(timeout_raw)))
                pull_fn = getattr(self.adapter, "pull", None)
                items = pull_fn(wait_sec=wait_sec) if callable(pull_fn) else []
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

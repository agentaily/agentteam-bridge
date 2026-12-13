"""Companion LAN HTTP/WebSocket surface (:47890) with TD-075 IM, pairing, media, and miniapps."""
from __future__ import annotations

import base64
import hashlib
from http.server import BaseHTTPRequestHandler
import re
import socket
import threading
import time
from typing import Any, Callable, Mapping, Sequence
from urllib.parse import parse_qs, unquote, urlsplit
import uuid

from agentteam_adapters.base import AdapterDeliveryAck, AgentAdapter, InboundTurnTask, TurnSettlementSlot
from agentteam_e2ee.crypto import E2EEError
from agentteam_e2ee.pairing import PairingManager, compute_node_pub_fp16
from agentteam_proxy import (
    MiniAppRegistry,
    ProcessSupervisor,
    ReverseProxyEngine,
    StaticAppServer,
)

from ._conversations_routes import (
    build_conversations_list_payload, check_dm_conversation_access, rename_conversation,
    resolve_redeem_binding, unbind_conversation,
)
from ._documents_routes import dispatch_documents_lan_route
from ._http_common import (
    CompanionThreadingHTTPServer, compute_ws_accept_key, encode_ws_frame, encode_ws_text_json,
    error_response_tuple, json_response_tuple, parse_json_body, read_bounded_body, read_ws_frame_sync,
)
from ._lan_devices import WsClientRegistry, handle_device_self_revoke, reset_adapter_session
from ._lan_media import (
    dispatch_resource_route, extract_quoted_ref, extract_request_conversation_id, extract_text_from_blocks,
    handle_list_apps, handle_miniapp_http_virtual, resolve_inbound_media_paths, resolve_miniapp_request,
)
from ._store_bindings import DEFAULT_CONVERSATION_ID, serialize_binding_public
from ._turn_delivery import TurnDeliveryBridge
from .documents_store import DocumentStore, validate_doc_id
from .events_ingest import MAX_EVENT_BODY_BYTES, SlidingWindowRateLimiter, handle_lan_event_ingest
from .session_coordinator import SingleSessionCoordinator
from .config import (
    CompanionAuthError, CompanionConflictError, CompanionError, CompanionForbiddenError,
    CompanionNotFoundError, CompanionValidationError, ConfigStore, check_duplicate_sensitive_headers,
    get_single_header, mint_lan_token, verify_lan_token,
)
from .live_status import LiveStatusStore
from .protocol_v1 import (
    DEFAULT_SYNC_LIMIT, MAX_JSON_BODY_BYTES, PROTOCOL_VERSION_V2, SCHEMA_VERSION,
    ProtocolValidationError, check_protocol_version_header, compute_request_sha256,
    validate_inbound_message_request, validate_sync_hint,
)
from .store import MAX_MEDIA_BYTES, CompanionStore, SingleflightGate
from .telemetry import ZeroPIITelemetry

_CONV_ROUTE_RE = re.compile(r"^/api/v1/conversations/([^/]+)/(sync|history|messages|reset|unbind)$")
_CONV_ITEM_RE = re.compile(r"^/api/v1/conversations/([^/]+)$")
_CONV_MSG_MUT_RE = re.compile(r"^/api/v1/conversations/([^/]+)/messages/([^/]+)/(recall|form-submit)$")


class LanServer:
    """Client-facing LAN HTTP/WS server (:47890) with virtual request dispatch for RelayClient."""

    def __init__(
        self,
        *,
        host: str = "0.0.0.0",
        port: int = 47890,
        config_store: ConfigStore,
        store: CompanionStore,
        live_status: LiveStatusStore,
        pairing: PairingManager,
        adapter: AgentAdapter,
        miniapp_registry: MiniAppRegistry | None = None,
        static_server: StaticAppServer | None = None,
        document_store: DocumentStore | None = None,
        reverse_proxy: ReverseProxyEngine | None = None,
        supervisor: ProcessSupervisor | None = None,
        coordinator: SingleSessionCoordinator | None = None,
        workspace_storage: Any = None,
        telemetry: ZeroPIITelemetry | None = None,
        agent_display_name_override: str | None = None,
        adapter_override: str | None = None,
        sync_wait_sec: float = 25.0,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.host = str(host)
        self.port = int(port)
        self.config_store = config_store
        self.store = store
        self.live_status = live_status
        self.pairing = pairing
        self.adapter = adapter
        self.miniapp_registry = miniapp_registry
        self.static_server = static_server
        self.document_store = document_store
        self.reverse_proxy = reverse_proxy
        self.supervisor = supervisor
        self.workspace_storage = workspace_storage
        self.coordinator = coordinator or SingleSessionCoordinator(adapter, telemetry=telemetry, clock=clock)
        self._event_rate_limiter = SlidingWindowRateLimiter()
        self.telemetry = telemetry
        self._sync_wait_sec = max(0.5, float(sync_wait_sec))
        self._clock = clock
        self._relay_connected = False
        self._relay_bridge: Any = None
        self._override_lock = threading.Lock()
        self._agent_display_name_override: str | None = agent_display_name_override
        self._adapter_override: str | None = adapter_override

        self._singleflight = SingleflightGate(clock=clock)
        self._slots_lock = threading.Lock()
        self._settlement_slots: dict[str, TurnSettlementSlot] = {}
        self.ws_registry = WsClientRegistry()

        self._turn_bridge = TurnDeliveryBridge(
            config_store=config_store, store=store, live_status=live_status,
            emit_sync_hint=self.emit_sync_hint, broadcast_ws_event=self.broadcast_ws_event,
            relay_bridge_getter=lambda: self._relay_bridge, get_settlement_slot=self.get_settlement_slot,
            telemetry=telemetry, clock=clock,
        )
        self._turn_bridge.bind_adapter(self.adapter)
        self._turn_bridge.bind_coordinator(self.coordinator)

        self._httpd: CompanionThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self._stop_event = threading.Event()
        self.bound_port: int = self.port

    def clear_display_name_override(self) -> None:
        with self._override_lock:
            self._agent_display_name_override = None

    def _effective_display_name(self, cfg: Any) -> str:
        with self._override_lock:
            ov = self._agent_display_name_override
        return ov if ov else cfg.agent_display_name

    def _effective_adapter(self, cfg: Any) -> str:
        with self._override_lock:
            ov = self._adapter_override
        return ov if ov else cfg.adapter

    def set_relay_bridge(self, bridge: Any) -> None:
        self._relay_bridge = bridge

    def set_relay_connected(self, connected: bool) -> None:
        self._relay_connected = bool(connected)

    def get_settlement_slot(self, invocation_id: str) -> TurnSettlementSlot | None:
        with self._slots_lock:
            return self._settlement_slots.get(invocation_id)

    def _register_settlement_slot(self, invocation_id: str) -> TurnSettlementSlot:
        slot = TurnSettlementSlot()
        with self._slots_lock:
            if len(self._settlement_slots) >= 2048:
                oldest = next(iter(self._settlement_slots))
                del self._settlement_slots[oldest]
            self._settlement_slots[invocation_id] = slot
        return slot

    def _emit_telemetry(self, event_name: str, fields: Mapping[str, Any]) -> None:
        if self.telemetry is not None:
            self.telemetry.emit(event_name, fields)

    def broadcast_ws_event(self, payload: Mapping[str, Any]) -> int:
        return self.ws_registry.broadcast_json(payload)

    def emit_sync_hint(self, latest_seq: int, *, conversation_id: str = "dm:default") -> int:
        hint = validate_sync_hint(
            {
                "type": "sync_hint",
                "conversationId": conversation_id,
                "latestSeq": int(latest_seq),
                "serverEpoch": max(1, int(self._clock() * 1000)),
            }
        )
        return self.broadcast_ws_event(hint)

    def authenticate_bearer(self, headers: Any) -> tuple[str, dict[str, Any]]:
        auth_val = get_single_header(headers, "authorization")
        if not auth_val or not auth_val.startswith("Bearer "):
            raise CompanionAuthError("Missing Bearer token", code="unauthorized")
        token = auth_val[len("Bearer ") :].strip()
        cfg = self.config_store.load()
        payload = verify_lan_token(
            token,
            secret_hex=cfg.lan_token_secret_hex,
            expected_node_id=cfg.node_id,
        )
        device_id = str(payload["deviceId"])
        device = self.store.get_device(device_id)
        if device is None:
            raise CompanionAuthError("Unknown device", code="unauthorized")
        expected_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
        if device.get("status") != "active" or device.get("token_hash") != expected_hash:
            raise CompanionAuthError("Device has been revoked", code="device_revoked")
        self.store.touch_device_last_seen(device_id)
        return device_id, payload

    def _authenticate_bearer(self, headers: Any) -> tuple[str, dict[str, Any]]:
        return self.authenticate_bearer(headers)

    def _check_conv_and_protocol(
        self, conv_id_raw: str, headers: Any, *, require_active: bool = True
    ) -> tuple[str, list[tuple[str, str]]]:
        conv_id = check_dm_conversation_access(
            self.store,
            unquote(conv_id_raw),
            require_active=require_active,
            adapter=self.adapter,
            telemetry=self.telemetry,
        )
        raw_ver = get_single_header(headers, "x-akong-protocol-version")
        try:
            resolved = check_protocol_version_header(raw_ver, track="v1", is_high_risk_write=False)
        except ProtocolValidationError as exc:
            raise CompanionError(str(exc), code=exc.code, http_status=exc.http_status) from exc
        return conv_id, [("X-Akong-Protocol-Version", resolved)]

    def _handle_pair_redeem(self, body: bytes) -> tuple[int, list[tuple[str, str]], bytes]:
        t0 = self._clock()
        data = parse_json_body(body)
        pair_code = str(data.get("pairCode") or "").strip()
        device_id = str(data.get("deviceId") or "").strip()
        device_name = str(data.get("deviceName") or "").strip()
        client_pub_b64 = str(data.get("clientX25519PubB64") or "").strip()
        if not device_id or len(device_id) > 96 or not device_name or len(device_name) > 96:
            raise CompanionValidationError("deviceId and deviceName are required")
        try:
            client_pub_raw = base64.b64decode(client_pub_b64.encode("ascii"), validate=True)
        except Exception as exc:
            raise CompanionValidationError("Invalid clientX25519PubB64", code="invalid_public_key") from exc
        compute_node_pub_fp16(client_pub_raw)

        try:
            ticket = self.pairing.redeem(pair_code)
            cfg = self.config_store.load()
            eff_name, eff_adapter = self._effective_display_name(cfg), self._effective_adapter(cfg)
            conv_id = ticket.conversation_id
            binding = resolve_redeem_binding(
                self.store, conv_id, eff_name=eff_name, eff_adapter=eff_adapter,
                adapter=self.adapter, telemetry=self.telemetry,
            )
        except (CompanionError, E2EEError) as exc:
            self._emit_telemetry(
                "at_pair_flow",
                {"stage": "redeem_fail", "errorCode": exc.code, "elapsedMs": int((self._clock() - t0) * 1000)},
            )
            raise
        lan_token = mint_lan_token(
            secret_hex=cfg.lan_token_secret_hex, node_id=cfg.node_id, device_id=device_id, clock=self._clock
        )
        self.store.upsert_paired_device(
            device_id=device_id, device_name=device_name, x25519_pubkey_b64=client_pub_b64,
            token_hash=hashlib.sha256(lan_token.encode("utf-8")).hexdigest(),
        )
        self._emit_telemetry("at_pair_flow", {"stage": "redeem_ok", "errorCode": "", "elapsedMs": int((self._clock() - t0) * 1000)})
        self._emit_telemetry(
            "at_conv_binding_lifecycle",
            {
                "action": "redeem",
                "adapterKind": str(binding.get("adapter_kind") or eff_adapter),
                "errorCode": "",
                "activeBindingCount": self.store.count_active_bindings(),
            },
        )
        host_label = socket.gethostname().split(".")[0] or "host"
        conv_title = str(binding["title"])
        return json_response_tuple(
            200,
            {
                "ok": True,
                "schemaVersion": SCHEMA_VERSION,
                "nodeId": cfg.node_id,
                "agentDisplayName": conv_title if conv_id != DEFAULT_CONVERSATION_ID else eff_name,
                "nodeX25519PubB64": cfg.node_x25519_pub_b64,
                "nodePubFp16": cfg.node_pub_fp16(),
                "lanAccessToken": lan_token,
                "bonjourName": eff_name,
                "conversationId": conv_id,
                "conversationTitle": conv_title,
                "binding": serialize_binding_public(binding, host_label=host_label),
            },
        )

    def _handle_post_message(
        self,
        conv_id: str,
        device_id: str,
        body: bytes,
        proto_headers: list[tuple[str, str]],
    ) -> tuple[int, list[tuple[str, str]], bytes]:
        raw_obj = parse_json_body(body)
        try:
            normalized = validate_inbound_message_request(raw_obj)
        except ProtocolValidationError as exc:
            raise CompanionError(str(exc), code=exc.code, http_status=exc.http_status) from exc

        cmid = normalized["clientMsgId"]
        raw_blocks_in = raw_obj.get("blocks") if isinstance(raw_obj.get("blocks"), Sequence) else []
        canonical_blocks: list[dict[str, Any]] = []
        for idx, norm_blk in enumerate(normalized["blocks"]):
            blk_copy = dict(norm_blk)
            raw_blk = raw_blocks_in[idx] if idx < len(raw_blocks_in) else None
            if not (isinstance(raw_blk, Mapping) and str(raw_blk.get("blockId") or "").strip()):
                blk_copy.pop("blockId", None)
            canonical_blocks.append(blk_copy)
        req_hash = compute_request_sha256(
            {
                "blocks": canonical_blocks,
                "cardAction": normalized.get("cardAction"),
                "meta": normalized.get("meta") or {},
                "replyToMsgId": normalized.get("replyToMsgId"),
            }
        )
        if self.workspace_storage is not None:
            self.workspace_storage.resolve_for_conversation(conv_id, require_ready=True)
        media_local_paths = resolve_inbound_media_paths(
            self.store, normalized["blocks"], conversation_id=(conv_id if self.workspace_storage is not None else None)
        )
        if self.coordinator.is_handed_off(conv_id):
            raise CompanionConflictError("Session is handed off", code="session_handed_off")
        sender_id = f"user:{device_id}"
        sf_key = ("local", conv_id, sender_id, cmid)
        binding = self.store.get_active_binding(conv_id)
        cwd_override = (str(binding.get("local_cwd") or "").strip() or None) if binding else None

        def _leader() -> tuple[int, dict[str, Any], str]:
            res = self.store.append_message(
                conversation_id=conv_id,
                sender_id=sender_id,
                sender_role="user",
                client_msg_id=cmid,
                blocks=normalized["blocks"],
                delivery_state="delivered",
                reply_to_msg_id=normalized.get("replyToMsgId"),
                request_sha256=req_hash,
                meta=normalized.get("meta"),
            )
            msg_env = res.envelope
            latest_seq = res.latest_seq
            reply_msg = res.existing_reply
            assistant_pending = False

            if not res.deduplicated:
                self.emit_sync_hint(latest_seq, conversation_id=conv_id)
                inv_id = f"inv_{uuid.uuid4().hex[:12]}"
                slot = self._register_settlement_slot(inv_id)
                ctx = self._turn_bridge.register_turn(
                    invocation_id=inv_id, conversation_id=conv_id, user_msg_id=msg_env["msgId"],
                    user_client_msg_id=cmid, reset_generation=res.reset_generation, slot=slot,
                )
                attached_skill = next(
                    (b["payload"] for b in normalized["blocks"] if b.get("type") == "attached_skill"),
                    None,
                )
                task = InboundTurnTask(
                    invocation_id=inv_id, conversation_id=conv_id, user_msg_id=msg_env["msgId"],
                    client_msg_id=cmid, text=extract_text_from_blocks(normalized["blocks"]),
                    media_local_paths=media_local_paths, attached_skill=attached_skill,
                    reset_generation=res.reset_generation, reply_to_msg_id=normalized.get("replyToMsgId"),
                    quoted_ref=extract_quoted_ref(normalized["blocks"]),
                    cwd_override=cwd_override,
                )
                try:
                    ack = self.coordinator.submit_user_turn(task, sync_wait_sec=self._sync_wait_sec)
                except CompanionError:
                    raise
                except Exception:
                    ack = AdapterDeliveryAck(accepted=False, mode="rejected", error_code="adapter_error")
                msg_env, reply_msg, latest_seq, assistant_pending = self._turn_bridge.resolve_post_message_ack(
                    ctx, ack, msg_env, latest_seq
                )

            resp_body: dict[str, Any] = {
                "ok": True,
                "schemaVersion": SCHEMA_VERSION,
                "deduplicated": res.deduplicated,
                "message": msg_env,
                "assistantPending": assistant_pending,
                "latestSeq": latest_seq,
                "syncCursor": str(latest_seq),
            }
            if reply_msg is not None:
                resp_body["replyMessage"] = reply_msg
            return 200, resp_body, req_hash

        def _on_timeout() -> tuple[int, dict[str, Any], str]:
            existing = self.store.find_by_client_msg_id(conversation_id=conv_id, client_msg_id=cmid)
            if existing is not None:
                latest_seq, _, _ = self.store.get_watermark(conv_id)
                return (
                    202,
                    {
                        "ok": True,
                        "schemaVersion": SCHEMA_VERSION,
                        "deduplicated": True,
                        "message": existing,
                        "assistantPending": True,
                        "latestSeq": latest_seq,
                        "syncCursor": str(latest_seq),
                    },
                    req_hash,
                )
            raise CompanionConflictError("In-flight request timed out", code="inflight_timeout")

        (status, resp_body, leader_hash), was_follower = self._singleflight.execute(
            sf_key,
            _leader,
            on_follower_timeout=_on_timeout,
        )
        if was_follower and leader_hash != req_hash:
            raise CompanionConflictError(
                "clientMsgId conflict with different payload hash",
                code="client_msg_id_conflict",
            )
        if was_follower:
            resp_body = dict(resp_body)
            resp_body["deduplicated"] = True
        return json_response_tuple(status, resp_body, extra_headers=proto_headers)

    def _dispatch_conversation_route(
        self,
        upper_method: str,
        path: str,
        query: dict[str, list[str]],
        headers: Sequence[tuple[str, str]],
        body: bytes,
        device_id: str,
    ) -> tuple[int, list[tuple[str, str]], bytes] | None:
        if path == "/api/v1/conversations":
            if upper_method != "GET":
                raise CompanionError("Method not allowed", code="method_not_allowed", http_status=405)
            cfg = self.config_store.load()
            return json_response_tuple(200, build_conversations_list_payload(
                self.store, self.live_status, self.coordinator, node_id=cfg.node_id,
                default_adapter=self._effective_adapter(cfg), workspace_storage=self.workspace_storage,
            ))

        m_item = _CONV_ITEM_RE.fullmatch(path)
        if m_item:
            if upper_method != "PATCH":
                raise CompanionError("Method not allowed", code="method_not_allowed", http_status=405)
            conv_id, proto_hdrs = self._check_conv_and_protocol(m_item.group(1), headers)
            res = rename_conversation(self.store, conv_id, parse_json_body(body).get("title"), adapter=self.adapter, lan_server=self, telemetry=self.telemetry)
            return json_response_tuple(200, res, extra_headers=proto_hdrs)

        m_conv = _CONV_ROUTE_RE.fullmatch(path)
        if m_conv:
            action = m_conv.group(2)
            conv_id, proto_hdrs = self._check_conv_and_protocol(m_conv.group(1), headers, require_active=(action != "unbind"))
            if upper_method == "GET" and action == "sync":
                after_seq, limit = int((query.get("afterSeq") or ["0"])[0]), int((query.get("limit") or [str(DEFAULT_SYNC_LIMIT)])[0])
                return json_response_tuple(200, self.store.sync_after_seq(conversation_id=conv_id, after_seq=after_seq, limit=limit), extra_headers=proto_hdrs)
            if upper_method == "GET" and action == "history":
                before_raw = (query.get("beforeSeq") or [None])[0]
                limit = int((query.get("limit") or [str(DEFAULT_SYNC_LIMIT)])[0])
                return json_response_tuple(200, self.store.history_before_seq(conversation_id=conv_id, before_seq=(int(before_raw) if before_raw is not None else None), limit=limit), extra_headers=proto_hdrs)
            if upper_method == "POST" and action == "messages":
                return self._handle_post_message(conv_id, device_id, body, proto_hdrs)
            if upper_method == "POST" and action == "reset":
                parse_json_body(body, allow_empty=True)
                reset_adapter_session(self.adapter, conversation_id=conv_id)
                res = self.store.reset_conversation(conversation_id=conv_id)
                self.live_status.reset(conv_id)
                self.emit_sync_hint(0, conversation_id=conv_id)
                return json_response_tuple(200, res, extra_headers=proto_hdrs)
            if upper_method == "POST" and action == "unbind":
                parse_json_body(body, allow_empty=True)
                res = unbind_conversation(
                    self.store, self.live_status, self.coordinator, self.adapter, conv_id,
                    lan_server=self, telemetry=self.telemetry, workspace_storage=self.workspace_storage,
                )
                return json_response_tuple(200, res, extra_headers=proto_hdrs)
            raise CompanionError("Method not allowed", code="method_not_allowed", http_status=405)

        m_mut = _CONV_MSG_MUT_RE.fullmatch(path)
        if m_mut:
            conv_id, proto_hdrs = self._check_conv_and_protocol(m_mut.group(1), headers)
            msg_id, action = unquote(m_mut.group(2)), m_mut.group(3)
            if upper_method != "POST":
                raise CompanionError("Method not allowed", code="method_not_allowed", http_status=405)
            data = parse_json_body(body)
            if action == "recall":
                env, latest_seq = self.store.recall_message(conversation_id=conv_id, msg_id=msg_id, reason=str(data.get("reason") or ""), expected_revision=data.get("expectedRevision"))
                self.emit_sync_hint(latest_seq, conversation_id=conv_id)
                return json_response_tuple(200, {"ok": True, "schemaVersion": SCHEMA_VERSION, "message": env, "latestSeq": latest_seq, "syncCursor": str(latest_seq)}, extra_headers=proto_hdrs)
            env, latest_seq = self.store.submit_form(conversation_id=conv_id, msg_id=msg_id, card_id=str(data.get("cardId") or ""), answers=data.get("answers") or [], extra_text=str(data.get("extraText") or ""))
            self.emit_sync_hint(latest_seq, conversation_id=conv_id)
            return json_response_tuple(200, {"ok": True, "schemaVersion": SCHEMA_VERSION, "message": env, "revision": env["revision"], "latestSeq": latest_seq, "syncCursor": str(latest_seq)}, extra_headers=proto_hdrs)
        return None

    def dispatch_virtual_request(
        self,
        method: str,
        path_and_query: str,
        headers: Sequence[tuple[str, str]],
        body: bytes,
    ) -> tuple[int, list[tuple[str, str]], bytes]:
        """Execute full LAN auth, validation, and routing without a TCP socket (used by HTTP & RelayClient)."""
        try:
            check_duplicate_sensitive_headers(headers)
            split = urlsplit(path_and_query)
            path = split.path
            query = parse_qs(split.query, keep_blank_values=False)
            upper = method.upper()

            if path.startswith("/local/v1/") or path == "/local/v1":
                raise CompanionNotFoundError("Not found", code="not_found")
            if upper == "POST" and path == "/api/v1/pair/redeem":
                return self._handle_pair_redeem(body)
            if upper == "POST" and path == "/api/v1/events/ingest":
                return handle_lan_event_ingest(
                    self.config_store, self.store, self.coordinator, headers, query, body,
                    clock=self._clock, rate_limiter=self._event_rate_limiter,
                )

            device_id, _ = self.authenticate_bearer(headers)

            if upper == "POST" and path == "/api/v1/devices/self/revoke":
                parse_json_body(body, allow_empty=True)
                return handle_device_self_revoke(
                    self.store,
                    self.ws_registry,
                    device_id,
                    relay_bridge=self._relay_bridge,
                    adapter=self.adapter,
                )
            if upper == "GET" and path == "/api/v1/health":
                self.store.health_check()
                cfg = self.config_store.load()
                ws_hlth = (
                    self.workspace_storage.health_summary()
                    if self.workspace_storage is not None
                    else {"indexStatus": "ready", "boundWorkspacesCount": 0, "degradedWorkspacesCount": 0}
                )
                return json_response_tuple(
                    200,
                    {
                        "ok": True, "schemaVersion": SCHEMA_VERSION, "protocolVersion": PROTOCOL_VERSION_V2,
                        "nodeId": cfg.node_id, "agentDisplayName": self._effective_display_name(cfg),
                        "adapter": self._effective_adapter(cfg), "relayConnected": bool(self._relay_connected),
                        "activeConversationsCount": self.store.count_active_bindings(),
                        **ws_hlth,
                    },
                )
            if upper == "GET" and path == "/api/v1/live-status":
                raw_cid = (query.get("conversationId") or [None])[0]
                cid = (
                    check_dm_conversation_access(self.store, raw_cid, require_active=False, adapter=self.adapter, telemetry=self.telemetry)
                    if raw_cid else DEFAULT_CONVERSATION_ID
                )
                return json_response_tuple(200, self.live_status.get_status(conversation_id=cid))
            if upper == "GET" and path == "/api/v1/subagents":
                raw_cid = (query.get("conversationId") or [None])[0]
                cid = (
                    check_dm_conversation_access(self.store, raw_cid, require_active=False, adapter=self.adapter, telemetry=self.telemetry)
                    if raw_cid else DEFAULT_CONVERSATION_ID
                )
                return json_response_tuple(200, self.live_status.list_subagents(conversation_id=cid))
            if upper == "POST" and path == "/api/v1/tts":
                raise CompanionError("TTS is not enabled in M1", code="tts_not_enabled_in_m1", http_status=501)
            if upper == "GET" and path == "/api/v1/apps":
                if self.workspace_storage is not None:
                    _, eff_cid = extract_request_conversation_id(query, headers)
                    return handle_list_apps(
                        self.workspace_storage.get_miniapp_registry(eff_cid),
                        self.workspace_storage.get_miniapp_supervisor(eff_cid),
                    )
                return handle_list_apps(self.miniapp_registry, self.supervisor)
            if path == "/api/v1/documents" or path.startswith("/api/v1/documents/"):
                doc_resp = dispatch_documents_lan_route(
                    self.document_store, upper, path, query, headers,
                    validate_doc_id_fn=validate_doc_id, workspace_storage=self.workspace_storage,
                )
                if doc_resp is not None:
                    return doc_resp
            if path.startswith("/apps/"):
                eff_reg, eff_px = self.miniapp_registry, self.reverse_proxy
                if self.workspace_storage is not None:
                    _, eff_cid = extract_request_conversation_id(query, headers)
                    eff_reg = self.workspace_storage.get_miniapp_registry(eff_cid)
                    eff_px = self.workspace_storage.get_miniapp_proxy(eff_cid)
                return handle_miniapp_http_virtual(
                    miniapp_registry=eff_reg, static_server=self.static_server, reverse_proxy=eff_px,
                    method=upper, path_and_query=path_and_query, headers=headers, body=body,
                )

            conv_resp = self._dispatch_conversation_route(upper, path, query, headers, body, device_id)
            if conv_resp is not None:
                return conv_resp

            res_resp = dispatch_resource_route(
                self.store, upper, path, headers, body, query=query, workspace_storage=self.workspace_storage
            )
            if res_resp is not None:
                return res_resp

            raise CompanionNotFoundError("Endpoint not found", code="not_found")
        except Exception as exc:
            return error_response_tuple(exc)

    def _make_handler(self) -> type[BaseHTTPRequestHandler]:
        owner = self

        class _LanHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt: str, *args: Any) -> None:
                return None

            def _send_raw(self, status: int, headers: Sequence[tuple[str, str]], body: bytes) -> None:
                self.send_response(status)
                has_cl = False
                for k, v in headers:
                    if k.lower() == "content-length":
                        has_cl = True
                    self.send_header(k, v)
                if not has_cl:
                    self.send_header("Content-Length", str(len(body)))
                self.send_header("Connection", "close")
                self.end_headers()
                if self.command != "HEAD" and body:
                    self.wfile.write(body)

            def _handle_ws_events(self) -> None:
                try:
                    check_duplicate_sensitive_headers(self.headers)
                    device_id, _ = owner.authenticate_bearer(self.headers)
                    ws_key = get_single_header(self.headers, "sec-websocket-key")
                    if not ws_key:
                        raise CompanionValidationError("Missing Sec-WebSocket-Key")
                except Exception as exc:
                    st, hdrs, raw = error_response_tuple(exc)
                    self._send_raw(st, hdrs, raw)
                    return

                accept = compute_ws_accept_key(ws_key)
                handshake = (
                    "HTTP/1.1 101 Switching Protocols\r\n"
                    "Upgrade: websocket\r\n"
                    "Connection: Upgrade\r\n"
                    f"Sec-WebSocket-Accept: {accept}\r\n\r\n"
                ).encode("ascii")
                self.connection.sendall(handshake)
                client = owner.ws_registry.register_lan(device_id, self.connection)
                self.connection.settimeout(0.5)
                try:
                    while not owner._stop_event.is_set():
                        try:
                            frame = read_ws_frame_sync(self.connection)
                        except socket.timeout:
                            continue
                        if frame is None:
                            break
                        opcode, payload = frame
                        if opcode == 0x08:
                            with client.lock:
                                self.connection.sendall(encode_ws_frame(0x08, b""))
                            break
                        if opcode == 0x09:
                            with client.lock:
                                self.connection.sendall(encode_ws_frame(0x0A, payload))
                except OSError:
                    pass
                finally:
                    owner.ws_registry.unregister_lan(client)
                    self.close_connection = True

            def _handle_streamed_miniapp(self, hdr_pairs: list[tuple[str, str]]) -> bool:
                split = urlsplit(self.path)
                if not split.path.startswith("/apps/"):
                    return False
                try:
                    check_duplicate_sensitive_headers(self.headers)
                    owner._authenticate_bearer(self.headers)
                    eff_reg, eff_px = owner.miniapp_registry, owner.reverse_proxy
                    if owner.workspace_storage is not None:
                        q_map = parse_qs(split.query, keep_blank_values=False)
                        _, eff_cid = extract_request_conversation_id(q_map, hdr_pairs)
                        eff_reg = owner.workspace_storage.get_miniapp_registry(eff_cid)
                        eff_px = owner.workspace_storage.get_miniapp_proxy(eff_cid)
                    spec, _, stripped_pq = resolve_miniapp_request(eff_reg, self.path)
                    if spec.mode != "proxy" or eff_px is None:
                        return False
                    upgrade = (get_single_header(self.headers, "upgrade") or "").strip().lower()
                    if upgrade == "websocket":
                        eff_px.tunnel_websocket(
                            spec, stripped_path_and_query=stripped_pq,
                            client_headers=hdr_pairs, client_sock=self.connection,
                        )
                        self.close_connection = True
                        return True
                    body = read_bounded_body(self.rfile, self.headers, max_bytes=MAX_MEDIA_BYTES)
                    proxied = eff_px.forward_http(
                        spec, method=self.command, stripped_path_and_query=stripped_pq,
                        headers=hdr_pairs, body=body,
                    )
                except Exception as exc:
                    st, hdrs, raw = error_response_tuple(exc)
                    self._send_raw(st, hdrs, raw)
                    return True
                try:
                    self.send_response(proxied.status, proxied.reason)
                    for k, v in proxied.headers:
                        if k.lower() != "transfer-encoding":
                            self.send_header(k, v)
                    self.send_header("Connection", "close")
                    self.end_headers()
                    for chunk in proxied.body_iter:
                        if chunk and self.command != "HEAD":
                            self.wfile.write(chunk)
                            self.wfile.flush()
                    self.close_connection = True
                finally:
                    proxied.close()
                return True

            def _handle_any(self) -> None:
                split = urlsplit(self.path)
                if self.command == "GET" and split.path == "/api/v1/ws":
                    self._handle_ws_events()
                    return
                hdr_pairs = (
                    list(self.headers.raw_items())
                    if hasattr(self.headers, "raw_items")
                    else list(self.headers.items())
                )
                if self._handle_streamed_miniapp(hdr_pairs):
                    return
                try:
                    check_duplicate_sensitive_headers(self.headers)
                    if split.path == "/api/v1/media" and self.command == "POST":
                        owner._authenticate_bearer(self.headers)
                        max_body = MAX_MEDIA_BYTES + 10 * 1024 * 1024
                    elif split.path == "/api/v1/events/ingest" and self.command == "POST":
                        max_body = MAX_EVENT_BODY_BYTES
                    elif split.path.startswith("/apps/"):
                        max_body = MAX_MEDIA_BYTES
                    else:
                        max_body = MAX_JSON_BODY_BYTES
                    body = read_bounded_body(self.rfile, self.headers, max_bytes=max_body)
                except Exception as exc:
                    st, hdrs, raw = error_response_tuple(exc)
                    self._send_raw(st, hdrs, raw)
                    return
                st, hdrs, raw = owner.dispatch_virtual_request(self.command, self.path, hdr_pairs, body)
                self._send_raw(st, hdrs, raw)

            do_GET = _handle_any
            do_POST = _handle_any
            do_PUT = _handle_any
            do_PATCH = _handle_any
            do_DELETE = _handle_any
            do_HEAD = _handle_any
            do_OPTIONS = _handle_any

        return _LanHandler

    def start(self) -> tuple[str, int]:
        self._stop_event.clear()
        self._httpd = CompanionThreadingHTTPServer((self.host, self.port), self._make_handler())
        bound_host, bound_port = self._httpd.server_address[:2]
        self.bound_port = int(bound_port)
        self._thread = threading.Thread(
            target=self._httpd.serve_forever,
            kwargs={"poll_interval": 0.1},
            name="agentteam-lan-server",
            daemon=True,
        )
        self._thread.start()
        return str(bound_host), self.bound_port

    def stop(self) -> None:
        self._stop_event.set()
        self.coordinator.stop()
        self.ws_registry.close_all_sockets()
        if self._httpd is not None:
            self._httpd.shutdown()
            self._httpd.server_close()
            self._httpd = None
        if self._thread is not None:
            self._thread.join(timeout=3.0)
            self._thread = None


__all__ = ["LanServer"]

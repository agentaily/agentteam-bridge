"""Shared multi-conversation validation, lifecycle, and telemetry helpers for LAN & local surfaces."""
from __future__ import annotations

from pathlib import Path
from typing import Any, Mapping

from agentteam_adapters.session_store import validate_session_id

from ._lan_devices import has_active_paired_devices
from ._store_bindings import (
    DEFAULT_CONVERSATION_ID,
    build_auto_binding_title,
    sanitize_cwd_label,
    validate_dm_conversation_id,
)
from .config import (
    CompanionConflictError,
    CompanionForbiddenError,
    CompanionNotFoundError,
    CompanionValidationError,
    validate_agent_display_name,
)
from .live_status import LiveStatusStore
from .protocol_v1 import SCHEMA_VERSION
from .store import CompanionStore
from .telemetry import ZeroPIITelemetry


def _emit(telemetry: ZeroPIITelemetry | None, event: str, fields: Mapping[str, Any]) -> None:
    if telemetry is not None:
        telemetry.emit(event, fields)


def check_dm_conversation_access(
    store: CompanionStore,
    raw_conv_id: Any,
    *,
    require_active: bool = True,
    adapter: Any = None,
    telemetry: ZeroPIITelemetry | None = None,
) -> str:
    """Validate dm:* prefix and optional active binding; emit TD-530 O-05 / O-01 on rejection."""
    try:
        conv_id = validate_dm_conversation_id(raw_conv_id)
    except CompanionForbiddenError:
        _emit(
            telemetry,
            "at_conv_isolation_guard",
            {"guardLayer": "prefix_guard", "outcome": "rejected_forbidden"},
        )
        raise
    if require_active and not store.is_conversation_active(conv_id):
        _emit(
            telemetry,
            "at_conv_isolation_guard",
            {"guardLayer": "binding_lookup", "outcome": "rejected_not_found"},
        )
        _emit(
            telemetry,
            "at_conv_binding_lifecycle",
            {
                "action": "reject_unknown",
                "adapterKind": str(getattr(adapter, "kind", "")),
                "errorCode": "conversation_not_found",
                "activeBindingCount": store.count_active_bindings(),
            },
        )
        raise CompanionNotFoundError("Conversation not found", code="conversation_not_found")
    return conv_id


def build_conversations_list_payload(
    store: CompanionStore,
    live_status: LiveStatusStore,
    coordinator: Any,
    *,
    node_id: str,
    default_adapter: str,
    workspace_storage: Any = None,
) -> dict[str, Any]:
    """Build strictly 0-PII GET /api/v1/conversations and /local/v1/conversations payload."""
    items: list[dict[str, Any]] = []
    for row in store.list_active_bindings():
        cid = str(row["conversation_id"])
        st = live_status.get_status(conversation_id=cid)
        if workspace_storage is not None:
            ws_status = workspace_storage.resolve_for_conversation(cid, require_ready=False).status
        else:
            ws_status = str(row.get("workspace_status") or "ready")
        items.append(
            {
                "conversationId": cid,
                "title": str(row["title"]),
                "adapterKind": str(row.get("adapter_kind") or default_adapter),
                "adapterPreset": str(row.get("adapter_preset") or ""),
                "cwdLabel": str(row.get("cwd_label") or ""),
                "latestSeq": int(row.get("latest_seq", 0)),
                "lastActiveAtMs": int(row.get("last_active_at_ms", 0)),
                "livePhase": str(st.get("phase") or "idle"),
                "handedOff": bool(coordinator.is_handed_off(cid)) if coordinator is not None else False,
                "workspaceStatus": ws_status,
            }
        )
    return {
        "ok": True,
        "schemaVersion": SCHEMA_VERSION,
        "nodeId": str(node_id),
        "items": items,
    }


def unbind_conversation(
    store: CompanionStore,
    live_status: LiveStatusStore,
    coordinator: Any,
    adapter: Any,
    raw_conv_id: Any,
    *,
    lan_server: Any = None,
    telemetry: ZeroPIITelemetry | None = None,
    workspace_storage: Any = None,
) -> dict[str, Any]:
    """Idempotently unbind a conversation without touching siblings or paired devices."""
    conv_id = check_dm_conversation_access(
        store, raw_conv_id, require_active=False, adapter=adapter, telemetry=telemetry
    )
    existed, was_active = store.unbind_binding(conv_id)
    if not existed:
        _emit(
            telemetry,
            "at_conv_isolation_guard",
            {"guardLayer": "binding_lookup", "outcome": "rejected_not_found"},
        )
        raise CompanionNotFoundError("Conversation not found", code="conversation_not_found")
    if was_active:
        stop_conv = getattr(coordinator, "stop_conversation", None) if coordinator is not None else None
        if callable(stop_conv):
            stop_conv(conv_id)
        else:
            stop_proc = getattr(adapter, "stop_managed_process", None)
            if callable(stop_proc):
                stop_proc(conv_id)
        live_status.reset(conv_id)
        if workspace_storage is not None:
            workspace_storage.on_conversation_unbound(conv_id)
        if lan_server is not None:
            lan_server.broadcast_ws_event({"type": "conversation_unbound", "conversationId": conv_id})
        _emit(
            telemetry,
            "at_conv_binding_lifecycle",
            {
                "action": "unbind",
                "adapterKind": str(getattr(adapter, "kind", "")),
                "errorCode": "",
                "activeBindingCount": store.count_active_bindings(),
            },
        )
    return {
        "ok": True,
        "schemaVersion": SCHEMA_VERSION,
        "conversationId": conv_id,
        "unbound": True,
        "wasActive": was_active,
    }


def rename_conversation(
    store: CompanionStore,
    raw_conv_id: Any,
    raw_title: Any,
    *,
    adapter: Any = None,
    lan_server: Any = None,
    telemetry: ZeroPIITelemetry | None = None,
) -> dict[str, Any]:
    """Validate and update a conversation binding's display title, broadcasting to WS clients."""
    conv_id = check_dm_conversation_access(
        store, raw_conv_id, require_active=True, adapter=adapter, telemetry=telemetry
    )
    clean_title = validate_agent_display_name(raw_title)
    updated = store.update_binding_title(conv_id, clean_title)
    if lan_server is not None:
        lan_server.broadcast_ws_event(
            {"type": "conversation_updated", "conversationId": conv_id, "title": updated["title"]}
        )
    return {
        "ok": True,
        "schemaVersion": SCHEMA_VERSION,
        "conversationId": conv_id,
        "title": updated["title"],
    }


def rebind_conversation_session(
    store: CompanionStore,
    adapter: Any,
    raw_conv_id: Any,
    raw_cli_session_id: Any,
    *,
    telemetry: ZeroPIITelemetry | None = None,
) -> dict[str, Any]:
    """Atomically swap cli_session_id for an active binding while preserving all message history."""
    conv_id = check_dm_conversation_access(
        store, raw_conv_id, require_active=True, adapter=adapter, telemetry=telemetry
    )
    new_sid = validate_session_id(str(raw_cli_session_id or "").strip())
    if new_sid is None:
        raise CompanionValidationError("Invalid cliSessionId", code="invalid_request")

    check_fn = getattr(adapter, "check_external_conflict", None)
    if callable(check_fn):
        conflict = check_fn(conv_id, cli_session_id=new_sid)
        if conflict is not None:
            raise CompanionConflictError(
                str(getattr(conflict, "detail", "External session process still active")),
                code="session_lock_conflict",
            )

    stop_proc = getattr(adapter, "stop_managed_process", None)
    if callable(stop_proc):
        stop_proc(conv_id)

    set_fn = getattr(adapter, "set_cli_session_id", None)
    if callable(set_fn):
        set_fn(conv_id, new_sid)
    store.update_binding_cli_session_id(conv_id, new_sid)

    _emit(
        telemetry,
        "at_conv_binding_lifecycle",
        {
            "action": "rebind",
            "adapterKind": str(getattr(adapter, "kind", "")),
            "errorCode": "",
            "activeBindingCount": store.count_active_bindings(),
        },
    )
    return {"ok": True, "conversationId": conv_id, "cliSessionId": new_sid}


def _create_with_telemetry(
    store: CompanionStore,
    adapter: Any,
    *,
    conversation_id: str | None,
    title: str,
    adapter_kind: str,
    adapter_preset: str,
    cli_session_id: str,
    local_cwd: str,
    reactivate_if_exists: bool,
    telemetry: ZeroPIITelemetry | None,
) -> dict[str, Any]:
    try:
        binding = store.create_binding(
            conversation_id=conversation_id,
            title=title,
            adapter_kind=adapter_kind,
            adapter_preset=adapter_preset,
            cli_session_id=cli_session_id,
            local_cwd=local_cwd,
            reactivate_if_exists=reactivate_if_exists,
        )
    except CompanionConflictError as exc:
        if exc.code == "conversation_limit_reached":
            _emit(
                telemetry,
                "at_conv_binding_lifecycle",
                {
                    "action": "reject_limit",
                    "adapterKind": adapter_kind,
                    "errorCode": "conversation_limit_reached",
                    "activeBindingCount": store.count_active_bindings(),
                },
            )
        raise
    if cli_session_id:
        set_fn = getattr(adapter, "set_cli_session_id", None)
        if callable(set_fn):
            set_fn(binding["conversation_id"], cli_session_id)
    _emit(
        telemetry,
        "at_conv_binding_lifecycle",
        {
            "action": "create",
            "adapterKind": adapter_kind,
            "errorCode": "",
            "activeBindingCount": store.count_active_bindings(),
        },
    )
    return binding


def _update_existing_binding(
    store: CompanionStore,
    adapter: Any,
    cid: str,
    binding: dict[str, Any],
    *,
    validated_title: str | None,
    raw_cwd: str,
    raw_sid: str,
) -> dict[str, Any]:
    if validated_title is not None:
        binding = store.update_binding_title(cid, validated_title)
    if raw_cwd:
        binding = store.update_binding_cwd(cid, raw_cwd)
    if raw_sid:
        set_fn = getattr(adapter, "set_cli_session_id", None)
        if callable(set_fn):
            set_fn(cid, raw_sid)
        binding = store.update_binding_cli_session_id(cid, raw_sid) or binding
    return binding


def prepare_pair_binding(
    store: CompanionStore,
    adapter: Any,
    data: Mapping[str, Any],
    *,
    eff_display_name: str,
    eff_adapter: str,
    telemetry: ZeroPIITelemetry | None = None,
    workspace_storage: Any = None,
) -> dict[str, Any]:
    """Create or select the session_bindings row for POST /local/v1/pair/create."""
    new_conv = data.get("newConversation") is True
    explicit_cid = str(data.get("conversationId") or "").strip() or None
    raw_cwd = str(data.get("cwd") or "").strip()
    raw_sid = str(data.get("cliSessionId") or "").strip()
    has_explicit_ws = any(str(data.get(k) or "").strip() for k in ("workspaceRoot", "dataDirOverride"))
    cwd_is_dir = False
    if not has_explicit_ws and raw_cwd:
        try:
            cwd_is_dir = Path(raw_cwd).expanduser().is_dir()
        except OSError:
            cwd_is_dir = False
    if workspace_storage is not None and (has_explicit_ws or cwd_is_dir):
        bind_data = dict(data)
        if not has_explicit_ws and cwd_is_dir:
            bind_data["workspaceRoot"] = raw_cwd
        if not new_conv and explicit_cid is None:
            default_b = store.get_active_binding(DEFAULT_CONVERSATION_ID)
            cand_cwd = str(Path(raw_cwd).expanduser().resolve()) if cwd_is_dir else raw_cwd
            cand_ws = str(bind_data.get("workspaceRoot") or "").strip()
            try:
                cand_ws_real = str(Path(cand_ws).expanduser().resolve()) if cand_ws and Path(cand_ws).expanduser().is_dir() else cand_ws
            except OSError:
                cand_ws_real = cand_ws
            cand_ov = str(bind_data.get("dataDirOverride") or "").strip()
            differs = default_b is not None and (
                (bool(raw_sid) and raw_sid != default_b.get("cli_session_id"))
                or (bool(raw_cwd) and raw_cwd != default_b.get("local_cwd") and cand_cwd != default_b.get("local_cwd"))
                or (bool(cand_ws_real) and cand_ws_real != default_b.get("workspace_root") and cand_ws_real != default_b.get("local_cwd"))
                or (bool(cand_ov) and cand_ov != default_b.get("data_dir_override"))
            )
            if has_active_paired_devices(store) and differs:
                bind_data["newConversation"] = True
        _, bound = workspace_storage.bind_conversation(
            bind_data, eff_display_name=eff_display_name, eff_adapter=eff_adapter, adapter=adapter
        )
        row = store.get_active_binding(bound["conversationId"])
        assert row is not None
        return row
    validated_title: str | None = None
    if "title" in data and data.get("title") is not None:
        validated_title = validate_agent_display_name(data.get("title"))
    if raw_sid:
        if validate_session_id(raw_sid) is None:
            raise CompanionValidationError("Invalid cliSessionId", code="invalid_request")
    adapter_kind = str(data.get("adapterKind") or eff_adapter or "").strip()
    adapter_preset = str(data.get("adapterPreset") or "").strip()

    if not new_conv and explicit_cid is None:
        default_b = store.get_active_binding(DEFAULT_CONVERSATION_ID)
        has_devices = has_active_paired_devices(store)
        differs = default_b is not None and (
            (bool(raw_sid) and raw_sid != default_b.get("cli_session_id"))
            or (bool(raw_cwd) and raw_cwd != default_b.get("local_cwd"))
        )
        if has_devices and differs:
            new_conv = True
        else:
            if default_b is None:
                return _create_with_telemetry(
                    store, adapter, conversation_id=DEFAULT_CONVERSATION_ID,
                    title=validated_title or eff_display_name, adapter_kind=adapter_kind,
                    adapter_preset=adapter_preset, cli_session_id=raw_sid, local_cwd=raw_cwd,
                    reactivate_if_exists=True, telemetry=telemetry,
                )
            return _update_existing_binding(
                store, adapter, DEFAULT_CONVERSATION_ID, default_b,
                validated_title=validated_title, raw_cwd=raw_cwd, raw_sid=raw_sid,
            )

    if new_conv:
        title = validated_title or build_auto_binding_title(
            cwd_label=sanitize_cwd_label(raw_cwd),
            fallback_name=eff_display_name,
            sequence_num=store.count_active_bindings() + 1,
        )
        return _create_with_telemetry(
            store, adapter, conversation_id=explicit_cid, title=title,
            adapter_kind=adapter_kind, adapter_preset=adapter_preset,
            cli_session_id=raw_sid, local_cwd=raw_cwd,
            reactivate_if_exists=False, telemetry=telemetry,
        )

    assert explicit_cid is not None
    cid = validate_dm_conversation_id(explicit_cid)
    existing = store.get_active_binding(cid)
    if existing is not None:
        return _update_existing_binding(
            store, adapter, cid, existing,
            validated_title=validated_title, raw_cwd=raw_cwd, raw_sid=raw_sid,
        )

    title = validated_title or build_auto_binding_title(
        cwd_label=sanitize_cwd_label(raw_cwd),
        fallback_name=eff_display_name,
        sequence_num=store.count_active_bindings() + 1,
    )
    return _create_with_telemetry(
        store, adapter, conversation_id=cid, title=title,
        adapter_kind=adapter_kind, adapter_preset=adapter_preset,
        cli_session_id=raw_sid, local_cwd=raw_cwd,
        reactivate_if_exists=True, telemetry=telemetry,
    )


def resolve_redeem_binding(
    store: CompanionStore,
    conv_id: str,
    *,
    eff_name: str,
    eff_adapter: str,
    adapter: Any = None,
    telemetry: ZeroPIITelemetry | None = None,
) -> dict[str, Any]:
    """Fetch, initialize, or reactivate the binding referenced by a redeemed PairTicket."""
    binding = store.get_binding(conv_id)
    if binding is None:
        if conv_id == DEFAULT_CONVERSATION_ID:
            return store.ensure_default_binding(title=eff_name, adapter_kind=eff_adapter)
        return store.create_binding(
            conversation_id=conv_id, title=eff_name, adapter_kind=eff_adapter, reactivate_if_exists=True
        )
    if binding.get("status") != "active":
        if conv_id == DEFAULT_CONVERSATION_ID:
            return store.create_binding(
                conversation_id=DEFAULT_CONVERSATION_ID,
                title=binding.get("title") or eff_name,
                adapter_kind=binding.get("adapter_kind") or eff_adapter,
                reactivate_if_exists=True,
            )
        _emit(
            telemetry,
            "at_conv_isolation_guard",
            {"guardLayer": "binding_lookup", "outcome": "rejected_not_found"},
        )
        _emit(
            telemetry,
            "at_conv_binding_lifecycle",
            {
                "action": "reject_unknown",
                "adapterKind": str(getattr(adapter, "kind", "") or eff_adapter),
                "errorCode": "conversation_not_found",
                "activeBindingCount": store.count_active_bindings(),
            },
        )
        raise CompanionNotFoundError("Conversation not found", code="conversation_not_found")
    return binding


__all__ = [
    "build_conversations_list_payload",
    "check_dm_conversation_access",
    "prepare_pair_binding",
    "rebind_conversation_session",
    "rename_conversation",
    "resolve_redeem_binding",
    "unbind_conversation",
]

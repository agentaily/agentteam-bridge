"""Workspace bind input validation, formatting, and offline canonical-only bind/config (TD-485)."""
from __future__ import annotations

from pathlib import Path
import time
from typing import Any, Callable, Mapping

from agentteam_adapters.session_store import validate_session_id

from ._canonical_json import load_machine_bindings, mutate_machine_bindings
from ._store_bindings import (
    DEFAULT_CONVERSATION_ID,
    MAX_ACTIVE_CONVERSATIONS,
    build_auto_binding_title,
    generate_conversation_id,
    sanitize_cwd_label,
    validate_dm_conversation_id,
)
from ._workspace_paths import (
    ResolvedWorkspace,
    ensure_managed_gitignore,
    resolve_workspace_storage,
    validate_workspace_data_dir_override,
    validate_workspace_root,
)
from .config import (
    CompanionConflictError,
    CompanionNotFoundError,
    CompanionValidationError,
    ensure_dir_0700,
    validate_agent_display_name,
)


def is_inside_git_repo(path: Path) -> bool:
    for parent in (path, *path.parents):
        if (parent / ".git").exists():
            return True
    return False


def format_local_binding(row: Mapping[str, Any], ws: ResolvedWorkspace) -> dict[str, Any]:
    gi_managed = (ws.data_dir / ".gitignore").is_file() if not ws.is_fallback else False
    return {
        "conversationId": str(row.get("conversation_id") or row.get("conversationId") or ""),
        "title": str(row.get("title") or ""),
        "adapterKind": str(row.get("adapter_kind") if "adapter_kind" in row else row.get("adapterKind") or ""),
        "adapterPreset": str(row.get("adapter_preset") if "adapter_preset" in row else row.get("adapterPreset") or ""),
        "cliSessionId": str(row.get("cli_session_id") if "cli_session_id" in row else row.get("cliSessionId") or ""),
        "workspaceRoot": str(ws.workspace_root) if ws.workspace_root is not None else "",
        "dataDirOverride": str(
            row.get("data_dir_override") if "data_dir_override" in row else row.get("dataDirOverride") or ""
        ),
        "localCwd": str(row.get("local_cwd") if "local_cwd" in row else row.get("localCwd") or ""),
        "cwdLabel": str(row.get("cwd_label") if "cwd_label" in row else row.get("cwdLabel") or ""),
        "resolvedDataDir": str(ws.data_dir),
        "workspaceKey": ws.workspace_key,
        "storageTier": ws.storage_tier,
        "workspaceStatus": ws.status,
        "isFallback": ws.is_fallback,
        "gitignoreManaged": gi_managed,
        "status": str(row.get("status") or "active"),
        "createdAtMs": int(row.get("created_at_ms") if "created_at_ms" in row else row.get("createdAtMs") or 0),
        "updatedAtMs": int(row.get("updated_at_ms") if "updated_at_ms" in row else row.get("updatedAtMs") or 0),
        "lastActiveAtMs": int(
            row.get("last_active_at_ms") if "last_active_at_ms" in row else row.get("lastActiveAtMs") or 0
        ),
    }


def resolve_bind_inputs(
    payload: Mapping[str, Any], *, machine_dir: Path, telemetry: Any = None
) -> tuple[str, str, str, ResolvedWorkspace]:
    raw_ws = str(payload.get("workspaceRoot") or "").strip()
    raw_cwd = str(payload.get("cwd") or "").strip()
    raw_ov = str(payload.get("dataDirOverride") or "").strip()
    ws_root_str = ""
    local_cwd_str = ""
    if raw_ws:
        ws_root_p = validate_workspace_root(raw_ws, machine_dir=machine_dir, must_exist=True, telemetry=telemetry)
        ws_root_str = str(ws_root_p)
        if raw_cwd:
            cwd_p = validate_workspace_root(raw_cwd, machine_dir=machine_dir, must_exist=True, telemetry=telemetry)
            local_cwd_str = str(cwd_p)
        else:
            local_cwd_str = ws_root_str
    elif raw_cwd:
        cwd_p = validate_workspace_root(raw_cwd, machine_dir=machine_dir, must_exist=True, telemetry=telemetry)
        ws_root_str = str(cwd_p)
        local_cwd_str = str(cwd_p)
    ov_str = ""
    if raw_ov:
        ov_p = validate_workspace_data_dir_override(raw_ov, machine_dir=machine_dir, telemetry=telemetry)
        ensure_dir_0700(ov_p)
        ov_str = str(ov_p)
    resolved = resolve_workspace_storage(
        machine_dir=machine_dir, workspace_root=ws_root_str, data_dir_override=ov_str, telemetry=telemetry
    )
    if resolved.storage_tier == "workspace" or (
        resolved.storage_tier == "override" and is_inside_git_repo(resolved.data_dir)
    ):
        ensure_managed_gitignore(resolved.data_dir, telemetry=telemetry)
    return ws_root_str, ov_str, local_cwd_str, resolved


def offline_session_bind(
    machine_dir: str | Path,
    payload: Mapping[str, Any],
    *,
    eff_display_name: str,
    eff_adapter: str,
    clock: Callable[[], float] = time.time,
) -> tuple[bool, dict[str, Any]]:
    """Offline canonical-only session bind (zero SQLite touch)."""
    m_dir = Path(machine_dir).expanduser().resolve()
    new_conv = payload.get("newConversation") is True
    explicit_cid = str(payload.get("conversationId") or "").strip() or None
    raw_title = payload.get("title")
    clean_title = (
        validate_agent_display_name(raw_title) if (raw_title is not None and str(raw_title).strip()) else None
    )
    raw_sid = str(payload.get("cliSessionId") or "").strip()
    if raw_sid and validate_session_id(raw_sid) is None:
        raise CompanionValidationError("Invalid cliSessionId", code="invalid_request")
    kind_s = str(payload.get("adapterKind") or eff_adapter or "").strip()
    preset_s = str(payload.get("adapterPreset") or "").strip()
    relocate = payload.get("relocate") is True
    ws_root_s, ov_s, local_cwd_s, resolved = resolve_bind_inputs(payload, machine_dir=m_dir)
    now_ms = max(1, int(clock() * 1000))

    def _new_entry(cid: str, title: str) -> dict[str, Any]:
        return {
            "conversationId": cid,
            "title": title,
            "adapterKind": kind_s,
            "adapterPreset": preset_s,
            "cliSessionId": raw_sid,
            "workspaceRoot": ws_root_s,
            "dataDirOverride": ov_s,
            "localCwd": local_cwd_s,
            "cwdLabel": sanitize_cwd_label(local_cwd_s or ws_root_s),
            "terminalMeta": {},
            "status": "active",
            "createdAtMs": now_ms,
            "updatedAtMs": now_ms,
            "lastActiveAtMs": now_ms,
        }

    def _mutate(bindings: dict[str, dict[str, Any]]) -> tuple[bool, dict[str, Any]]:
        active_cnt = sum(1 for v in bindings.values() if v.get("status", "active") == "active")
        if new_conv:
            cid = validate_dm_conversation_id(explicit_cid) if explicit_cid else None
            if cid is None:
                for _ in range(16):
                    cand = generate_conversation_id()
                    if cand not in bindings:
                        cid = cand
                        break
                if cid is None:
                    raise CompanionConflictError("Unable to allocate conversation ID", code="conflict")
            if cid in bindings:
                raise CompanionConflictError("Conversation binding already exists", code="conversation_already_exists")
            if active_cnt >= MAX_ACTIVE_CONVERSATIONS:
                raise CompanionConflictError("Active conversation limit reached", code="conversation_limit_reached")
            ttl = clean_title or build_auto_binding_title(
                cwd_label=sanitize_cwd_label(local_cwd_s or ws_root_s),
                fallback_name=eff_display_name,
                sequence_num=active_cnt + 1,
            )
            bindings[cid] = _new_entry(cid, ttl)
            return True, bindings[cid]

        cid = validate_dm_conversation_id(explicit_cid or DEFAULT_CONVERSATION_ID)
        existing = bindings.get(cid)
        if existing is None or existing.get("status") != "active":
            if relocate:
                raise CompanionNotFoundError("Conversation not found", code="conversation_not_found")
            if active_cnt >= MAX_ACTIVE_CONVERSATIONS:
                raise CompanionConflictError("Active conversation limit reached", code="conversation_limit_reached")
            ttl = clean_title or (
                eff_display_name
                if cid == DEFAULT_CONVERSATION_ID
                else build_auto_binding_title(
                    cwd_label=sanitize_cwd_label(local_cwd_s or ws_root_s),
                    fallback_name=eff_display_name,
                    sequence_num=active_cnt + 1,
                )
            )
            bindings[cid] = _new_entry(cid, ttl)
            return True, bindings[cid]
        updated = dict(existing)
        if clean_title is not None:
            updated["title"] = clean_title
        if kind_s:
            updated["adapterKind"] = kind_s
        if preset_s:
            updated["adapterPreset"] = preset_s
        if raw_sid:
            updated["cliSessionId"] = raw_sid
        updated.update(
            {
                "workspaceRoot": ws_root_s,
                "dataDirOverride": ov_s,
                "localCwd": local_cwd_s,
                "cwdLabel": sanitize_cwd_label(local_cwd_s or ws_root_s),
                "updatedAtMs": now_ms,
            }
        )
        bindings[cid] = updated
        return False, updated

    created, entry = mutate_machine_bindings(m_dir, _mutate)
    return created, format_local_binding(entry, resolved)


def offline_session_config(
    machine_dir: str | Path, *, conversation_id: str | None = None, all_bindings: bool = False
) -> dict[str, Any]:
    m_dir = Path(machine_dir).expanduser().resolve()
    bindings = load_machine_bindings(m_dir)
    base: dict[str, Any] = {
        "ok": True,
        "machineDir": str(m_dir),
        "indexDbPath": str(m_dir / "cache" / "index.db"),
    }
    if all_bindings:
        items = []
        for entry in bindings.values():
            if entry.get("status", "active") != "active":
                continue
            ws = resolve_workspace_storage(
                machine_dir=m_dir,
                workspace_root=str(entry.get("workspaceRoot") or ""),
                data_dir_override=str(entry.get("dataDirOverride") or ""),
            )
            items.append(format_local_binding(entry, ws))
        base["items"] = items
        return base
    cid = validate_dm_conversation_id(conversation_id or DEFAULT_CONVERSATION_ID)
    entry = bindings.get(cid)
    if entry is None or entry.get("status", "active") != "active":
        raise CompanionNotFoundError("Conversation not found", code="conversation_not_found")
    ws = resolve_workspace_storage(
        machine_dir=m_dir,
        workspace_root=str(entry.get("workspaceRoot") or ""),
        data_dir_override=str(entry.get("dataDirOverride") or ""),
    )
    base["binding"] = format_local_binding(entry, ws)
    return base


__all__ = [
    "format_local_binding",
    "is_inside_git_repo",
    "offline_session_bind",
    "offline_session_config",
    "resolve_bind_inputs",
]

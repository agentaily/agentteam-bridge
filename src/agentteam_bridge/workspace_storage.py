"""WorkspaceStorageManager facade: multi-workspace routing, isolation, bindings & offline helpers (TD-485)."""
from __future__ import annotations

import json
from pathlib import Path
import threading
import time
from typing import Any, Callable, Mapping, Sequence

from agentteam_adapters.session_store import validate_session_id
from agentteam_proxy import ProcessSupervisor, ReverseProxyEngine

from ._canonical_json import (
    atomic_write_bytes_nofollow,
    binding_row_to_canonical,
    canonical_file_lock,
    save_machine_bindings,
    save_machine_devices,
    save_machine_skills,
    save_workspace_favorites,
    save_workspace_media_index,
    save_workspace_quick_phrases,
)
from ._canonical_ledger import WorkspaceLedgerStore
from ._store_bindings import (
    DEFAULT_CONVERSATION_ID,
    build_auto_binding_title,
    sanitize_cwd_label,
    validate_dm_conversation_id,
)
from ._workspace_bind import (
    format_local_binding,
    offline_session_bind,
    offline_session_config,
    resolve_bind_inputs,
)
from ._workspace_miniapps import WorkspaceMiniAppRegistry
from ._workspace_paths import (
    ResolvedWorkspace,
    assert_contained_nofollow,
    resolve_workspace_storage,
)
from .config import (
    CompanionConflictError,
    CompanionNotFoundError,
    CompanionUnavailableError,
    CompanionValidationError,
    validate_agent_display_name,
)
from .documents_store import DocumentStore
from .store import CompanionStore
from .telemetry import ZeroPIITelemetry


class WorkspaceStorageManager:
    """Multi-workspace storage router, isolation boundary, and per-workspace resource supervisor."""

    def __init__(
        self,
        machine_dir: str | Path,
        store: CompanionStore,
        *,
        forbidden_ports: frozenset[int] = frozenset({47890, 47891}),
        clock: Callable[[], float] = time.time,
        telemetry: ZeroPIITelemetry | None = None,
    ) -> None:
        self.machine_dir = Path(machine_dir).expanduser().resolve()
        self.store = store
        self._forbidden_ports = frozenset(forbidden_ports)
        self._clock = clock
        self.telemetry = telemetry
        self._lock = threading.RLock()
        self._doc_stores: dict[str, DocumentStore] = {}
        self._miniapp_regs: dict[str, WorkspaceMiniAppRegistry] = {}
        self._supervisors: dict[str, ProcessSupervisor] = {}
        self._proxies: dict[str, ReverseProxyEngine] = {}
        self._ledgers: dict[str, WorkspaceLedgerStore] = {}
        self.store.attach_workspace_storage(self)
        self._sync_initial_machine_canonical()

    def _emit(self, event: str, fields: Mapping[str, Any]) -> None:
        if self.telemetry is not None:
            self.telemetry.emit(event, fields)

    def _sync_initial_machine_canonical(self) -> None:
        if not (self.machine_dir / "session-bindings.json").is_file():
            rows = self.store.list_all_bindings()
            if rows:
                self.write_bindings_canonical(rows)
        if not (self.machine_dir / "paired-devices.json").is_file():
            devs = self.store.list_paired_devices()
            if devs:
                self.write_devices_canonical(devs)
        if not (self.machine_dir / "skills.json").is_file():
            skills = self.store.list_skills()
            if skills:
                self.write_skills_canonical(skills)

    # --- Lock & Canonical-Write Hooks called by CompanionStore ---

    def machine_bindings_lock(self) -> Any:
        return canonical_file_lock(self.machine_dir / "locks" / "machine_bindings.lock")

    def machine_devices_lock(self) -> Any:
        return canonical_file_lock(self.machine_dir / "locks" / "machine_devices.lock")

    def workspace_ledger_lock(self, ws: ResolvedWorkspace) -> Any:
        return canonical_file_lock(ws.data_dir / ".locks" / "ledger.lock", root=ws.data_dir)

    def workspace_media_lock(self, ws: ResolvedWorkspace) -> Any:
        return canonical_file_lock(ws.data_dir / ".locks" / "media.lock", root=ws.data_dir)

    def workspace_meta_lock(self, ws: ResolvedWorkspace) -> Any:
        return canonical_file_lock(ws.data_dir / ".locks" / "workspace.lock", root=ws.data_dir)

    def _run_canonical_write(
        self, resource_kind: str, storage_tier: str, fn: Callable[[], None]
    ) -> None:
        try:
            fn()
        except Exception as exc:
            err_code = str(getattr(exc, "code", "") or type(exc).__name__)
            self._emit(
                "at_canonical_write_result",
                {"resourceKind": resource_kind, "storageTier": storage_tier, "outcome": "error", "errorCode": err_code},
            )
            raise
        self._emit(
            "at_canonical_write_result",
            {"resourceKind": resource_kind, "storageTier": storage_tier, "outcome": "ok", "errorCode": ""},
        )

    def write_bindings_canonical(self, rows: Sequence[Mapping[str, Any]]) -> None:
        bindings = {str(r["conversation_id"]): binding_row_to_canonical(r) for r in rows}
        self._run_canonical_write("bindings", "machine", lambda: save_machine_bindings(self.machine_dir, bindings))

    def write_devices_canonical(self, rows: Sequence[Mapping[str, Any]]) -> None:
        devices = {
            str(r["device_id"]): {
                "deviceId": str(r["device_id"]), "deviceName": str(r["device_name"]),
                "x25519PubkeyB64": str(r["x25519_pubkey_b64"]), "tokenHash": str(r["token_hash"]),
                "status": str(r["status"]), "pairedAtMs": int(r["paired_at_ms"]),
                "lastSeenAtMs": int(r["last_seen_at_ms"]),
            }
            for r in rows
        }
        self._run_canonical_write("devices", "machine", lambda: save_machine_devices(self.machine_dir, devices))

    def write_skills_canonical(self, rows: Sequence[Mapping[str, Any]]) -> None:
        skills = {
            str(r.get("skill_id") or r.get("skillId")): {
                "skillId": str(r.get("skill_id") or r.get("skillId")),
                "command": str(r["command"]), "title": str(r["title"]),
                "description": str(r.get("description") or ""), "source": str(r.get("source") or "custom"),
                "updatedAtMs": int(r.get("updated_at_ms") or r.get("updatedAtMs") or 0),
            }
            for r in rows
        }
        self._run_canonical_write("skills", "machine", lambda: save_machine_skills(self.machine_dir, skills))

    def write_favorites_canonical(self, ws: ResolvedWorkspace, rows: Sequence[Any]) -> None:
        items = [
            {
                "messageId": str(r["message_id"]), "conversationId": str(r["conversation_id"]),
                "category": str(r["category"]), "summary": json.loads(r["summary_json"]),
                "createdAtMs": int(r["created_at_ms"]),
            }
            for r in rows
        ]
        self._run_canonical_write(
            "favorites", ws.storage_tier, lambda: save_workspace_favorites(ws.data_dir, items, telemetry=self.telemetry)
        )

    def write_quick_phrases_canonical(self, ws: ResolvedWorkspace, rows: Sequence[Any]) -> None:
        items = [{"id": str(r["id"]), "text": str(r["text"]), "updatedAtMs": int(r["updated_at_ms"])} for r in rows]
        self._run_canonical_write(
            "quick_phrases",
            ws.storage_tier,
            lambda: save_workspace_quick_phrases(ws.data_dir, items, is_fallback=ws.is_fallback, telemetry=self.telemetry),
        )

    def write_media_blob_nofollow(self, ws: ResolvedWorkspace, dest: Path, payload: bytes) -> None:
        self._run_canonical_write(
            "media_blob",
            ws.storage_tier,
            lambda: atomic_write_bytes_nofollow(dest, payload, mode=0o600, root=ws.data_dir, telemetry=self.telemetry),
        )

    def write_media_index_canonical(self, ws: ResolvedWorkspace, rows: Sequence[Any]) -> None:
        objs = {
            str(r["media_id"]): {
                "mediaId": str(r["media_id"]), "sha256": str(r["sha256"]), "mimeType": str(r["mime_type"]),
                "sizeBytes": int(r["size_bytes"]), "relPath": str(r["rel_path"]), "createdAtMs": int(r["created_at_ms"]),
            }
            for r in rows
        }
        self._run_canonical_write(
            "media", ws.storage_tier, lambda: save_workspace_media_index(ws.data_dir, objs, telemetry=self.telemetry)
        )

    def append_ledger_record(self, ws: ResolvedWorkspace, conversation_id: str, record: Mapping[str, Any]) -> None:
        self._run_canonical_write(
            "ledger", ws.storage_tier, lambda: self._get_ledger_for_ws(ws).append_record(conversation_id, record)
        )

    def resolve_media_blob_path(self, ws: ResolvedWorkspace, rel_path: str) -> Path:
        return assert_contained_nofollow(ws.data_dir / "media" / rel_path, root=ws.data_dir, telemetry=self.telemetry, resource_kind="media")

    def note_cross_workspace_media_miss(self, media_id: str) -> None:
        if self.store.find_media_workspace_keys(media_id):
            self._emit("at_workspace_isolation_guard", {"guardLayer": "cross_workspace_ref", "resourceKind": "media", "outcome": "blocked"})

    # --- Public Frozen Interface (Spec §7.3) ---

    def _resolve_binding_row(self, row: Mapping[str, Any] | None) -> ResolvedWorkspace:
        if row is None:
            return resolve_workspace_storage(machine_dir=self.machine_dir, telemetry=self.telemetry)
        return resolve_workspace_storage(
            machine_dir=self.machine_dir,
            workspace_root=str(row.get("workspace_root") or ""),
            data_dir_override=str(row.get("data_dir_override") or ""),
            telemetry=self.telemetry,
        )

    def resolve_for_conversation(self, conversation_id: str, *, require_ready: bool = True) -> ResolvedWorkspace:
        cid = validate_dm_conversation_id(conversation_id)
        row = self.store.get_binding(cid)
        if (row is None and cid != DEFAULT_CONVERSATION_ID) or (row is not None and row.get("status") != "active"):
            raise CompanionNotFoundError("Conversation not found", code="conversation_not_found")
        ws = self._resolve_binding_row(row)
        if require_ready and ws.status != "ready":
            self._emit("at_workspace_binding_storage", {"action": "reject_missing", "storageTier": ws.storage_tier, "workspaceStatus": "missing", "errorCode": "workspace_unavailable"})
            raise CompanionUnavailableError("Bound workspace directory is missing or unavailable", code="workspace_unavailable")
        return ws

    def _get_ledger_for_ws(self, ws: ResolvedWorkspace) -> WorkspaceLedgerStore:
        with self._lock:
            inst = self._ledgers.get(ws.workspace_key)
            if inst is None or inst.ws_data_dir != ws.data_dir:
                inst = WorkspaceLedgerStore(ws.data_dir, telemetry=self.telemetry)
                self._ledgers[ws.workspace_key] = inst
            return inst

    def get_ledger_store(self, conversation_id: str) -> WorkspaceLedgerStore:
        return self._get_ledger_for_ws(self.resolve_for_conversation(conversation_id, require_ready=True))

    def _doc_store_for_ws(self, ws: ResolvedWorkspace) -> DocumentStore:
        with self._lock:
            inst = self._doc_stores.get(ws.workspace_key)
            target_root = ws.data_dir / "documents"
            if inst is None or inst.root_dir != target_root:
                inst = DocumentStore(target_root, clock=self._clock, telemetry_cb=(self.telemetry.emit if self.telemetry else None))
                self._doc_stores[ws.workspace_key] = inst
            return inst

    def get_document_store(self, conversation_id: str) -> DocumentStore:
        return self._doc_store_for_ws(self.resolve_for_conversation(conversation_id, require_ready=True))

    def index_document(self, conversation_id: str, meta: Any) -> None:
        ws = self.resolve_for_conversation(conversation_id, require_ready=True)
        self.store.upsert_document_index(workspace_key=ws.workspace_key, meta=meta)

    def unindex_document(self, conversation_id: str, doc_id: str) -> None:
        ws = self.resolve_for_conversation(conversation_id, require_ready=False)
        self.store.delete_document_index(workspace_key=ws.workspace_key, doc_id=doc_id)

    def get_miniapp_registry(self, conversation_id: str) -> WorkspaceMiniAppRegistry:
        ws = self.resolve_for_conversation(conversation_id, require_ready=True)
        with self._lock:
            reg = self._miniapp_regs.get(ws.workspace_key)
            if reg is None or reg.manifest_path.parent != ws.data_dir:
                reg = WorkspaceMiniAppRegistry(
                    ws.data_dir, workspace_root=ws.workspace_root, is_fallback=ws.is_fallback,
                    storage_tier=ws.storage_tier, forbidden_ports=self._forbidden_ports, clock=self._clock,
                    telemetry_cb=(self.telemetry.emit if self.telemetry else None),
                )
                self._miniapp_regs[ws.workspace_key] = reg
            return reg

    def get_miniapp_supervisor(self, conversation_id: str) -> ProcessSupervisor:
        ws = self.resolve_for_conversation(conversation_id, require_ready=True)
        with self._lock:
            sup = self._supervisors.get(ws.workspace_key)
            if sup is None:
                sup = ProcessSupervisor(telemetry_cb=(self.telemetry.emit if self.telemetry else None))
                self._supervisors[ws.workspace_key] = sup
            return sup

    def get_miniapp_proxy(self, conversation_id: str) -> ReverseProxyEngine:
        ws = self.resolve_for_conversation(conversation_id, require_ready=True)
        sup = self.get_miniapp_supervisor(conversation_id)
        with self._lock:
            px = self._proxies.get(ws.workspace_key)
            if px is None:
                px = ReverseProxyEngine(
                    supervisor=sup, forbidden_ports=self._forbidden_ports,
                    telemetry_cb=(self.telemetry.emit if self.telemetry else None),
                )
                self._proxies[ws.workspace_key] = px
            return px

    def _active_ready_workspaces_by_key(self) -> tuple[dict[str, ResolvedWorkspace], str | None]:
        by_key: dict[str, ResolvedWorkspace] = {}
        default_key: str | None = None
        for row in self.store.list_active_bindings():
            ws = self._resolve_binding_row(row)
            if ws.status == "ready":
                by_key[ws.workspace_key] = ws
                if row["conversation_id"] == DEFAULT_CONVERSATION_ID:
                    default_key = ws.workspace_key
        return by_key, default_key

    def resolve_document_store_by_doc_id(self, doc_id: str, *, conversation_id: str | None = None) -> DocumentStore:
        if conversation_id is not None:
            return self.get_document_store(conversation_id)
        active_ws, default_key = self._active_ready_workspaces_by_key()
        keys = [k for k in self.store.find_document_workspace_keys(doc_id) if k in active_ws]
        if default_key and default_key in keys:
            return self._doc_store_for_ws(active_ws[default_key])
        if keys:
            return self._doc_store_for_ws(active_ws[keys[0]])
        for ws in active_ws.values():
            ds = self._doc_store_for_ws(ws)
            if any(m.doc_id == doc_id for m in ds.list_metas()):
                return ds
        raise CompanionNotFoundError("Document not found", code="document_not_found")

    def resolve_media_workspace_by_media_id(self, media_id: str, *, conversation_id: str | None = None) -> ResolvedWorkspace:
        if conversation_id is not None:
            return self.resolve_for_conversation(conversation_id, require_ready=True)
        active_ws, default_key = self._active_ready_workspaces_by_key()
        keys = [k for k in self.store.find_media_workspace_keys(media_id) if k in active_ws]
        if default_key and default_key in keys:
            return active_ws[default_key]
        if keys:
            return active_ws[keys[0]]
        raise CompanionNotFoundError("Media not found", code="media_not_found")

    def on_conversation_unbound(self, conversation_id: str) -> None:
        row = self.store.get_binding(conversation_id)
        if row is None:
            return
        ws = self._resolve_binding_row(row)
        active_keys = {self._resolve_binding_row(b).workspace_key for b in self.store.list_active_bindings()}
        if ws.workspace_key not in active_keys:
            with self._lock:
                sup = self._supervisors.pop(ws.workspace_key, None)
                self._proxies.pop(ws.workspace_key, None)
                self._miniapp_regs.pop(ws.workspace_key, None)
                self._doc_stores.pop(ws.workspace_key, None)
                self._ledgers.pop(ws.workspace_key, None)
            if sup is not None:
                sup.shutdown_all()
        self._emit("at_workspace_binding_storage", {"action": "unbind", "storageTier": ws.storage_tier, "workspaceStatus": ws.status, "errorCode": ""})

    def bind_conversation(
        self, payload: Mapping[str, Any], *, eff_display_name: str, eff_adapter: str, adapter: Any = None,
    ) -> tuple[bool, dict[str, Any]]:
        new_conv = payload.get("newConversation") is True
        explicit_cid = str(payload.get("conversationId") or "").strip() or None
        raw_title = payload.get("title")
        clean_title = validate_agent_display_name(raw_title) if (raw_title is not None and str(raw_title).strip()) else None
        raw_sid = str(payload.get("cliSessionId") or "").strip()
        if raw_sid and validate_session_id(raw_sid) is None:
            raise CompanionValidationError("Invalid cliSessionId", code="invalid_request")
        kind_s = str(payload.get("adapterKind") or eff_adapter or "").strip()
        preset_s = str(payload.get("adapterPreset") or "").strip()
        relocate = payload.get("relocate") is True
        force_switch = payload.get("forceSwitchWorkspace") is True
        ws_root_s, ov_s, local_cwd_s, resolved = resolve_bind_inputs(
            payload, machine_dir=self.machine_dir, telemetry=self.telemetry
        )

        if new_conv:
            ttl = clean_title or build_auto_binding_title(
                cwd_label=sanitize_cwd_label(local_cwd_s or ws_root_s), fallback_name=eff_display_name,
                sequence_num=self.store.count_active_bindings() + 1,
            )
            row = self.store.create_binding(
                conversation_id=explicit_cid, title=ttl, adapter_kind=kind_s, adapter_preset=preset_s,
                cli_session_id=raw_sid, local_cwd=local_cwd_s, workspace_root=ws_root_s,
                data_dir_override=ov_s, workspace_key=resolved.workspace_key, workspace_status=resolved.status,
                reactivate_if_exists=False,
            )
            created = True
        else:
            cid = validate_dm_conversation_id(explicit_cid or DEFAULT_CONVERSATION_ID)
            existing = self.store.get_active_binding(cid)
            if existing is None:
                if relocate:
                    raise CompanionNotFoundError("Conversation not found", code="conversation_not_found")
                ttl = clean_title or (eff_display_name if cid == DEFAULT_CONVERSATION_ID else build_auto_binding_title(
                    cwd_label=sanitize_cwd_label(local_cwd_s or ws_root_s), fallback_name=eff_display_name,
                    sequence_num=self.store.count_active_bindings() + 1,
                ))
                row = self.store.create_binding(
                    conversation_id=cid, title=ttl, adapter_kind=kind_s, adapter_preset=preset_s,
                    cli_session_id=raw_sid, local_cwd=local_cwd_s, workspace_root=ws_root_s,
                    data_dir_override=ov_s, workspace_key=resolved.workspace_key, workspace_status=resolved.status,
                    reactivate_if_exists=True,
                )
                created = True
            else:
                old_ws = self._resolve_binding_row(existing)
                latest_seq, _, _ = self.store.get_watermark(cid)
                if resolved.workspace_key != old_ws.workspace_key and latest_seq > 0:
                    if not (force_switch or (relocate and old_ws.status == "missing")):
                        raise CompanionConflictError(
                            "Conversation has existing messages; pass forceSwitchWorkspace=true to switch workspaces",
                            code="workspace_switch_requires_force",
                        )
                row = self.store.update_binding_workspace(
                    cid, workspace_root=ws_root_s, data_dir_override=ov_s, local_cwd=local_cwd_s,
                    workspace_key=resolved.workspace_key, workspace_status=resolved.status,
                    title=clean_title, adapter_kind=kind_s, adapter_preset=preset_s, cli_session_id=raw_sid,
                )
                created = False
        if raw_sid and adapter is not None:
            set_fn = getattr(adapter, "set_cli_session_id", None)
            if callable(set_fn):
                set_fn(row["conversation_id"], raw_sid)
        action = "relocate" if relocate else ("bind_create" if created else "bind_update")
        self._emit("at_workspace_binding_storage", {"action": action, "storageTier": resolved.storage_tier, "workspaceStatus": resolved.status, "errorCode": ""})
        return created, format_local_binding(row, resolved)

    def get_session_config(self, *, conversation_id: str | None = None, all_bindings: bool = False) -> dict[str, Any]:
        base: dict[str, Any] = {
            "ok": True,
            "machineDir": str(self.machine_dir),
            "indexDbPath": str(self.machine_dir / "cache" / "index.db"),
        }
        if all_bindings:
            base["items"] = [format_local_binding(r, self._resolve_binding_row(r)) for r in self.store.list_active_bindings()]
            return base
        cid = validate_dm_conversation_id(conversation_id or DEFAULT_CONVERSATION_ID)
        row = self.store.get_active_binding(cid)
        if row is None:
            raise CompanionNotFoundError("Conversation not found", code="conversation_not_found")
        base["binding"] = format_local_binding(row, self._resolve_binding_row(row))
        return base

    def sweep_idle_all(self) -> None:
        with self._lock:
            sups = list(self._supervisors.values())
        for sup in sups:
            try:
                sup.sweep_idle()
            except Exception:
                pass

    def total_running_managed_apps(self) -> int:
        with self._lock:
            sups = list(self._supervisors.values())
        return sum(1 for sup in sups for st in sup.list_statuses() if getattr(st, "state", "") == "running")

    def shutdown_all(self) -> None:
        with self._lock:
            sups = list(self._supervisors.values())
            self._supervisors.clear()
            self._proxies.clear()
        for sup in sups:
            try:
                sup.shutdown_all()
            except Exception:
                pass

    def health_summary(self) -> dict[str, Any]:
        bound_keys: set[str] = set()
        missing_keys: set[str] = set()
        for row in self.store.list_active_bindings():
            ws = self._resolve_binding_row(row)
            if not ws.is_fallback:
                bound_keys.add(ws.workspace_key)
                if ws.status != "ready":
                    missing_keys.add(ws.workspace_key)
        idx_st = self.store.get_index_meta("rebuild_status")
        return {
            "indexStatus": "degraded" if idx_st == "degraded" else "ready",
            "boundWorkspacesCount": len(bound_keys),
            "degradedWorkspacesCount": len(missing_keys),
        }


__all__ = ["WorkspaceStorageManager", "offline_session_bind", "offline_session_config"]

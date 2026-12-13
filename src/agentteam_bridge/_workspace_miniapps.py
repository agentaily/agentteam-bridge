"""Workspace-scoped miniapps.json registry (relative staticDir/cwd resolution) & supervisor (TD-485)."""
from __future__ import annotations

import os
from pathlib import Path
import threading
import time
from typing import Any, Callable, Mapping

from agentteam_proxy.registry import (
    MAX_REGISTERED_APPS,
    SCHEMA_VERSION,
    MiniAppSpec,
    MiniAppValidationError,
    validate_app_spec,
)

from ._canonical_json import atomic_write_json, canonical_file_lock, read_json_nofollow
from ._workspace_paths import assert_contained_nofollow


class WorkspaceMiniAppRegistry:
    """MiniAppRegistry-compatible workspace-scoped registry backed by <ws_data_dir>/miniapps.json."""

    def __init__(
        self,
        ws_data_dir: Path,
        *,
        workspace_root: Path | None = None,
        is_fallback: bool = False,
        storage_tier: str | None = None,
        forbidden_ports: frozenset[int] = frozenset({47890, 47891}),
        clock: Callable[[], float] = time.time,
        telemetry_cb: Callable[[str, Mapping[str, Any]], None] | None = None,
    ) -> None:
        self._ws_data_dir = Path(ws_data_dir)
        self._workspace_root = Path(workspace_root) if workspace_root is not None else None
        self._is_fallback = bool(is_fallback)
        self._storage_tier = str(storage_tier or ("fallback" if self._is_fallback else "workspace"))
        self._manifest_path = self._ws_data_dir / "miniapps.json"
        self._lock_path = self._ws_data_dir / ".locks" / "workspace.lock"
        self._forbidden_ports = frozenset(forbidden_ports)
        self._clock = clock
        self._telemetry_cb = telemetry_cb
        self._lock = threading.RLock()
        self._raw_entries: dict[str, dict[str, Any]] = {}
        self._apps: dict[str, MiniAppSpec] = {}
        self._load_if_exists()

    @property
    def manifest_path(self) -> Path:
        return self._manifest_path

    def _emit(self, event: str, fields: Mapping[str, Any]) -> None:
        if self._telemetry_cb is not None:
            try:
                self._telemetry_cb(event, fields)
            except Exception:
                pass

    def _resolve_relative_paths(self, raw: Mapping[str, Any]) -> dict[str, Any]:
        out = dict(raw)
        if self._workspace_root is None:
            return out
        for field in ("staticDir", "cwd"):
            val = out.get(field)
            if isinstance(val, str) and val.strip():
                stripped = val.strip()
                expanded = os.path.expanduser(stripped)
                if not os.path.isabs(expanded):
                    out[field] = str((self._workspace_root / expanded).resolve())
        return out

    def _validate_entry(self, raw: Mapping[str, Any], *, now_ms: int) -> MiniAppSpec:
        resolved_raw = self._resolve_relative_paths(raw)
        return validate_app_spec(
            resolved_raw,
            forbidden_ports=self._forbidden_ports,
            default_created_at_ms=now_ms,
        )

    def _stored_dict(self, spec: MiniAppSpec, orig_raw: Mapping[str, Any]) -> dict[str, Any]:
        doc = spec.to_dict()
        if self._workspace_root is not None:
            for field in ("staticDir", "cwd"):
                raw_val = orig_raw.get(field)
                if isinstance(raw_val, str) and raw_val.strip() and not os.path.isabs(os.path.expanduser(raw_val.strip())):
                    doc[field] = raw_val.strip()
        return doc

    def _load_locked(self) -> None:
        doc = read_json_nofollow(self._manifest_path, root=self._ws_data_dir)
        if doc is None:
            self._raw_entries = {}
            self._apps = {}
            return
        if doc.get("schemaVersion") != SCHEMA_VERSION:
            raise MiniAppValidationError("unsupported mini-app manifest schemaVersion")
        raw_list = doc.get("apps", [])
        if not isinstance(raw_list, list):
            raise MiniAppValidationError("manifest apps field must be a list")
        loaded_specs: dict[str, MiniAppSpec] = {}
        loaded_raws: dict[str, dict[str, Any]] = {}
        now_ms = int(self._clock() * 1000)
        for item in raw_list:
            if not isinstance(item, Mapping):
                continue
            spec = self._validate_entry(item, now_ms=now_ms)
            loaded_specs[spec.id] = spec
            loaded_raws[spec.id] = self._stored_dict(spec, item)
        self._apps = loaded_specs
        self._raw_entries = loaded_raws

    def _load_if_exists(self) -> None:
        with self._lock:
            if not os.path.lexists(self._manifest_path):
                self._apps = {}
                self._raw_entries = {}
                return
            with canonical_file_lock(self._lock_path, root=self._ws_data_dir):
                self._load_locked()

    def _refresh_locked(self) -> None:
        if os.path.lexists(self._manifest_path):
            self._load_locked()
        else:
            self._apps = {}
            self._raw_entries = {}

    def _save_locked(self) -> None:
        try:
            assert_contained_nofollow(self._manifest_path, root=self._ws_data_dir, resource_kind="miniapps")
            payload = {
                "schemaVersion": SCHEMA_VERSION,
                "apps": list(self._raw_entries.values()),
            }
            atomic_write_json(
                self._manifest_path,
                payload,
                mode=0o600 if self._is_fallback else 0o644,
                root=self._ws_data_dir,
            )
        except Exception as exc:
            err_code = str(getattr(exc, "code", "") or type(exc).__name__)
            self._emit(
                "at_canonical_write_result",
                {
                    "resourceKind": "miniapps",
                    "storageTier": self._storage_tier,
                    "outcome": "error",
                    "errorCode": err_code,
                },
            )
            raise
        self._emit(
            "at_canonical_write_result",
            {
                "resourceKind": "miniapps",
                "storageTier": self._storage_tier,
                "outcome": "ok",
                "errorCode": "",
            },
        )

    def list_apps(self) -> list[MiniAppSpec]:
        with self._lock:
            if os.path.lexists(self._manifest_path):
                with canonical_file_lock(self._lock_path, root=self._ws_data_dir):
                    self._load_locked()
            else:
                self._apps = {}
                self._raw_entries = {}
            return list(self._apps.values())

    def get_app(self, app_id: str) -> MiniAppSpec | None:
        with self._lock:
            if os.path.lexists(self._manifest_path):
                with canonical_file_lock(self._lock_path, root=self._ws_data_dir):
                    self._load_locked()
            else:
                self._apps = {}
                self._raw_entries = {}
            return self._apps.get(app_id)

    def register_app(self, raw: Mapping[str, Any], *, overwrite: bool = True) -> MiniAppSpec:
        with self._lock:
            with canonical_file_lock(self._lock_path, root=self._ws_data_dir):
                self._refresh_locked()
                now_ms = int(self._clock() * 1000)
                spec = self._validate_entry(raw, now_ms=now_ms)
                exists = spec.id in self._apps
                if exists and not overwrite:
                    raise MiniAppValidationError(f"mini-app {spec.id!r} already exists")
                if not exists and len(self._apps) >= MAX_REGISTERED_APPS:
                    raise MiniAppValidationError(
                        f"maximum number of registered mini-apps ({MAX_REGISTERED_APPS}) reached"
                    )
                self._apps[spec.id] = spec
                self._raw_entries[spec.id] = self._stored_dict(spec, raw)
                self._save_locked()
                return spec

    def remove_app(self, app_id: str) -> bool:
        with self._lock:
            with canonical_file_lock(self._lock_path, root=self._ws_data_dir):
                self._refresh_locked()
                if app_id not in self._apps:
                    return False
                del self._apps[app_id]
                self._raw_entries.pop(app_id, None)
                self._save_locked()
                return True


__all__ = ["WorkspaceMiniAppRegistry"]

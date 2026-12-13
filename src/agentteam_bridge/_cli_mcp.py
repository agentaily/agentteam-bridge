"""CLI entrypoint and loopback control-plane facade for `agentteam mcp` stdio server."""
from __future__ import annotations

import argparse
import base64
import math
import sys
from typing import Any, Mapping
from urllib.parse import quote, urlencode

from ._cli_devices import control_request
from ._mcp_protocol import run_stdio_loop
from ._mcp_tools import BridgeMcpDispatcher
from .config import CompanionError, ConfigStore
from .documents_store import validate_doc_id


class ControlPlaneBridgeFacade:
    """Loopback control-plane facade for `agentteam mcp` stdio (works even with HTTP /mcp off)."""

    def __init__(self, cfg_store: ConfigStore) -> None:
        self._cfg = cfg_store

    def _req(
        self,
        method: str,
        path: str,
        body: Mapping[str, Any] | None = None,
        ok: tuple[int, ...] = (200,),
        *,
        timeout: float = 30.0,
    ) -> dict[str, Any]:
        st, data = control_request(self._cfg, method, path, body, timeout=timeout)
        if st not in ok:
            err = data.get("error") if isinstance(data, dict) else {}
            raise CompanionError(
                str((err or {}).get("message") or f"Bridge control error (HTTP {st})"),
                code=str((err or {}).get("code") or f"http_{st}"),
                http_status=st,
            )
        return data

    def health(self) -> dict[str, Any]:
        return self._req("GET", "/local/v1/health")

    def upload_media(self, raw: bytes, mime_type: str, *, conversation_id: str | None = None) -> dict[str, Any]:
        payload: dict[str, Any] = {"dataBase64": base64.b64encode(raw).decode("ascii"), "mimeType": mime_type}
        qs = f"?{urlencode({'conversationId': conversation_id})}" if conversation_id else ""
        if conversation_id:
            payload["conversationId"] = conversation_id
        return self._req("POST", f"/local/v1/media{qs}", payload, (200, 201), timeout=60.0)

    def send_message(self, payload: Mapping[str, Any]) -> dict[str, Any]:
        return self._req("POST", "/local/v1/send", payload, (200, 201))

    def set_status(self, payload: Mapping[str, Any]) -> dict[str, Any]:
        return self._req("POST", "/local/v1/status", payload)

    def upsert_subagent(self, payload: Mapping[str, Any]) -> dict[str, Any]:
        return self._req("POST", "/local/v1/subagent", payload)

    def publish_document(self, payload: Mapping[str, Any]) -> dict[str, Any]:
        return self._req("POST", "/local/v1/documents", payload, (200, 201), timeout=60.0)

    def fetch_document(self, doc_id: str, *, conversation_id: str | None = None) -> dict[str, Any]:
        clean_id = validate_doc_id(doc_id)
        qs = f"?{urlencode({'conversationId': conversation_id})}" if conversation_id else ""
        return self._req("GET", f"/local/v1/documents/{quote(clean_id, safe='')}{qs}", timeout=15.0)

    def list_apps(self, *, conversation_id: str | None = None) -> dict[str, Any]:
        qs = f"?{urlencode({'conversationId': conversation_id})}" if conversation_id else ""
        return self._req("GET", f"/local/v1/apps{qs}")

    def register_app(self, payload: Mapping[str, Any], *, conversation_id: str | None = None) -> dict[str, Any]:
        qs = f"?{urlencode({'conversationId': conversation_id})}" if conversation_id else ""
        return self._req("POST", f"/local/v1/apps{qs}", payload, (200, 201))

    def remove_app(self, app_id: str, *, conversation_id: str | None = None) -> dict[str, Any]:
        qs = f"?{urlencode({'conversationId': conversation_id})}" if conversation_id else ""
        return self._req("DELETE", f"/local/v1/apps/{quote(app_id, safe='')}{qs}")

    def session_status(self, conversation_id: str) -> dict[str, Any]:
        return self._req("GET", f"/local/v1/session/status?{urlencode({'conversationId': conversation_id})}")

    def session_handoff(self, payload: Mapping[str, Any]) -> dict[str, Any]:
        try:
            grace = float(payload.get("graceSec", 10.0))
        except (TypeError, ValueError):
            grace = 10.0
        if not math.isfinite(grace):
            grace = 10.0
        return self._req("POST", "/local/v1/session/handoff", payload, timeout=max(15.0, min(60.0, grace) + 10.0))

    def session_reclaim(self, payload: Mapping[str, Any]) -> dict[str, Any]:
        return self._req("POST", "/local/v1/session/reclaim", payload)

    def session_reset(self, payload: Mapping[str, Any]) -> dict[str, Any]:
        return self._req("POST", "/local/v1/session/reset", payload)


def cmd_mcp(_args: argparse.Namespace, cfg_store: ConfigStore) -> int:
    """Run local stdio MCP server backed by the Bridge loopback control plane."""
    facade = ControlPlaneBridgeFacade(cfg_store)
    dispatcher = BridgeMcpDispatcher(facade)
    try:
        return run_stdio_loop(dispatcher)
    except (KeyboardInterrupt, BrokenPipeError):
        return 0
    except Exception as exc:
        print(f"agentteam mcp error: {type(exc).__name__}", file=sys.stderr)
        return 1


__all__ = ["ControlPlaneBridgeFacade", "cmd_mcp"]

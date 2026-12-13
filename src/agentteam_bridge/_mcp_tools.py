"""Frozen 7-tool MCP catalog, single-core BridgeCoreFacade, and BridgeMcpDispatcher."""
from __future__ import annotations

import base64
import json
import math
from pathlib import Path
from typing import Any, Mapping, Protocol
from urllib.parse import quote

from ._asset_security import read_regular_bytes
from ._cli_devices import ControlPlaneUnreachableError
from ._cli_documents import build_document_meta_from_dict, derive_title_from_markdown, read_markdown_file
from ._cli_send import (
    _build_audio_block, _build_questions_form_block_from_parsed,
    _guess_mime_type, normalize_escaped_newlines_outside_code_fences,
)
from ._documents_routes import dispatch_documents_local_route
from ._lan_media import handle_media_upload
from ._markdown_assets import ingest_markdown_assets, resolve_optional_dir
from ._protocol_blocks import AUDIO_BLOCK_MIME_ALLOWLIST, DOCUMENT_TYPES
from ._protocol_document import MAX_DOCUMENT_BYTES
from .config import CompanionError, CompanionValidationError
from .documents_store import DocumentMeta, validate_doc_id
from .protocol_v1 import ProtocolValidationError, normalize_block
from .store import MAX_MEDIA_BYTES

_DOC_TYPE_ENUM: list[str] = sorted(DOCUMENT_TYPES)


def _tool_def(name: str, desc: str, props: dict[str, Any], required: tuple[str, ...] = ()) -> dict[str, Any]:
    schema: dict[str, Any] = {"type": "object", "properties": props, "additionalProperties": False}
    if required:
        schema["required"] = list(required)
    return {"name": name, "description": desc, "inputSchema": schema}


MCP_TOOLS_CATALOG: tuple[dict[str, Any], ...] = (
    _tool_def(
        "bridge_status",
        "Query AgentTeam Bridge health, version, paired devices, managed mini-apps, and MCP status.",
        {},
    ),
    _tool_def(
        "bridge_send",
        "Send a rich message (Markdown text, media, audio, form, chart, mini-app card, or document) to the paired mobile client.",
        {
            "text": {"type": "string"},
            "mediaPaths": {"type": "array", "items": {"type": "string"}},
            "audioPaths": {"type": "array", "items": {"type": "string"}},
            "questions": {"type": ["array", "object"]},
            "formCard": {"type": "object"},
            "chart": {"type": ["object", "array"]},
            "miniappCard": {"type": "object"},
            "documentPaths": {"type": "array", "items": {"type": "string"}},
            "documentCardIds": {"type": "array", "items": {"type": "string"}},
            "senderRole": {"type": "string", "enum": ["assistant", "system"]},
            "replyToMsgId": {"type": "string"},
            "invocationId": {"type": "string"},
            "clientMsgId": {"type": "string"},
            "noVoice": {"type": "boolean"},
            "assetRoot": {"type": "string"},
            "conversationId": {"type": "string"},
        },
    ),
    _tool_def(
        "bridge_set_status",
        "Update live thinking/tool-running execution phase displayed on the mobile client (0-PII).",
        {
            "phase": {"type": "string", "enum": ["idle", "thinking", "tool_running", "responding"]},
            "activity": {"type": "string"},
            "detail": {"type": "string"},
            "ttlSec": {"type": "number"},
            "toolName": {"type": "string"},
            "pid": {"type": "integer"},
            "conversationId": {"type": "string"},
        },
        required=("phase",),
    ),
    _tool_def(
        "bridge_upsert_subagent",
        "Create or update a live background subagent entry (0-PII).",
        {
            "id": {"type": "string"},
            "role": {"type": "string"},
            "status": {"type": "string", "enum": ["running", "waiting", "done"]},
            "activity": {"type": "string"},
            "detail": {"type": "string"},
            "model": {"type": "string"},
            "branch": {"type": "string"},
            "depth": {"type": "integer"},
            "parentId": {"type": "string"},
            "parentRole": {"type": "string"},
            "toolName": {"type": "string"},
            "pid": {"type": "integer"},
            "conversationId": {"type": "string"},
        },
        required=("id", "role", "status"),
    ),
    _tool_def(
        "bridge_publish_document",
        "Publish a local Markdown file as an immutable content-addressed native document snapshot.",
        {
            "filePath": {"type": "string"},
            "docId": {"type": "string"},
            "title": {"type": "string"},
            "subtitle": {"type": "string"},
            "docType": {"type": "string", "enum": _DOC_TYPE_ENUM},
            "version": {"type": "string"},
            "badge": {"type": "string"},
            "assetRoot": {"type": "string"},
            "conversationId": {"type": "string"},
        },
        required=("filePath",),
    ),
    _tool_def(
        "bridge_apps",
        "List, register, inspect, or remove local static or loopback (127.0.0.1/[::1]) reverse-proxy mini-apps.",
        {
            "action": {"type": "string", "enum": ["list", "register", "remove", "status"]},
            "conversationId": {"type": "string"},
            "id": {"type": "string"},
            "title": {"type": "string"},
            "subtitle": {"type": "string"},
            "icon": {"type": "string"},
            "staticDir": {"type": "string"},
            "spaFallback": {"type": "boolean"},
            "upstreamUrl": {"type": "string"},
            "startCmd": {"type": "array", "items": {"type": "string"}},
            "cwd": {"type": "string"},
            "healthPath": {"type": "string"},
            "idleSleepSec": {"type": "integer"},
        },
        required=("action",),
    ),
    _tool_def(
        "bridge_session",
        "Inspect, hand off, reclaim, or reset a headless CLI session for a conversation.",
        {
            "action": {"type": "string", "enum": ["status", "handoff", "reclaim", "reset"]},
            "conversationId": {"type": "string"},
            "graceSec": {"type": "number"},
            "reason": {"type": "string"},
            "cliSessionId": {"type": "string"},
        },
        required=("action",),
    ),
)

_TOOLS_BY_NAME: dict[str, dict[str, Any]] = {str(t["name"]): t for t in MCP_TOOLS_CATALOG}


class BridgeCoreFacade(Protocol):
    """Single-core interface shared by InProcess (/mcp) and ControlPlane (stdio)."""

    def health(self) -> dict[str, Any]: ...
    def upload_media(self, raw: bytes, mime_type: str, *, conversation_id: str | None = None) -> dict[str, Any]: ...
    def send_message(self, payload: Mapping[str, Any]) -> dict[str, Any]: ...
    def set_status(self, payload: Mapping[str, Any]) -> dict[str, Any]: ...
    def upsert_subagent(self, payload: Mapping[str, Any]) -> dict[str, Any]: ...
    def publish_document(self, payload: Mapping[str, Any]) -> dict[str, Any]: ...
    def fetch_document(self, doc_id: str, *, conversation_id: str | None = None) -> dict[str, Any]: ...
    def list_apps(self, *, conversation_id: str | None = None) -> dict[str, Any]: ...
    def register_app(self, payload: Mapping[str, Any], *, conversation_id: str | None = None) -> dict[str, Any]: ...
    def remove_app(self, app_id: str, *, conversation_id: str | None = None) -> dict[str, Any]: ...
    def session_status(self, conversation_id: str) -> dict[str, Any]: ...
    def session_handoff(self, payload: Mapping[str, Any]) -> dict[str, Any]: ...
    def session_reclaim(self, payload: Mapping[str, Any]) -> dict[str, Any]: ...
    def session_reset(self, payload: Mapping[str, Any]) -> dict[str, Any]: ...


def _decode_resp(resp: tuple[int, list[tuple[str, str]], bytes], ok: tuple[int, ...] = (200,)) -> dict[str, Any]:
    st, _, raw = resp
    data = json.loads(raw.decode("utf-8")) if raw else {}
    if st not in ok:
        err = data.get("error") if isinstance(data, dict) else {}
        raise CompanionError(
            str((err or {}).get("message") or f"Bridge core error (HTTP {st})"),
            code=str((err or {}).get("code") or f"http_{st}"),
            http_status=st,
        )
    return data if isinstance(data, dict) else {}


def _jbytes(payload: Mapping[str, Any]) -> bytes:
    return json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


class InProcessBridgeFacade:
    """In-process facade for Streamable HTTP /mcp — zero extra HTTP hop, 100% same core."""

    def __init__(self, server: Any) -> None:
        self._s = server

    def health(self) -> dict[str, Any]:
        return _decode_resp(self._s._handle_health())

    def upload_media(self, raw: bytes, mime_type: str, *, conversation_id: str | None = None) -> dict[str, Any]:
        payload: dict[str, Any] = {"dataBase64": base64.b64encode(raw).decode("ascii"), "mimeType": mime_type}
        q = {"conversationId": [conversation_id]} if conversation_id else {}
        if conversation_id:
            payload["conversationId"] = conversation_id
        return _decode_resp(
            handle_media_upload(
                self._s.store, {"Content-Type": "application/json"}, _jbytes(payload),
                query=q, workspace_storage=getattr(self._s, "workspace_storage", None),
            ),
            (200, 201),
        )

    def send_message(self, payload: Mapping[str, Any]) -> dict[str, Any]:
        return _decode_resp(self._s._handle_send(_jbytes(payload)), (200, 201))

    def set_status(self, payload: Mapping[str, Any]) -> dict[str, Any]:
        return _decode_resp(self._s._handle_status(_jbytes(payload)))

    def upsert_subagent(self, payload: Mapping[str, Any]) -> dict[str, Any]:
        return _decode_resp(self._s._handle_subagent(_jbytes(payload)))

    def publish_document(self, payload: Mapping[str, Any]) -> dict[str, Any]:
        resp = dispatch_documents_local_route(
            self._s.document_store, "POST", "/local/v1/documents", {}, _jbytes(payload),
            validate_doc_id_fn=validate_doc_id, media_store=self._s.store,
            workspace_storage=getattr(self._s, "workspace_storage", None),
        )
        assert resp is not None
        return _decode_resp(resp, (200, 201))

    def fetch_document(self, doc_id: str, *, conversation_id: str | None = None) -> dict[str, Any]:
        q = {"conversationId": [conversation_id]} if conversation_id else {}
        resp = dispatch_documents_local_route(
            self._s.document_store, "GET", f"/local/v1/documents/{doc_id}", q, b"",
            validate_doc_id_fn=validate_doc_id, media_store=self._s.store,
            workspace_storage=getattr(self._s, "workspace_storage", None),
        )
        assert resp is not None
        return _decode_resp(resp)

    def list_apps(self, *, conversation_id: str | None = None) -> dict[str, Any]:
        q = {"conversationId": [conversation_id]} if conversation_id else {}
        return _decode_resp(self._s._handle_apps("GET", "/local/v1/apps", b"", query=q))

    def register_app(self, payload: Mapping[str, Any], *, conversation_id: str | None = None) -> dict[str, Any]:
        q = {"conversationId": [conversation_id]} if conversation_id else {}
        return _decode_resp(self._s._handle_apps("POST", "/local/v1/apps", _jbytes(payload), query=q), (200, 201))

    def remove_app(self, app_id: str, *, conversation_id: str | None = None) -> dict[str, Any]:
        q = {"conversationId": [conversation_id]} if conversation_id else {}
        return _decode_resp(self._s._handle_apps("DELETE", f"/local/v1/apps/{quote(app_id, safe='')}", b"", query=q))

    def session_status(self, conversation_id: str) -> dict[str, Any]:
        return _decode_resp(self._s._handle_session_status({"conversationId": [conversation_id]}))

    def session_handoff(self, payload: Mapping[str, Any]) -> dict[str, Any]:
        return _decode_resp(self._s._handle_session_handoff(_jbytes(payload)))

    def session_reclaim(self, payload: Mapping[str, Any]) -> dict[str, Any]:
        return _decode_resp(self._s._handle_session_reclaim(_jbytes(payload)))

    def session_reset(self, payload: Mapping[str, Any]) -> dict[str, Any]:
        return _decode_resp(self._s._handle_session_reset(_jbytes(payload)))


def _tool_result(payload: dict[str, Any], *, is_error: bool = False) -> dict[str, Any]:
    return {
        "content": [{"type": "text", "text": json.dumps(payload, ensure_ascii=False)}],
        "structuredContent": payload,
        "isError": is_error,
    }


class BridgeMcpDispatcher:
    """Validates tool schemas (additionalProperties:false) and dispatches to BridgeCoreFacade."""

    def __init__(self, facade: BridgeCoreFacade) -> None:
        self._facade = facade

    def list_tools(self) -> list[dict[str, Any]]:
        return [dict(t) for t in MCP_TOOLS_CATALOG]

    def has_tool(self, name: str) -> bool:
        return name in _TOOLS_BY_NAME

    def _validate_args(self, name: str, args: Mapping[str, Any]) -> None:
        schema = _TOOLS_BY_NAME[name]["inputSchema"]
        unknown = sorted(set(args.keys()) - set((schema.get("properties") or {}).keys()))
        if unknown:
            raise CompanionValidationError(f"Unexpected argument(s): {', '.join(unknown)}", code="invalid_arguments")
        for req in schema.get("required") or ():
            if req not in args or args[req] is None:
                raise CompanionValidationError(f"Missing required argument: {req}", code="invalid_arguments")

    def call_tool(self, name: str, arguments: Mapping[str, Any]) -> dict[str, Any]:
        try:
            self._validate_args(name, arguments)
            handlers = {
                "bridge_status": lambda _: self._facade.health(),
                "bridge_send": self._exec_send,
                "bridge_set_status": self._facade.set_status,
                "bridge_upsert_subagent": self._facade.upsert_subagent,
                "bridge_publish_document": self._exec_publish_document,
                "bridge_apps": self._exec_apps,
                "bridge_session": self._exec_session,
            }
            return _tool_result(handlers[name](arguments), is_error=False)
        except ControlPlaneUnreachableError:
            return _tool_result({"ok": False, "error": {"code": "daemon_unreachable", "message": "Cannot reach AgentTeam Bridge control plane."}}, is_error=True)
        except CompanionError as exc:
            return _tool_result({"ok": False, "error": {"code": exc.code, "message": exc.public_message}}, is_error=True)
        except (ValueError, TypeError, FileNotFoundError, PermissionError, ProtocolValidationError) as exc:
            return _tool_result({"ok": False, "error": {"code": "invalid_request", "message": str(exc)}}, is_error=True)
        except Exception as exc:
            if hasattr(exc, "code") and hasattr(exc, "public_message"):
                return _tool_result({"ok": False, "error": {"code": str(exc.code), "message": str(exc.public_message)}}, is_error=True)
            return _tool_result({"ok": False, "error": {"code": "internal_error", "message": "Internal bridge tool error."}}, is_error=True)

    def _upload_audio_block(
        self, p: Path, raw: bytes, mime: str, *, conversation_id: str | None = None
    ) -> dict[str, Any]:
        if mime not in AUDIO_BLOCK_MIME_ALLOWLIST:
            raise ValueError(f"Audio MIME {mime!r} not in allowlist")
        up = self._facade.upload_media(raw, mime, conversation_id=conversation_id)
        return _build_audio_block(
            media_id=up["mediaId"], media_ref=up["mediaRef"], url=up["url"],
            mime_type=mime, size_bytes=int(up["sizeBytes"]), title=p.stem or "Audio", subtitle="", duration_sec=0.0,
        )

    def _exec_send(self, args: Mapping[str, Any]) -> dict[str, Any]:
        conv_opt = str(args.get("conversationId") or "").strip() or None
        allowed_root = resolve_optional_dir(args.get("assetRoot"), "assetRoot")
        uploader = lambda raw, mime: self._facade.upload_media(raw, mime, conversation_id=conv_opt)
        blocks: list[dict[str, Any]] = []

        raw_text = str(args.get("text") or "")
        if raw_text:
            clean = normalize_escaped_newlines_outside_code_fences(raw_text)
            ing = ingest_markdown_assets(clean, base_dir=Path.cwd(), allowed_root=allowed_root, uploader=uploader)
            blocks.append({"type": "markdown_text", "payload": {"text": ing.markdown, "format": "markdown"}})

        for raw_path in args.get("mediaPaths") or ():
            p, raw = read_regular_bytes(str(raw_path), max_bytes=MAX_MEDIA_BYTES, label="Attachment")
            mime = _guess_mime_type(p)
            if mime.startswith("audio/"):
                blocks.append(self._upload_audio_block(p, raw, mime, conversation_id=conv_opt))
            else:
                up = uploader(raw, mime)
                kind = "video" if mime.startswith("video/") else "image"
                blocks.append({"type": "media", "payload": {"mediaKind": kind, "mediaRef": up["mediaRef"], "url": up["url"], "mimeType": up["mimeType"]}})
        for raw_path in args.get("audioPaths") or ():
            p, raw = read_regular_bytes(str(raw_path), max_bytes=MAX_MEDIA_BYTES, label="Attachment")
            blocks.append(self._upload_audio_block(p, raw, _guess_mime_type(p), conversation_id=conv_opt))

        if args.get("questions") is not None:
            blocks.append(_build_questions_form_block_from_parsed(args["questions"]))
        if args.get("formCard") is not None:
            fc = args["formCard"]
            blocks.append(dict(fc) if "type" in fc else {"type": "form_card", "payload": dict(fc)})
        if args.get("chart") is not None:
            charts = args["chart"] if isinstance(args["chart"], list) else [args["chart"]]
            blocks.extend(dict(c) if isinstance(c, Mapping) and "type" in c else {"type": "chart", "payload": dict(c)} for c in charts)
        if args.get("miniappCard") is not None:
            mc = args["miniappCard"]
            blocks.append(dict(mc) if "type" in mc else {"type": "miniapp_card", "status": "ready", "payload": dict(mc)})

        for doc_path in args.get("documentPaths") or ():
            pub_args: dict[str, Any] = {"filePath": str(doc_path)}
            if args.get("assetRoot"):
                pub_args["assetRoot"] = str(args["assetRoot"])
            if conv_opt:
                pub_args["conversationId"] = conv_opt
            blocks.append(self._exec_publish_document(pub_args)["cardBlock"])
        for raw_id in args.get("documentCardIds") or ():
            doc_id = validate_doc_id(str(raw_id))
            meta = build_document_meta_from_dict(
                self._facade.fetch_document(doc_id, conversation_id=conv_opt).get("document") or {}
            )
            blocks.append({"type": "document_card", "status": "ready", "payload": DocumentMeta(
                doc_id=meta.doc_id or doc_id, title=meta.title, subtitle=meta.subtitle, doc_type=meta.doc_type,
                version=meta.version, badge=meta.badge, content_hash=meta.content_hash, size_bytes=meta.size_bytes,
                updated_at=meta.updated_at, read_only=meta.read_only,
            ).to_card_payload()})

        if not blocks:
            raise CompanionValidationError("bridge_send requires at least one content block")
        body: dict[str, Any] = {
            "blocks": [normalize_block(blk, inbound=False) for blk in blocks],
            "senderRole": str(args.get("senderRole") or "assistant"),
            "noVoice": bool(args.get("noVoice", False)),
        }
        for key in ("clientMsgId", "invocationId", "replyToMsgId", "conversationId"):
            if args.get(key):
                body[key] = str(args[key])
        return self._facade.send_message(body)

    def _exec_publish_document(self, args: Mapping[str, Any]) -> dict[str, Any]:
        conv_opt = str(args.get("conversationId") or "").strip() or None
        p, md_text = read_markdown_file(str(args["filePath"]))
        allowed_root = resolve_optional_dir(args.get("assetRoot"), "assetRoot")
        ing = ingest_markdown_assets(
            md_text, base_dir=p.resolve().parent, allowed_root=allowed_root,
            uploader=lambda raw, mime: self._facade.upload_media(raw, mime, conversation_id=conv_opt),
        )
        if len(ing.markdown.encode("utf-8")) > MAX_DOCUMENT_BYTES:
            raise CompanionValidationError(f"Document exceeds {MAX_DOCUMENT_BYTES} bytes")
        doc_type = str(args.get("docType") or "report").strip()
        if doc_type not in DOCUMENT_TYPES:
            raise CompanionValidationError(f"Invalid docType: {doc_type!r}")
        title = str(args.get("title") or "").strip() or derive_title_from_markdown(ing.markdown, fallback=p.stem)
        payload: dict[str, Any] = {"title": title, "docType": doc_type, "markdown": ing.markdown}
        if conv_opt:
            payload["conversationId"] = conv_opt
        if args.get("docId"):
            payload["docId"] = validate_doc_id(str(args["docId"]))
        for key in ("subtitle", "version", "badge"):
            if args.get(key):
                payload[key] = str(args[key]).strip()
        return self._facade.publish_document(payload)

    def _exec_apps(self, args: Mapping[str, Any]) -> dict[str, Any]:
        act = str(args["action"])
        conv_opt = str(args.get("conversationId") or "").strip() or None
        if act == "list":
            return self._facade.list_apps(conversation_id=conv_opt)
        app_id = str(args.get("id") or "").strip()
        if not app_id:
            raise CompanionValidationError(f"id is required for bridge_apps {act}")
        if act == "status":
            found = next(
                (it for it in self._facade.list_apps(conversation_id=conv_opt).get("items", []) if it.get("id") == app_id),
                None,
            )
            if found is None:
                raise CompanionError("Mini-app not found", code="not_found", http_status=404)
            return {"ok": True, "item": found}
        if act == "remove":
            return self._facade.remove_app(app_id, conversation_id=conv_opt)
        if act == "register":
            title = str(args.get("title") or "").strip()
            if not title:
                raise CompanionValidationError("title is required for bridge_apps register")
            manifest: dict[str, Any] = {
                "id": app_id, "title": title,
                "subtitle": str(args.get("subtitle") or ""),
                "icon": str(args.get("icon") or "square.grid.2x2"),
            }
            if args.get("staticDir"):
                manifest.update({"mode": "static", "staticDir": str(args["staticDir"]), "spaFallback": bool(args.get("spaFallback", False))})
            elif args.get("upstreamUrl"):
                manifest.update({"mode": "proxy", "upstreamUrl": str(args["upstreamUrl"]), "healthPath": str(args.get("healthPath") or "/"), "idleSleepSec": int(args.get("idleSleepSec", 600))})
                if args.get("startCmd"):
                    manifest["startCmd"] = list(args["startCmd"])
                if args.get("cwd"):
                    manifest["cwd"] = str(args["cwd"])
            else:
                raise CompanionValidationError("Either staticDir or upstreamUrl is required")
            return self._facade.register_app(manifest, conversation_id=conv_opt)
        raise CompanionValidationError(f"Unsupported action: {act}")

    def _exec_session(self, args: Mapping[str, Any]) -> dict[str, Any]:
        act = str(args["action"])
        conv_id = str(args.get("conversationId") or "dm:default").strip() or "dm:default"
        if act == "status":
            return self._facade.session_status(conv_id)
        if act == "handoff":
            grace = float(args.get("graceSec", 10.0))
            if not math.isfinite(grace):
                raise CompanionValidationError("graceSec must be a finite number")
            body: dict[str, Any] = {"conversationId": conv_id, "graceSec": grace}
            if args.get("reason"):
                body["reason"] = str(args["reason"])
            return self._facade.session_handoff(body)
        if act == "reclaim":
            body = {"conversationId": conv_id}
            if args.get("cliSessionId"):
                body["cliSessionId"] = str(args["cliSessionId"])
            return self._facade.session_reclaim(body)
        if act == "reset":
            return self._facade.session_reset({"conversationId": conv_id})
        raise CompanionValidationError(f"Unsupported action: {act}")


__all__ = [
    "BridgeCoreFacade",
    "BridgeMcpDispatcher",
    "InProcessBridgeFacade",
    "MCP_TOOLS_CATALOG",
]

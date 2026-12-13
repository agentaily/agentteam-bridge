"""Media upload/range helpers and mini-app dispatch helpers for LanServer."""
from __future__ import annotations

import base64
from email.parser import BytesParser
from email.policy import default as email_default_policy
import re
from typing import Any, Mapping, Sequence
from urllib.parse import unquote, urlsplit

from agentteam_proxy import (
    MiniAppRegistry,
    MiniAppSpec,
    ProcessSupervisor,
    ReverseProxyEngine,
    StaticAppServer,
)

from ._asset_security import is_dangerous_download_mime
from ._http_common import error_response_tuple, json_response_tuple, parse_json_body
from .config import (
    CompanionError,
    CompanionNotFoundError,
    CompanionUnavailableError,
    CompanionValidationError,
    get_single_header,
)
from .store import CompanionStore

_RANGE_RE = re.compile(r"^bytes=(\d*)-(\d*)$")
_MEDIA_GET_RE = re.compile(r"^/api/v1/media/([^/]+)$")
_FAV_DEL_RE = re.compile(r"^/api/v1/favorites/([^/]+)$")
_SKILL_DEL_RE = re.compile(r"^/api/v1/modules/skills/([^/]+)$")
_QP_DEL_RE = re.compile(r"^/api/v1/modules/quick-phrases/([^/]+)$")
_LOCAL_APP_DEL_RE = re.compile(r"^/local/v1/apps/([^/]+)$")


def extract_request_conversation_id(
    query: Mapping[str, Any] | None,
    headers: Any,
    body_dict: Mapping[str, Any] | None = None,
) -> tuple[str | None, str]:
    """Resolve conversationId with priority: ?conversationId= > X-AgentTeam-Conversation-Id > body > dm:default."""
    if isinstance(query, Mapping):
        raw_q = query.get("conversationId")
        val = (raw_q[0] if raw_q else "") if isinstance(raw_q, (list, tuple)) else (raw_q or "")
        if str(val).strip():
            clean = str(val).strip()
            return clean, clean
    hdr_val = get_single_header(headers, "x-agentteam-conversation-id")
    if hdr_val and str(hdr_val).strip():
        clean = str(hdr_val).strip()
        return clean, clean
    if isinstance(body_dict, Mapping) and str(body_dict.get("conversationId") or "").strip():
        clean = str(body_dict["conversationId"]).strip()
        return clean, clean
    return None, "dm:default"


def extract_text_from_blocks(blocks: Sequence[Mapping[str, Any]]) -> str:
    parts: list[str] = []
    for blk in blocks:
        btype = blk.get("type")
        payload = blk.get("payload") or {}
        if btype == "markdown_text" and isinstance(payload.get("text"), str):
            parts.append(payload["text"])
        elif btype == "quoted_ref" and payload.get("snippet"):
            parts.append(f"[Quote] {payload['snippet']}")
        elif blk.get("fallbackText"):
            parts.append(str(blk["fallbackText"]))
    return "\n".join(p for p in parts if p).strip()


def _extract_media_id_from_ref(raw_ref: Any) -> str:
    if not isinstance(raw_ref, str) or not raw_ref.strip():
        return ""
    val = raw_ref.strip()
    if val.startswith("media://"):
        rest = val[len("media://") :].strip()
        return rest.split("?", 1)[0].split("#", 1)[0].strip()
    path_only = urlsplit(val).path
    m = _MEDIA_GET_RE.fullmatch(path_only)
    if m:
        return unquote(m.group(1)).strip()
    return ""


def resolve_inbound_media_paths(
    store: CompanionStore,
    blocks: Sequence[Mapping[str, Any]],
    *,
    conversation_id: str | None = None,
) -> tuple[str, ...]:
    """Resolve media:// or /api/v1/media/<id> refs to verified media file paths (fail-closed 404)."""
    resolved: list[str] = []
    seen: set[str] = set()
    for blk in blocks:
        if blk.get("type") != "media":
            continue
        payload = blk.get("payload")
        if not isinstance(payload, Mapping):
            continue
        media_id = _extract_media_id_from_ref(payload.get("mediaRef"))
        if not media_id:
            media_id = _extract_media_id_from_ref(payload.get("url"))
        if not media_id:
            raise CompanionNotFoundError("Media not found", code="media_not_found")
        _, path = (
            store.get_media(media_id, conversation_id=conversation_id)
            if conversation_id is not None
            else store.get_media(media_id)
        )
        path_str = str(path)
        if path_str not in seen:
            seen.add(path_str)
            resolved.append(path_str)
    return tuple(resolved)


def extract_quoted_ref(blocks: Sequence[Mapping[str, Any]]) -> dict[str, Any] | None:
    """Extract shallow copy of the first quoted_ref block payload if present."""
    for blk in blocks:
        if blk.get("type") == "quoted_ref":
            payload = blk.get("payload")
            if isinstance(payload, Mapping):
                return dict(payload)
    return None


def parse_single_range(range_header: str, total_size: int) -> tuple[int, int]:
    val = range_header.strip()
    if "," in val:
        raise CompanionError("Multiple byte ranges unsupported", code="range_not_satisfiable", http_status=416)
    m = _RANGE_RE.fullmatch(val)
    if not m:
        raise CompanionError("Invalid Range header", code="range_not_satisfiable", http_status=416)
    start_s, end_s = m.group(1), m.group(2)
    if not start_s and not end_s:
        raise CompanionError("Empty Range header", code="range_not_satisfiable", http_status=416)
    if total_size <= 0:
        raise CompanionError("Empty resource", code="range_not_satisfiable", http_status=416)
    if start_s:
        start = int(start_s)
        end = int(end_s) if end_s else (total_size - 1)
    else:
        suffix = int(end_s)
        if suffix <= 0:
            raise CompanionError("Invalid suffix range", code="range_not_satisfiable", http_status=416)
        start = max(0, total_size - suffix)
        end = total_size - 1
    if start >= total_size or end < start:
        raise CompanionError("Range out of bounds", code="range_not_satisfiable", http_status=416)
    end = min(end, total_size - 1)
    return start, end


def handle_media_upload(
    store: CompanionStore,
    headers: Any,
    body: bytes,
    *,
    query: Mapping[str, Any] | None = None,
    workspace_storage: Any = None,
) -> tuple[int, list[tuple[str, str]], bytes]:
    ctype = (get_single_header(headers, "content-type") or "").strip()
    body_dict: Mapping[str, Any] | None = None
    if ctype.lower().startswith("multipart/form-data"):
        msg = BytesParser(policy=email_default_policy).parsebytes(
            f"Content-Type: {ctype}\r\nMIME-Version: 1.0\r\n\r\n".encode("latin-1") + body
        )
        raw_bytes: bytes | None = None
        mime_type = "application/octet-stream"
        for part in msg.iter_parts():
            cd = part.get_content_disposition()
            if cd == "form-data" and (part.get_param("name", header="content-disposition") in ("file", "media", "data")):
                raw_bytes = part.get_payload(decode=True)
                mime_type = part.get_content_type() or mime_type
                break
        if raw_bytes is None:
            raise CompanionValidationError("Multipart upload missing file part")
    else:
        data = parse_json_body(body)
        body_dict = data
        b64 = data.get("dataBase64")
        if not isinstance(b64, str) or not b64.strip():
            raise CompanionValidationError("dataBase64 is required")
        try:
            raw_bytes = base64.b64decode(b64.encode("ascii"), validate=True)
        except Exception as exc:
            raise CompanionValidationError("Invalid dataBase64 encoding") from exc
        mime_type = str(data.get("mimeType") or "application/octet-stream")

    if workspace_storage is not None:
        _, eff_cid = extract_request_conversation_id(query, headers, body_dict)
        rec = store.save_media(raw_bytes=raw_bytes, mime_type=mime_type, conversation_id=eff_cid)
    else:
        rec = store.save_media(raw_bytes=raw_bytes, mime_type=mime_type)
    return json_response_tuple(
        201,
        {
            "ok": True,
            "mediaId": rec.media_id,
            "mediaRef": f"media://{rec.media_id}",
            "url": f"/api/v1/media/{rec.media_id}",
            "mimeType": rec.mime_type,
            "sizeBytes": rec.size_bytes,
            "sha256": rec.sha256,
            "deduplicated": bool(rec.deduplicated),
        },
    )


def handle_media_get(
    store: CompanionStore,
    media_id: str,
    headers: Any,
    *,
    query: Mapping[str, Any] | None = None,
    workspace_storage: Any = None,
) -> tuple[int, list[tuple[str, str]], bytes]:
    if workspace_storage is not None:
        explicit_cid, _ = extract_request_conversation_id(query, headers)
        rec, path = store.get_media(media_id, conversation_id=explicit_cid)
    else:
        rec, path = store.get_media(media_id)
    data = path.read_bytes()
    total = len(data)
    base_mime = rec.mime_type.split(";", 1)[0].strip().lower()
    if is_dangerous_download_mime(base_mime):
        out_mime = "application/octet-stream"
        is_inline = False
    else:
        out_mime = rec.mime_type
        is_inline = base_mime.startswith(("image/", "video/", "audio/"))
    base_headers = [
        ("Content-Type", out_mime),
        ("Accept-Ranges", "bytes"),
        ("X-Content-Type-Options", "nosniff"),
        ("Cache-Control", "private, max-age=31536000, immutable"),
        ("Content-Disposition", "inline" if is_inline else "attachment"),
    ]
    if not is_inline:
        base_headers.append(("Content-Security-Policy", "default-src 'none'; sandbox"))
    range_hdr = get_single_header(headers, "range")
    if range_hdr is not None:
        try:
            start, end = parse_single_range(range_hdr, total)
        except CompanionError as exc:
            st, hdrs, err_body = error_response_tuple(exc)
            hdrs.append(("Content-Range", f"bytes */{total}"))
            return st, hdrs, err_body
        chunk = data[start : end + 1]
        return (
            206,
            base_headers + [("Content-Range", f"bytes {start}-{end}/{total}")],
            chunk,
        )
    return 200, base_headers, data


def handle_list_apps(
    miniapp_registry: MiniAppRegistry | None,
    supervisor: ProcessSupervisor | None,
) -> tuple[int, list[tuple[str, str]], bytes]:
    items: list[dict[str, Any]] = []
    if miniapp_registry is not None:
        for spec in miniapp_registry.list_apps():
            entry: dict[str, Any] = {
                "id": spec.id,
                "title": spec.title,
                "subtitle": spec.subtitle,
                "icon": spec.icon,
                "mode": spec.mode,
                "state": "static" if spec.mode == "static" else "unmanaged",
            }
            if spec.mode == "static":
                entry["spaFallback"] = bool(spec.spa_fallback)
            elif supervisor is not None and spec.start_cmd:
                st = supervisor.get_status(spec.id)
                entry["state"] = st.state
            items.append(entry)
    return json_response_tuple(200, {"ok": True, "items": items})


def resolve_miniapp_request(
    miniapp_registry: MiniAppRegistry | None,
    path_and_query: str,
) -> tuple[MiniAppSpec, str, str]:
    split = urlsplit(path_and_query)
    prefix = "/apps/"
    rest = split.path[len(prefix) :]
    app_id, _, sub = rest.partition("/")
    if not app_id or miniapp_registry is None:
        raise CompanionNotFoundError("Mini-app not found", code="app_not_found")
    spec = miniapp_registry.get_app(app_id)
    if spec is None:
        raise CompanionNotFoundError("Mini-app not found", code="app_not_found")
    stripped_path = "/" + sub
    stripped_pq = f"{stripped_path}?{split.query}" if split.query else stripped_path
    return spec, sub, stripped_pq


def handle_miniapp_http_virtual(
    *,
    miniapp_registry: MiniAppRegistry | None,
    static_server: StaticAppServer | None,
    reverse_proxy: ReverseProxyEngine | None,
    method: str,
    path_and_query: str,
    headers: Sequence[tuple[str, str]],
    body: bytes,
) -> tuple[int, list[tuple[str, str]], bytes]:
    spec, rel_path, stripped_pq = resolve_miniapp_request(miniapp_registry, path_and_query)
    if spec.mode == "static":
        if static_server is None:
            raise CompanionUnavailableError("Static app server not configured")
        hdr_map = {k.lower(): v for k, v in headers}
        resp = static_server.serve(spec, rel_path, method=method, headers=hdr_map)
        return resp.status, list(resp.headers), resp.body
    if reverse_proxy is None:
        raise CompanionUnavailableError("Reverse proxy engine not configured")
    proxied = reverse_proxy.forward_http(
        spec,
        method=method,
        stripped_path_and_query=stripped_pq,
        headers=headers,
        body=body,
    )
    try:
        chunks = b"".join(proxied.body_iter)
        return proxied.status, list(proxied.headers), chunks
    finally:
        proxied.close()


def handle_local_apps_route(
    method: str,
    path: str,
    query: Mapping[str, Any],
    headers: Any,
    body: bytes,
    *,
    workspace_storage: Any = None,
    miniapp_registry: Any = None,
    supervisor: Any = None,
) -> tuple[int, list[tuple[str, str]], bytes]:
    data: dict[str, Any] | None = parse_json_body(body) if (path == "/local/v1/apps" and method == "POST") else None
    _, eff_cid = extract_request_conversation_id(query, headers, data)
    reg = workspace_storage.get_miniapp_registry(eff_cid) if workspace_storage is not None else miniapp_registry
    sup = workspace_storage.get_miniapp_supervisor(eff_cid) if workspace_storage is not None else supervisor
    if reg is None:
        raise CompanionUnavailableError("Mini-app registry unavailable", code="service_unavailable")
    if path == "/local/v1/apps":
        if method == "GET":
            return handle_list_apps(reg, sup)
        if method == "POST":
            assert data is not None
            spec = reg.register_app(data, overwrite=True)
            app_out: dict[str, Any] = {"id": spec.id, "title": spec.title, "mode": spec.mode}
            return json_response_tuple(201, {"ok": True, "app": app_out})
    m_del = _LOCAL_APP_DEL_RE.fullmatch(path)
    if m_del and method == "DELETE":
        app_id = unquote(m_del.group(1))
        if sup is not None:
            sup.stop_app(app_id)
        removed = reg.remove_app(app_id)
        return json_response_tuple(200, {"ok": True, "deleted": removed, "id": app_id})
    raise CompanionNotFoundError("Not found", code="not_found")


def dispatch_resource_route(
    store: CompanionStore,
    upper_method: str,
    path: str,
    headers: Sequence[tuple[str, str]],
    body: bytes,
    *,
    query: Mapping[str, Any] | None = None,
    workspace_storage: Any = None,
) -> tuple[int, list[tuple[str, str]], bytes] | None:
    """Dispatch favorites, skills, quick-phrases, and media CRUD routes."""
    if path == "/api/v1/favorites":
        if upper_method == "GET":
            if workspace_storage is not None:
                _, eff_cid = extract_request_conversation_id(query, headers)
                items = store.list_favorites(conversation_id=eff_cid)
            else:
                items = store.list_favorites()
            return json_response_tuple(200, {"ok": True, "items": items})
        if upper_method == "POST":
            data = parse_json_body(body)
            item = store.add_favorite(
                message_id=str(data.get("messageId") or ""),
                conversation_id=str(data.get("conversationId") or "dm:default"),
                category=str(data.get("category") or "text"),
                summary=data.get("summary") or {},
            )
            return json_response_tuple(201, {"ok": True, "item": item})
    m_fav = _FAV_DEL_RE.fullmatch(path)
    if m_fav and upper_method == "DELETE":
        mid = unquote(m_fav.group(1))
        _, eff_cid = extract_request_conversation_id(query, headers)
        deleted = store.delete_favorite(mid, conversation_id=(eff_cid if workspace_storage is not None else None))
        return json_response_tuple(200, {"ok": True, "deleted": deleted, "messageId": mid})

    if path == "/api/v1/modules/skills":
        if upper_method == "GET":
            return json_response_tuple(200, {"ok": True, "items": store.list_skills()})
        if upper_method == "POST":
            data = parse_json_body(body)
            item = store.upsert_skill(
                skill_id=str(data.get("skillId") or ""),
                command=str(data.get("command") or ""),
                title=str(data.get("title") or ""),
                description=str(data.get("description") or ""),
                source=str(data.get("source") or "custom"),
            )
            return json_response_tuple(201, {"ok": True, "item": item})
    m_sk = _SKILL_DEL_RE.fullmatch(path)
    if m_sk and upper_method == "DELETE":
        sid = unquote(m_sk.group(1))
        return json_response_tuple(200, {"ok": True, "deleted": store.delete_skill(sid), "skillId": sid})

    if path == "/api/v1/modules/quick-phrases":
        if upper_method == "GET":
            _, eff_cid = extract_request_conversation_id(query, headers)
            items = store.list_quick_phrases(conversation_id=(eff_cid if workspace_storage is not None else None))
            return json_response_tuple(200, {"ok": True, "items": items})
        if upper_method == "POST":
            data = parse_json_body(body)
            _, eff_cid = extract_request_conversation_id(query, headers, data)
            item = store.upsert_quick_phrase(
                phrase_id=data.get("id"),
                text=str(data.get("text") or ""),
                conversation_id=(eff_cid if workspace_storage is not None else None),
            )
            return json_response_tuple(201, {"ok": True, "item": item})
    m_qp = _QP_DEL_RE.fullmatch(path)
    if m_qp and upper_method == "DELETE":
        pid = unquote(m_qp.group(1))
        _, eff_cid = extract_request_conversation_id(query, headers)
        deleted = store.delete_quick_phrase(pid, conversation_id=(eff_cid if workspace_storage is not None else None))
        return json_response_tuple(200, {"ok": True, "deleted": deleted, "id": pid})

    if upper_method == "POST" and path == "/api/v1/media":
        return handle_media_upload(store, headers, body, query=query, workspace_storage=workspace_storage)
    m_med = _MEDIA_GET_RE.fullmatch(path)
    if m_med and upper_method == "GET":
        return handle_media_get(store, unquote(m_med.group(1)), headers, query=query, workspace_storage=workspace_storage)
    return None

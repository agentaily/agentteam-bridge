"""Pure read-only LAN and loopback LocalControl HTTP route dispatchers for documents (TD-433)."""
from __future__ import annotations

import hashlib
import json
from typing import Any, Callable, Mapping, Sequence

from ._http_common import json_response_tuple, parse_json_body
from ._lan_media import extract_request_conversation_id
from ._markdown_assets import ingest_markdown_assets, make_store_media_uploader, resolve_optional_dir
from .config import CompanionError, CompanionUnavailableError, CompanionValidationError
from .protocol_v1 import normalize_block

_LAN_DOCS_PATH: str = "/api/v1/documents"
_LAN_DOCS_PREFIX: str = "/api/v1/documents/"
_LOCAL_DOCS_PATH: str = "/local/v1/documents"
_LOCAL_DOCS_PREFIX: str = "/local/v1/documents/"

IMMUTABLE_DOC_CACHE_HEADERS: tuple[tuple[str, str], ...] = (
    ("Cache-Control", "private, max-age=31536000, immutable"),
    ("X-Content-Type-Options", "nosniff"),
)
LIST_DOC_CACHE_HEADERS: tuple[tuple[str, str], ...] = (
    ("Cache-Control", "private, no-cache"),
    ("X-Content-Type-Options", "nosniff"),
)


def _first_query(query: Mapping[str, Any], key: str) -> str | None:
    val = query.get(key)
    if isinstance(val, (list, tuple)):
        return str(val[0]) if val else None
    return str(val) if val is not None else None


def _pick_doc_store(
    document_store: Any, workspace_storage: Any, *, cid: str | None = None, doc_id: str | None = None
) -> Any:
    if workspace_storage is not None:
        eff = (
            workspace_storage.resolve_document_store_by_doc_id(doc_id, conversation_id=cid)
            if doc_id is not None
            else workspace_storage.get_document_store(cid or "dm:default")
        )
    else:
        eff = document_store
    if eff is None:
        raise CompanionUnavailableError("Document store unavailable", code="service_unavailable")
    return eff


def _etag_matches(headers: Sequence[tuple[str, str]], etag: str) -> bool:
    vals = [v for k, v in headers if k.strip().lower() == "if-none-match" and v.strip()]
    if not vals:
        return False
    norm = etag[2:] if etag.startswith(("W/", "w/")) else etag
    for raw_tok in ",".join(vals).split(","):
        tok = raw_tok.strip()
        if tok == "*" or (tok[2:] if tok.startswith(("W/", "w/")) else tok) == norm:
            return True
    return False


def dispatch_documents_lan_route(
    document_store: Any, method: str, path: str, query: Mapping[str, Any],
    headers: Sequence[tuple[str, str]], *, validate_doc_id_fn: Callable[[Any], str],
    workspace_storage: Any = None,
) -> tuple[int, list[tuple[str, str]], bytes] | None:
    if path != _LAN_DOCS_PATH and not path.startswith(_LAN_DOCS_PREFIX):
        return None
    if method.upper() not in ("GET", "HEAD"):
        raise CompanionError("Method not allowed", code="method_not_allowed", http_status=405)
    explicit_cid, eff_cid = extract_request_conversation_id(query, headers)
    if path == _LAN_DOCS_PATH:
        eff_store = _pick_doc_store(document_store, workspace_storage, cid=eff_cid)
        metas = eff_store.list_metas(doc_type=_first_query(query, "docType"))
        return json_response_tuple(
            200, {"ok": True, "schemaVersion": 1, "items": [m.to_dict() for m in metas]},
            extra_headers=list(LIST_DOC_CACHE_HEADERS),
        )
    doc_id = validate_doc_id_fn(path[len(_LAN_DOCS_PREFIX) :])
    eff_store = _pick_doc_store(document_store, workspace_storage, cid=explicit_cid, doc_id=doc_id)
    fmt = (_first_query(query, "format") or "json").strip().lower()
    if fmt not in ("json", "raw"):
        raise CompanionValidationError("Invalid format parameter", code="invalid_format")
    rec = eff_store.get(doc_id)
    extra_hdrs = list(IMMUTABLE_DOC_CACHE_HEADERS)
    if fmt == "raw":
        raw_bytes, etag, ctype = rec.markdown.encode("utf-8"), f'"{rec.meta.content_hash}"', "text/markdown; charset=utf-8"
    else:
        raw_bytes = json.dumps({"ok": True, "schemaVersion": 1, "document": rec.to_dict()}, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        etag, ctype = f'"sha256:{hashlib.sha256(raw_bytes).hexdigest()}"', "application/json; charset=utf-8"
    telemetry = {"docType": rec.meta.doc_type, "sizeBytes": rec.meta.size_bytes}
    if _etag_matches(headers, etag):
        eff_store._emit("at_document_fetched", {**telemetry, "status": 304})
        return 304, [("ETag", etag), *extra_hdrs], b""
    eff_store._emit("at_document_fetched", {**telemetry, "status": 200})
    return 200, [("Content-Type", ctype), ("ETag", etag), *extra_hdrs], raw_bytes


def dispatch_documents_local_route(
    document_store: Any, method: str, path: str, query: Mapping[str, Any], body: bytes,
    *, validate_doc_id_fn: Callable[[Any], str], media_store: Any = None,
    headers: Sequence[tuple[str, str]] = (), workspace_storage: Any = None,
) -> tuple[int, list[tuple[str, str]], bytes] | None:
    if path != _LOCAL_DOCS_PATH and not path.startswith(_LOCAL_DOCS_PREFIX):
        return None
    upper = method.upper()
    if path == _LOCAL_DOCS_PATH:
        if upper == "GET":
            _, eff_cid = extract_request_conversation_id(query, headers)
            eff_store = _pick_doc_store(document_store, workspace_storage, cid=eff_cid)
            metas = eff_store.list_metas(doc_type=_first_query(query, "docType"))
            return json_response_tuple(200, {"ok": True, "schemaVersion": 1, "items": [m.to_dict() for m in metas]})
        if upper != "POST":
            raise CompanionError("Method not allowed", code="method_not_allowed", http_status=405)
        data = parse_json_body(body)
        if data.get("mode") is not None or data.get("sourcePath") is not None:
            raise CompanionValidationError("mode and sourcePath are not supported", code="invalid_request")
        _, eff_cid = extract_request_conversation_id(query, headers, data)
        eff_store = _pick_doc_store(document_store, workspace_storage, cid=eff_cid)
        pub_kwargs: dict[str, Any] = {
            "markdown": data.get("markdown"), "title": data.get("title"), "doc_id": data.get("docId"),
            "subtitle": "" if data.get("subtitle") is None else data.get("subtitle"),
            "doc_type": "report" if data.get("docType") is None else data.get("docType"),
            "version": "" if data.get("version") is None else data.get("version"),
            "badge": "" if data.get("badge") is None else data.get("badge"),
            "read_only": data.get("readOnly", True),
        }
        eff_store.prevalidate_publish(**pub_kwargs)
        base_dir, asset_root = resolve_optional_dir(data.get("baseDir"), "baseDir"), resolve_optional_dir(data.get("assetRoot"), "assetRoot")
        embedded: list[dict[str, Any]] = []
        if media_store is not None:
            ing = ingest_markdown_assets(
                pub_kwargs["markdown"], base_dir=base_dir, allowed_root=asset_root,
                uploader=make_store_media_uploader(media_store, conversation_id=(eff_cid if workspace_storage is not None else None)),
            )
            pub_kwargs["markdown"], embedded = ing.markdown, ing.to_dicts()
        rec = eff_store.publish(**pub_kwargs)
        if workspace_storage is not None:
            workspace_storage.index_document(eff_cid, rec.meta)
        card = normalize_block({"type": "document_card", "status": "ready", "payload": rec.meta.to_card_payload()}, inbound=False)
        return json_response_tuple(
            201,
            {
                "ok": True, "schemaVersion": 1, "deduplicated": bool(rec.deduplicated),
                "document": rec.to_dict(), "cardBlock": card, "embeddedAssets": embedded,
            },
        )
    doc_id = validate_doc_id_fn(path[len(_LOCAL_DOCS_PREFIX) :])
    explicit_cid, eff_cid = extract_request_conversation_id(query, headers)
    if upper == "GET":
        rec = _pick_doc_store(document_store, workspace_storage, cid=explicit_cid, doc_id=doc_id).get(doc_id)
        return json_response_tuple(200, {"ok": True, "schemaVersion": 1, "document": rec.to_dict()})
    if upper == "DELETE":
        deleted = _pick_doc_store(document_store, workspace_storage, cid=eff_cid).delete(doc_id)
        if workspace_storage is not None and deleted:
            workspace_storage.unindex_document(eff_cid, doc_id)
        return json_response_tuple(200, {"ok": True, "deleted": deleted, "docId": doc_id})
    raise CompanionError("Method not allowed", code="method_not_allowed", http_status=405)


__all__ = [
    "IMMUTABLE_DOC_CACHE_HEADERS",
    "LIST_DOC_CACHE_HEADERS",
    "dispatch_documents_lan_route",
    "dispatch_documents_local_route",
]

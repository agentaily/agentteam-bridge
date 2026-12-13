"""White-label `agentteam document` CLI & control-plane helpers (TD-294/TD-433)."""
from __future__ import annotations

import argparse, base64, hashlib, json, os, re, stat, sys
from pathlib import Path
from typing import Any, Mapping
from urllib.parse import urlencode

from ._cli_devices import control_request, emit_cli_error, resolve_conversation_id_arg
from ._markdown_assets import ingest_markdown_assets, resolve_optional_dir
from ._protocol_document import DOCUMENT_TYPES, MAX_DOCUMENT_BYTES, MAX_DOCUMENT_TITLE_CHARS
from .config import CompanionConflictError, CompanionError, CompanionGoneError, CompanionValidationError, ConfigStore
from .documents_store import DocumentMeta, derive_snapshot_doc_id, validate_doc_id
from .protocol_v1 import ProtocolValidationError, normalize_block

_O_NONBLOCK: int = getattr(os, "O_NONBLOCK", 0)
_H1_RE = re.compile(r"^\s*#\s+(.+?)\s*#*\s*$")


def derive_title_from_markdown(markdown: str, *, fallback: str = "Untitled Document") -> str:
    """Derive a clean 0-PII document title from the first Markdown H1 heading or fallback."""
    for line in str(markdown or "").splitlines():
        m = _H1_RE.match(line)
        if m:
            cleaned = "".join(ch for ch in m.group(1) if ord(ch) >= 0x20 and ord(ch) != 0x7F).strip()
            if cleaned:
                return cleaned[:MAX_DOCUMENT_TITLE_CHARS]
    clean_fb = "".join(ch for ch in str(fallback or "") if ord(ch) >= 0x20 and ord(ch) != 0x7F).strip()
    return (clean_fb or "Untitled Document")[:MAX_DOCUMENT_TITLE_CHARS]


def read_markdown_file(raw_path: str) -> tuple[Path, str]:
    """Read a regular UTF-8 Markdown file non-blockingly with a 2 MiB hard cap."""
    p = Path(raw_path).expanduser()
    try:
        fd = os.open(str(p), os.O_RDONLY | _O_NONBLOCK)
    except FileNotFoundError as exc:
        raise FileNotFoundError(f"Document file not found: {p.name}") from exc
    except OSError as exc:
        raise ValueError(f"Cannot read document file: {p.name}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"Document path is not a regular file: {p.name}")
        if st.st_size > MAX_DOCUMENT_BYTES:
            raise ValueError(f"Document exceeds {MAX_DOCUMENT_BYTES} bytes: {p.name}")
    except BaseException:
        os.close(fd)
        raise
    with os.fdopen(fd, "rb") as fh:
        raw = fh.read(MAX_DOCUMENT_BYTES + 1)
    if len(raw) > MAX_DOCUMENT_BYTES:
        raise ValueError(f"Document exceeds {MAX_DOCUMENT_BYTES} bytes: {p.name}")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError(f"Document is not valid UTF-8: {p.name}") from exc
    if not text.strip():
        raise ValueError(f"Document is empty: {p.name}")
    return p, text


def upload_media_control(
    cfg_store: ConfigStore, raw_bytes: bytes, mime_type: str, *, conversation_id: str | None = None
) -> dict[str, Any]:
    """Upload binary media via loopback POST /local/v1/media."""
    payload: dict[str, Any] = {"dataBase64": base64.b64encode(raw_bytes).decode("ascii"), "mimeType": mime_type}
    path = f"/local/v1/media?{urlencode({'conversationId': conversation_id})}" if conversation_id else "/local/v1/media"
    if conversation_id:
        payload["conversationId"] = conversation_id
    st, data = control_request(cfg_store, "POST", path, payload, timeout=60.0)
    if st != 201 or not data.get("ok"):
        raise RuntimeError(f"Media upload failed (status={st}): {data}")
    return data


def publish_document_control(
    cfg_store: ConfigStore, payload: Mapping[str, Any], *, conversation_id: str | None = None
) -> dict[str, Any]:
    """Publish an immutable Markdown document over loopback POST /local/v1/documents."""
    req_body = dict(payload)
    if conversation_id and "conversationId" not in req_body:
        req_body["conversationId"] = conversation_id
    st, data = control_request(cfg_store, "POST", "/local/v1/documents", req_body, timeout=60.0)
    if st == 201 and data.get("ok"):
        return data
    err = data.get("error") if isinstance(data, Mapping) else {}
    if st == 409:
        raise CompanionConflictError(
            str((err or {}).get("message") or "Document already exists"),
            code=str((err or {}).get("code") or "document_already_exists"),
        )
    raise RuntimeError(f"Document publish failed (status={st}): {data}")


def fetch_document_control(
    cfg_store: ConfigStore, doc_id: str, *, conversation_id: str | None = None
) -> dict[str, Any]:
    """Fetch published document metadata/body over loopback GET /local/v1/documents/{docId}."""
    clean_id = validate_doc_id(doc_id)
    qs = f"?{urlencode({'conversationId': conversation_id})}" if conversation_id else ""
    st, data = control_request(cfg_store, "GET", f"/local/v1/documents/{clean_id}{qs}", timeout=15.0)
    if st == 404:
        raise FileNotFoundError(f"Document not found: {clean_id}")
    if st == 410:
        err = data.get("error") if isinstance(data, Mapping) else {}
        raise CompanionGoneError(
            str((err or {}).get("message") or "Live document retired"),
            code=str((err or {}).get("code") or "live_document_retired"),
        )
    if st != 200 or not data.get("ok"):
        raise RuntimeError(f"Document fetch failed (status={st}): {data}")
    return data


def build_document_meta_from_dict(doc: Mapping[str, Any]) -> DocumentMeta:
    return DocumentMeta(
        doc_id=str(doc.get("docId") or ""), title=str(doc.get("title") or ""),
        subtitle=str(doc.get("subtitle") or ""), doc_type=str(doc.get("docType") or "report"),
        version=str(doc.get("version") or ""), badge=str(doc.get("badge") or ""),
        content_hash=str(doc.get("contentHash") or ""), size_bytes=int(doc.get("sizeBytes") or 0),
        updated_at=str(doc.get("updatedAt") or ""), read_only=bool(doc.get("readOnly", True)),
    )


def _cmd_document_publish(args: argparse.Namespace, cfg_store: ConfigStore) -> int:
    raw_file = str(getattr(args, "file", "") or "").strip()
    if not raw_file:
        return emit_cli_error("invalid_request", "--file must be a non-empty path", exit_code=2)
    dry_run, eff_conv = bool(getattr(args, "dry_run", False)), resolve_conversation_id_arg(getattr(args, "conversation", None))
    try:
        allowed_root = resolve_optional_dir(getattr(args, "asset_root", ""), "--asset-root")
        doc_type = str(getattr(args, "doc_type", "") or "report").strip()
        if doc_type not in DOCUMENT_TYPES:
            raise ValueError(f"Invalid docType: {doc_type!r}")
        subtitle, version, badge = (str(getattr(args, k, "") or "").strip() for k in ("subtitle", "version", "badge"))
        raw_doc_id = str(getattr(args, "doc_id", "") or "").strip()
        p, md_text = read_markdown_file(raw_file)
        uploader = None if dry_run else (lambda b, m: upload_media_control(cfg_store, b, m, conversation_id=eff_conv))
        ing = ingest_markdown_assets(md_text, base_dir=p.resolve().parent, allowed_root=allowed_root, uploader=uploader, dry_run=dry_run)
        rewritten_md, emb_dicts = ing.markdown, ing.to_dicts()
        md_bytes = rewritten_md.encode("utf-8")
        if len(md_bytes) > MAX_DOCUMENT_BYTES:
            raise ValueError(f"Document exceeds {MAX_DOCUMENT_BYTES} bytes")
        title = str(getattr(args, "title", "") or "").strip() or derive_title_from_markdown(rewritten_md, fallback=(p.stem or "Untitled Document"))
        content_hash = "sha256:" + hashlib.sha256(md_bytes).hexdigest()
        explicit_id = validate_doc_id(raw_doc_id) if raw_doc_id else None
        preview_id = explicit_id or derive_snapshot_doc_id(
            content_hash=content_hash, title=title, subtitle=subtitle, doc_type=doc_type, version=version, badge=badge, read_only=True
        )
        req_body: dict[str, Any] = {"title": title, "docType": doc_type, "markdown": rewritten_md}
        if eff_conv != "dm:default":
            req_body["conversationId"] = eff_conv
        if explicit_id is not None:
            req_body["docId"] = explicit_id
        for key, val in (("subtitle", subtitle), ("version", version), ("badge", badge)):
            if val:
                req_body[key] = val
        meta = DocumentMeta(preview_id, title, subtitle, doc_type, version, badge, content_hash, len(md_bytes), "", True)
        card_block = normalize_block({"type": "document_card", "status": "ready", "payload": meta.to_card_payload()}, inbound=False)
    except (ValueError, FileNotFoundError, CompanionError, ProtocolValidationError) as exc:
        return emit_cli_error("invalid_request", str(exc), exit_code=2)
    if dry_run:
        print(json.dumps({"ok": True, "dryRun": True, "request": req_body, "cardBlock": card_block, "embeddedAssets": emb_dicts}, ensure_ascii=False))
        return 0
    st, data = control_request(cfg_store, "POST", "/local/v1/documents", req_body, timeout=60.0)
    print(json.dumps(data, ensure_ascii=False), file=(sys.stdout if st == 201 else sys.stderr))
    return 0 if st == 201 else 1


def cmd_document(args: argparse.Namespace, cfg_store: ConfigStore) -> int:
    action = args.document_action
    if action == "publish":
        return _cmd_document_publish(args, cfg_store)
    eff_conv = resolve_conversation_id_arg(getattr(args, "conversation", None))
    c_qs = f"?{urlencode({'conversationId': eff_conv})}" if eff_conv != "dm:default" else ""
    if action == "list":
        doc_type = str(getattr(args, "doc_type", "") or "").strip()
        if doc_type and doc_type not in DOCUMENT_TYPES:
            return emit_cli_error("invalid_request", f"Invalid docType: {doc_type!r}", exit_code=2)
        qp = {k: v for k, v in (("docType", doc_type), ("conversationId", eff_conv if eff_conv != "dm:default" else "")) if v}
        st, data = control_request(cfg_store, "GET", f"/local/v1/documents{('?' + urlencode(qp)) if qp else ''}")
        print(json.dumps(data, ensure_ascii=False, indent=2 if getattr(args, "json", False) else None))
        return 0 if st == 200 else 1
    if action in ("get", "delete"):
        try:
            doc_id = validate_doc_id(args.doc_id)
        except CompanionValidationError as exc:
            return emit_cli_error("invalid_request", str(exc), exit_code=2)
        if action == "delete":
            st, data = control_request(cfg_store, "DELETE", f"/local/v1/documents/{doc_id}{c_qs}")
            print(json.dumps(data, ensure_ascii=False))
            return 0 if st == 200 else 1
        st, data = control_request(cfg_store, "GET", f"/local/v1/documents/{doc_id}{c_qs}")
        if st != 200:
            print(json.dumps(data, ensure_ascii=False), file=sys.stderr)
            return 1
        if getattr(args, "raw", False):
            sys.stdout.write(str((data.get("document") or {}).get("markdown") or ""))
            return 0
        print(json.dumps(data, ensure_ascii=False, indent=2 if getattr(args, "json", False) else None))
        return 0
    return 2


__all__ = [
    "build_document_meta_from_dict", "cmd_document", "derive_title_from_markdown",
    "fetch_document_control", "publish_document_control", "read_markdown_file", "upload_media_control",
]

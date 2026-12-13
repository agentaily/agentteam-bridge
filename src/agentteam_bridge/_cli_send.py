"""White-label outbound `agentteam send` CLI via loopback control plane (zero direct SQLite)."""
from __future__ import annotations

import argparse
import hashlib
import json
import mimetypes
from pathlib import Path
import re
import sys
from typing import Any, Mapping
from urllib.parse import urlencode
import uuid

from ._asset_security import read_regular_bytes
from ._cli_devices import (
    CliArgumentConflictError, ControlPlaneUnreachableError, control_request,
    emit_cli_error, resolve_conversation_id_arg,
)
from ._cli_documents import (
    build_document_meta_from_dict,
    derive_title_from_markdown,
    fetch_document_control,
    publish_document_control,
    read_markdown_file,
    upload_media_control,
)
from ._markdown_assets import MediaUploaderFn, ingest_markdown_assets, resolve_optional_dir
from ._protocol_blocks import AUDIO_BLOCK_MIME_ALLOWLIST, DOCUMENT_TYPES
from ._protocol_document import MAX_DOCUMENT_BYTES
from .config import CompanionConflictError, CompanionError, CompanionGoneError, ConfigStore
from .documents_store import DocumentMeta, derive_snapshot_doc_id, validate_doc_id
from .protocol_v1 import ProtocolValidationError, normalize_block
from .store import MAX_MEDIA_BYTES

_REQUEST_ID_RE: re.Pattern[str] = re.compile(r"^[A-Za-z0-9][A-Za-z0-9:._-]{0,95}$")
_MAX_JSON_FILE_BYTES: int = 2 * 1024 * 1024

_EXT_MIME_OVERRIDES: dict[str, str] = {
    ".mp3": "audio/mpeg",
    ".m4a": "audio/mp4",
    ".wav": "audio/wav",
    ".aac": "audio/aac",
    ".ogg": "audio/ogg",
    ".oga": "audio/ogg",
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".webp": "image/webp",
    ".gif": "image/gif",
    ".mp4": "video/mp4",
    ".mov": "video/quicktime",
}


def _read_json_file(raw_path: str, *, label: str = "JSON file") -> Any:
    _, raw = read_regular_bytes(raw_path, max_bytes=_MAX_JSON_FILE_BYTES, label=label)
    try:
        return json.loads(raw.decode("utf-8"))
    except Exception as exc:
        raise ValueError(f"Invalid UTF-8 JSON in {label}") from exc


def normalize_escaped_newlines_outside_code_fences(text: str) -> str:
    """Convert literal '\\n' sequences to real newlines outside fenced ``` code blocks."""
    if "\\n" not in text:
        return text
    out_lines: list[str] = []
    in_fence = False
    for line in text.split("\n"):
        if line.lstrip().startswith("```"):
            in_fence = not in_fence
            out_lines.append(line)
        elif in_fence:
            out_lines.append(line)
        else:
            out_lines.append(line.replace("\\n", "\n"))
    return "\n".join(out_lines)


def load_json_or_file(raw: str) -> Any:
    """Load JSON from '-', '@path', an existing file path, or inline JSON text."""
    text = str(raw or "").strip()
    if not text:
        raise ValueError("Empty JSON argument")
    if text == "-":
        return json.loads(sys.stdin.read())
    if text.startswith("@"):
        return _read_json_file(text[1:], label="JSON file")
    if not text.startswith(("{", "[")):
        cand = Path(text).expanduser()
        if cand.exists() or cand.is_symlink():
            return _read_json_file(text, label="JSON file")
    return json.loads(text)


def _guess_mime_type(path: Path) -> str:
    ext = path.suffix.lower()
    if ext in _EXT_MIME_OVERRIDES:
        return _EXT_MIME_OVERRIDES[ext]
    mime, _ = mimetypes.guess_type(path.name)
    return (mime or "application/octet-stream").lower()


def _read_regular_file(raw_path: str) -> tuple[Path, bytes, str]:
    p, data = read_regular_bytes(raw_path, max_bytes=MAX_MEDIA_BYTES, label="Attachment")
    return p, data, _guess_mime_type(p)


def _lookup_miniapp_metadata(
    cfg_store: ConfigStore, app_id: str, *, conversation_id: str | None = None
) -> dict[str, Any] | None:
    try:
        qs = f"?{urlencode({'conversationId': conversation_id})}" if conversation_id else ""
        st, data = control_request(cfg_store, "GET", f"/local/v1/apps{qs}", timeout=5.0)
        if st == 200 and data.get("ok"):
            for item in data.get("items") or []:
                if isinstance(item, Mapping) and str(item.get("id") or "") == app_id:
                    return dict(item)
    except Exception:
        pass
    return None


def _build_audio_block(
    *,
    media_id: str,
    media_ref: str,
    url: str,
    mime_type: str,
    size_bytes: int,
    title: str,
    subtitle: str,
    duration_sec: float,
) -> dict[str, Any]:
    suffix = media_id[-12:] if len(media_id) >= 12 else media_id
    payload: dict[str, Any] = {
        "id": f"aud_{suffix}",
        "mediaRef": media_ref,
        "url": url,
        "title": title[:200],
        "durationSec": max(0.0, float(duration_sec)),
        "mimeType": mime_type,
        "sizeBytes": int(size_bytes),
    }
    if subtitle:
        payload["subtitle"] = subtitle[:200]
    return {"type": "audio", "fallbackText": payload["title"], "payload": payload}


def _append_audio_attachment(
    *,
    p: Path,
    raw: bytes,
    mime: str,
    upload_idx: int,
    audio_idx: int,
    audio_titles: list[str],
    audio_subtitles: list[str],
    audio_durations: list[float],
    cfg_store: ConfigStore,
    blocks: list[dict[str, Any]],
    pending_uploads: list[dict[str, Any]],
    dry_run: bool,
    conversation_id: str | None = None,
) -> None:
    if mime not in AUDIO_BLOCK_MIME_ALLOWLIST:
        raise ValueError(f"Audio MIME {mime!r} not in allowlist")
    pending_uploads.append({"path": str(p), "mimeType": mime, "sizeBytes": len(raw), "kind": "audio"})
    if dry_run:
        med_id = f"med_dryrun_{upload_idx:04d}"
        med_ref, url, size_b = f"media://{med_id}", f"/api/v1/media/{med_id}", len(raw)
    else:
        up = upload_media_control(cfg_store, raw, mime, conversation_id=conversation_id)
        med_id, med_ref, url, size_b = up["mediaId"], up["mediaRef"], up["url"], int(up["sizeBytes"])
    title, subtitle, duration = _pick_audio_meta(
        audio_idx, audio_titles, audio_subtitles, audio_durations, p.stem
    )
    blocks.append(
        _build_audio_block(
            media_id=med_id,
            media_ref=med_ref,
            url=url,
            mime_type=mime,
            size_bytes=size_b,
            title=title,
            subtitle=subtitle,
            duration_sec=duration,
        )
    )


def _build_questions_form_block_from_parsed(parsed: Any) -> dict[str, Any]:
    if isinstance(parsed, list):
        first_q = parsed[0] if parsed and isinstance(parsed[0], Mapping) else {}
        title = str(first_q.get("question") or "Please choose")[:120]
        payload: dict[str, Any] = {
            "cardId": f"card_q_{uuid.uuid4().hex[:10]}",
            "formMode": "choice",
            "title": title,
            "questions": parsed,
        }
    elif isinstance(parsed, Mapping):
        payload = dict(parsed)
        payload.setdefault("cardId", f"card_q_{uuid.uuid4().hex[:10]}")
        payload.setdefault("formMode", "choice")
        payload.setdefault("title", "Please choose")
    else:
        raise ValueError("--questions must be a JSON array or object")
    return {"type": "form_card", "status": "pending", "payload": payload}


def _build_miniapp_card_block(
    args: argparse.Namespace,
    cfg_store: ConfigStore,
    *,
    dry_run: bool,
    conversation_id: str | None = None,
) -> dict[str, Any]:
    app_id = str(args.miniapp_card).strip()
    meta = None if dry_run else _lookup_miniapp_metadata(cfg_store, app_id, conversation_id=conversation_id)
    app_title = str((meta or {}).get("title") or "").strip()
    app_subtitle = str((meta or {}).get("subtitle") or "").strip()

    raw_route = getattr(args, "miniapp_route", None)
    route = (str(raw_route).strip() or "/") if raw_route is not None else "/"
    params_raw = str(getattr(args, "miniapp_params_json", "") or "").strip()
    params = load_json_or_file(params_raw) if params_raw else {}
    if not isinstance(params, Mapping):
        raise ValueError("--miniapp-params-json must be a JSON object")

    title = str(getattr(args, "miniapp_title", "") or "").strip() or app_title or app_id
    subtitle = str(getattr(args, "miniapp_subtitle", "") or "").strip() or app_subtitle
    badge = str(getattr(args, "miniapp_badge", "") or "").strip()

    payload: dict[str, Any] = {
        "cardId": f"card_{app_id}",
        "appId": app_id,
        "appName": app_title or app_id,
        "route": route,
        "params": dict(params),
        "title": title,
    }
    if subtitle:
        payload["subtitle"] = subtitle
    if badge:
        payload["badge"] = badge
    return {"type": "miniapp_card", "status": "ready", "payload": payload}


def _append_document_blocks(
    args: argparse.Namespace,
    cfg_store: ConfigStore,
    blocks: list[dict[str, Any]],
    pending_uploads: list[dict[str, Any]],
    embedded_assets: list[dict[str, Any]],
    *,
    allowed_root: Path | None,
    uploader: MediaUploaderFn | None,
    dry_run: bool,
    conversation_id: str | None = None,
) -> None:
    doc_files = list(getattr(args, "document", None) or [])
    doc_card_ids = list(getattr(args, "document_card", None) or [])
    total_docs = len(doc_files) + len(doc_card_ids)
    if total_docs == 0:
        return
    doc_id_arg = str(getattr(args, "doc_id", "") or "").strip()
    doc_title_arg = str(getattr(args, "doc_title", "") or "").strip()
    doc_subtitle_arg = str(getattr(args, "doc_subtitle", "") or "").strip()
    doc_type_arg = str(getattr(args, "doc_type", "") or "report").strip()
    if doc_type_arg not in DOCUMENT_TYPES:
        raise ValueError(f"Invalid --doc-type: {doc_type_arg!r}")
    doc_version_arg = str(getattr(args, "doc_version", "") or "").strip()
    doc_badge_arg = str(getattr(args, "doc_badge", "") or "").strip()
    single = total_docs == 1

    for doc_path_str in doc_files:
        p, md_text = read_markdown_file(doc_path_str)
        ing = ingest_markdown_assets(
            md_text,
            base_dir=p.resolve().parent,
            allowed_root=allowed_root,
            uploader=uploader,
            dry_run=dry_run,
        )
        embedded_assets.extend(ing.to_dicts())
        rewritten_md = ing.markdown
        md_bytes = rewritten_md.encode("utf-8")
        if len(md_bytes) > MAX_DOCUMENT_BYTES:
            raise ValueError(f"Document exceeds {MAX_DOCUMENT_BYTES} bytes: {p.name}")
        title = (doc_title_arg if single else "") or derive_title_from_markdown(rewritten_md, fallback=p.stem)
        subtitle = doc_subtitle_arg if single else ""
        version = doc_version_arg if single else ""
        badge = doc_badge_arg if single else ""
        content_hash = "sha256:" + hashlib.sha256(md_bytes).hexdigest()
        explicit_doc_id = validate_doc_id(doc_id_arg) if (single and doc_id_arg) else None
        preview_doc_id = explicit_doc_id or derive_snapshot_doc_id(
            content_hash=content_hash, title=title, subtitle=subtitle,
            doc_type=doc_type_arg, version=version, badge=badge, read_only=True,
        )
        pending_uploads.append({"path": str(p), "docId": preview_doc_id, "sizeBytes": len(md_bytes), "kind": "document"})
        if dry_run:
            meta = DocumentMeta(
                preview_doc_id, title, subtitle, doc_type_arg, version, badge, content_hash, len(md_bytes), "", True
            )
            blocks.append({"type": "document_card", "status": "ready", "payload": meta.to_card_payload()})
        else:
            req_payload: dict[str, Any] = {"title": title, "docType": doc_type_arg, "markdown": rewritten_md}
            if explicit_doc_id is not None:
                req_payload["docId"] = explicit_doc_id
            for key, val in (("subtitle", subtitle), ("version", version), ("badge", badge)):
                if val:
                    req_payload[key] = val
            pub = publish_document_control(cfg_store, req_payload, conversation_id=conversation_id)
            blocks.append(pub["cardBlock"])

    for raw_doc_id in doc_card_ids:
        doc_id = validate_doc_id(raw_doc_id)
        if dry_run:
            meta = DocumentMeta(
                doc_id=doc_id,
                title=(doc_title_arg if single else "") or doc_id,
                subtitle=doc_subtitle_arg if single else "",
                doc_type=doc_type_arg,
                version=doc_version_arg if single else "",
                badge=doc_badge_arg if single else "",
                read_only=True,
            )
            blocks.append({"type": "document_card", "status": "ready", "payload": meta.to_card_payload()})
        else:
            fetched = fetch_document_control(cfg_store, doc_id, conversation_id=conversation_id)
            base_meta = build_document_meta_from_dict(fetched.get("document") or {})
            eff_meta = DocumentMeta(
                doc_id=base_meta.doc_id or doc_id,
                title=(doc_title_arg if (single and doc_title_arg) else base_meta.title),
                subtitle=(doc_subtitle_arg if (single and doc_subtitle_arg) else base_meta.subtitle),
                doc_type=base_meta.doc_type,
                version=(doc_version_arg if (single and doc_version_arg) else base_meta.version),
                badge=(doc_badge_arg if (single and doc_badge_arg) else base_meta.badge),
                content_hash=base_meta.content_hash,
                size_bytes=base_meta.size_bytes,
                updated_at=base_meta.updated_at,
                read_only=base_meta.read_only,
            )
            blocks.append({"type": "document_card", "status": "ready", "payload": eff_meta.to_card_payload()})


def _as_str_list(val: Any) -> list[str]:
    if val is None or val == "":
        return []
    if isinstance(val, str):
        return [val]
    return [str(v) for v in val]


def _as_float_list(val: Any) -> list[float]:
    if val is None or val == "":
        return []
    if isinstance(val, (int, float)):
        return [float(val)]
    return [float(v) for v in val]


def _pick_audio_meta(
    idx: int,
    titles: list[str],
    subtitles: list[str],
    durations: list[float],
    fallback_title: str,
) -> tuple[str, str, float]:
    title = (titles[idx].strip() if idx < len(titles) else (titles[0].strip() if len(titles) == 1 and idx == 0 else ""))
    subtitle = (
        subtitles[idx].strip()
        if idx < len(subtitles)
        else (subtitles[0].strip() if len(subtitles) == 1 and idx == 0 else "")
    )
    duration = (
        durations[idx]
        if idx < len(durations)
        else (durations[0] if len(durations) == 1 and idx == 0 else 0.0)
    )
    return title or fallback_title or "Audio", subtitle, float(duration)


def _validate_send_conflicts(args: argparse.Namespace) -> None:
    if bool(getattr(args, "stdin", False)) and bool(getattr(args, "text", "")):
        raise CliArgumentConflictError("--stdin and --text are mutually exclusive")

    stdin_consumers = 1 if getattr(args, "stdin", False) else 0
    for attr in ("questions", "form_json", "miniapp_params_json"):
        if str(getattr(args, attr, "") or "").strip() == "-":
            stdin_consumers += 1
    for attr in ("chart_json", "miniapp_card_json"):
        for raw_item in _as_str_list(getattr(args, attr, None)):
            if raw_item.strip() == "-":
                stdin_consumers += 1
    if stdin_consumers > 1:
        raise CliArgumentConflictError("stdin ('-') can only be consumed once per send")

    total_docs = (
        len(list(getattr(args, "document", None) or []))
        + len(list(getattr(args, "document_card", None) or []))
    )
    used_doc_flags = [
        flag
        for flag, attr in (
            ("--doc-id", "doc_id"),
            ("--doc-title", "doc_title"),
            ("--doc-subtitle", "doc_subtitle"),
            ("--doc-version", "doc_version"),
            ("--doc-badge", "doc_badge"),
        )
        if str(getattr(args, attr, "") or "").strip()
    ]
    if total_docs > 1 and used_doc_flags:
        raise CliArgumentConflictError(
            f"Single-document metadata flags ({', '.join(used_doc_flags)}) cannot be used with multiple documents"
        )
    if total_docs == 0 and used_doc_flags:
        raise CliArgumentConflictError("Document metadata flags require --document or --document-card")

    has_miniapp_card = bool(str(getattr(args, "miniapp_card", "") or "").strip())
    has_miniapp_meta = (getattr(args, "miniapp_route", None) is not None) or any(
        str(getattr(args, attr, "") or "").strip()
        for attr in ("miniapp_params_json", "miniapp_title", "miniapp_subtitle", "miniapp_badge")
    )
    if not has_miniapp_card and has_miniapp_meta:
        raise CliArgumentConflictError("Mini-app card metadata flags require --miniapp-card")


def cmd_send(args: argparse.Namespace, cfg_store: ConfigStore) -> int:
    dry_run = bool(getattr(args, "dry_run", False))
    blocks: list[dict[str, Any]] = []
    pending_uploads: list[dict[str, Any]] = []
    embedded_assets: list[dict[str, Any]] = []
    upload_idx = 0
    audio_idx = 0

    eff_conv = resolve_conversation_id_arg(getattr(args, "conversation", None))
    conv_opt = eff_conv if eff_conv != "dm:default" else None
    try:
        _validate_send_conflicts(args)

        request_id = str(getattr(args, "request_id", "") or "").strip()
        if request_id and _REQUEST_ID_RE.fullmatch(request_id) is None:
            raise ValueError("Invalid --request-id format")
        allowed_root = resolve_optional_dir(getattr(args, "asset_root", ""), "--asset-root")
        uploader: MediaUploaderFn | None = (
            None if dry_run else (lambda b, m: upload_media_control(cfg_store, b, m, conversation_id=conv_opt))
        )

        audio_titles = _as_str_list(getattr(args, "audio_title", None))
        audio_subtitles = _as_str_list(getattr(args, "audio_subtitle", None))
        audio_durations = _as_float_list(getattr(args, "audio_duration", None))
        max_audio_meta = max(len(audio_titles), len(audio_subtitles), len(audio_durations))

        media_entries = [_read_regular_file(p) for p in (args.media or [])]
        audio_entries = [_read_regular_file(p) for p in (getattr(args, "audio", None) or [])]
        total_audio_count = sum(1 for _, _, mime in media_entries if mime.startswith("audio/")) + len(audio_entries)
        if max_audio_meta > total_audio_count:
            raise CliArgumentConflictError("Audio metadata flags exceed the number of audio attachments")

        raw_text = sys.stdin.read() if args.stdin else (args.text or "")
        if raw_text:
            clean_text = normalize_escaped_newlines_outside_code_fences(raw_text)
            ing = ingest_markdown_assets(
                clean_text, base_dir=Path.cwd(), allowed_root=allowed_root, uploader=uploader, dry_run=dry_run
            )
            embedded_assets.extend(ing.to_dicts())
            blocks.append({"type": "markdown_text", "payload": {"text": ing.markdown, "format": "markdown"}})

        for p, raw, mime in media_entries:
            upload_idx += 1
            if mime.startswith("audio/"):
                _append_audio_attachment(
                    p=p, raw=raw, mime=mime, upload_idx=upload_idx, audio_idx=audio_idx,
                    audio_titles=audio_titles, audio_subtitles=audio_subtitles, audio_durations=audio_durations,
                    cfg_store=cfg_store, blocks=blocks, pending_uploads=pending_uploads, dry_run=dry_run,
                    conversation_id=conv_opt,
                )
                audio_idx += 1
            else:
                kind = "video" if mime.startswith("video/") else "image"
                pending_uploads.append({"path": str(p), "mimeType": mime, "sizeBytes": len(raw), "kind": kind})
                if dry_run:
                    med_id = f"med_dryrun_{upload_idx:04d}"
                    med_ref, url, out_mime = f"media://{med_id}", f"/api/v1/media/{med_id}", mime
                else:
                    up = upload_media_control(cfg_store, raw, mime, conversation_id=conv_opt)
                    med_ref, url, out_mime = up["mediaRef"], up["url"], up["mimeType"]
                blocks.append({"type": "media", "payload": {"mediaKind": kind, "mediaRef": med_ref, "url": url, "mimeType": out_mime}})

        for p, raw, mime in audio_entries:
            upload_idx += 1
            _append_audio_attachment(
                p=p, raw=raw, mime=mime, upload_idx=upload_idx, audio_idx=audio_idx,
                audio_titles=audio_titles, audio_subtitles=audio_subtitles, audio_durations=audio_durations,
                cfg_store=cfg_store, blocks=blocks, pending_uploads=pending_uploads, dry_run=dry_run,
                conversation_id=conv_opt,
            )
            audio_idx += 1

        raw_questions = str(getattr(args, "questions", "") or "").strip()
        if raw_questions:
            blocks.append(_build_questions_form_block_from_parsed(load_json_or_file(raw_questions)))

        if args.form_json:
            form_blk = load_json_or_file(args.form_json)
            blocks.append(form_blk if isinstance(form_blk, Mapping) and "type" in form_blk else {"type": "form_card", "payload": form_blk})

        for chart_raw in _as_str_list(getattr(args, "chart_json", None)):
            chart_blk = load_json_or_file(chart_raw)
            blocks.append(chart_blk if isinstance(chart_blk, Mapping) and "type" in chart_blk else {"type": "chart", "payload": chart_blk})

        if args.miniapp_card:
            blocks.append(_build_miniapp_card_block(args, cfg_store, dry_run=dry_run, conversation_id=conv_opt))
        for raw_card in _as_str_list(getattr(args, "miniapp_card_json", None)):
            card_obj = load_json_or_file(raw_card)
            if isinstance(card_obj, Mapping) and "type" in card_obj:
                blocks.append(dict(card_obj))
            elif isinstance(card_obj, Mapping):
                blocks.append({"type": "miniapp_card", "status": "ready", "payload": dict(card_obj)})
            else:
                raise ValueError("--miniapp-card-json must be a JSON object")

        _append_document_blocks(
            args, cfg_store, blocks, pending_uploads, embedded_assets,
            allowed_root=allowed_root, uploader=uploader, dry_run=dry_run, conversation_id=conv_opt,
        )

        if not blocks:
            return emit_cli_error("empty_send", "Message must include at least one block.", exit_code=2)

        normalized_blocks = [normalize_block(blk, inbound=False) for blk in blocks]
    except CliArgumentConflictError as exc:
        return emit_cli_error("conflicting_arguments", str(exc), exit_code=2)
    except ControlPlaneUnreachableError:
        raise
    except (CompanionConflictError, CompanionGoneError) as exc:
        return emit_cli_error(exc.code, exc.public_message, exit_code=1)
    except (ValueError, FileNotFoundError, PermissionError, CompanionError, ProtocolValidationError) as exc:
        return emit_cli_error("invalid_request", str(exc), exit_code=2)
    except Exception as exc:
        return emit_cli_error("send_failed", str(exc), exit_code=1)

    body: dict[str, Any] = {"blocks": normalized_blocks, "senderRole": args.sender_role, "noVoice": bool(args.no_voice)}
    if eff_conv != "dm:default":
        body["conversationId"] = eff_conv
    if request_id:
        body["clientMsgId"] = request_id
    if args.invocation_id:
        body["invocationId"] = args.invocation_id
    if args.reply_to:
        body["replyToMsgId"] = args.reply_to

    if dry_run:
        print(
            json.dumps(
                {
                    "ok": True,
                    "dryRun": True,
                    "request": body,
                    "pendingUploads": pending_uploads,
                    "embeddedAssets": embedded_assets,
                },
                ensure_ascii=False,
            )
        )
        return 0

    st, data = control_request(cfg_store, "POST", "/local/v1/send", body)
    print(json.dumps(data, ensure_ascii=False))
    return 0 if st in (200, 201) else 1


__all__ = [
    "_build_audio_block",
    "_build_questions_form_block_from_parsed",
    "_guess_mime_type",
    "cmd_send",
    "load_json_or_file",
    "normalize_escaped_newlines_outside_code_fences",
]

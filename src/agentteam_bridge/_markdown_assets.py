"""CommonMark/GFM Markdown local asset lexer, fail-closed ingestion, and atomic rewrite (TD-384)."""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import re
from typing import Any, Callable, Mapping, NamedTuple, Sequence
from urllib.parse import unquote

from ._asset_security import (
    ATTACHMENT_EXTENSIONS, AssetKind, LocalAssetPayload, MAX_MARKDOWN_EMBEDDED_ASSETS,
    MAX_MARKDOWN_TOTAL_ASSET_BYTES, MarkdownAssetError, read_local_asset,
)
from .config import CompanionValidationError

MediaUploaderFn = Callable[[bytes, str], Mapping[str, Any]]
_ASCII_PUNCT: frozenset[str] = frozenset(r"""!"#$%&'()*+,-./:;<=>?@[\]^_`{|}~""")
_FENCE_OPEN_RE = re.compile(r"^ {0,3}(`{3,}|~{3,})(.*)$")
_HTML_MEDIA_TAG_RE = re.compile(r"""<(?:img|video|audio|source)(?=[\s/>])(?:"[^"]*"|'[^']*'|[^>"'])*>""", re.IGNORECASE)
_HTML_SRC_ATTR_RE = re.compile(r"""\bsrc\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+))""", re.IGNORECASE)
_ANGLE_DEST_RE = re.compile(r"<((?:\\[\x21-\x2f\x3a-\x40\x5b-\x60\x7b-\x7e]|[^<>\r\n\\])*)>")
_AUTOLINK_FILE_RE = re.compile(r"<(file://[^\s<>]+)>", re.IGNORECASE)
_BARE_FILE_RE = re.compile(r"file://[^\s)>\]\"']+", re.IGNORECASE)
_TITLE_RE = re.compile(r"""(?:"(?:\\[\x21-\x2f\x3a-\x40\x5b-\x60\x7b-\x7e]|[^"\\])*"|'(?:\\[\x21-\x2f\x3a-\x40\x5b-\x60\x7b-\x7e]|[^'\\])*'|\((?:\\[\x21-\x2f\x3a-\x40\x5b-\x60\x7b-\x7e]|[^()\\])*\))""")
_SCHEME_RE = re.compile(r"^([A-Za-z][A-Za-z0-9+.-]+):")
_PASSTHROUGH_PREFIXES: tuple[str, ...] = (
    "#", "/api/v1/media/", "/api/v2/media/", "/api/v1/documents/", "/api/v2/documents/", "media://", "//",
)


@dataclass(frozen=True)
class IngestedMarkdownAsset:
    basename: str; kind: AssetKind; mime_type: str; size_bytes: int; sha256: str; media_id: str; rewrite_target: str; deduplicated: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "basename": self.basename, "kind": self.kind, "mimeType": self.mime_type, "sizeBytes": self.size_bytes,
            "sha256": self.sha256, "mediaId": self.media_id, "rewriteTarget": self.rewrite_target, "deduplicated": self.deduplicated,
        }


@dataclass(frozen=True)
class MarkdownAssetIngestionResult:
    markdown: str; assets: tuple[IngestedMarkdownAsset, ...]

    def to_dicts(self) -> list[dict[str, Any]]:
        return [a.to_dict() for a in self.assets]


@dataclass
class _RefDef:
    key: str; line_start: int; full_end: int; dest_start: int; dest_end: int; raw_dest: str; title_raw: str
    used_by_image: bool = False; used_by_link: bool = False


class _SpanOp(NamedTuple):
    start: int; end: int; kind: str; target: str = ""; require_media_only: bool = False; alt: str = ""; title_raw: str = ""


def _norm_label(raw: str) -> str:
    return " ".join(raw.strip().split()).casefold()


def resolve_optional_dir(raw: Any, field_name: str) -> Path | None:
    if raw is None or raw == "":
        return None
    if not isinstance(raw, str) or any(ord(ch) < 32 or ord(ch) == 127 for ch in raw):
        raise CompanionValidationError(f"Invalid {field_name}", code="invalid_request")
    if not (trimmed := raw.strip()):
        return None
    if not (p := Path(trimmed).expanduser().resolve()).is_dir():
        raise CompanionValidationError(f"{field_name} must be an existing directory", code="invalid_request")
    return p


def _skip_ws(s: str, pos: int, limit: int) -> int:
    while pos < limit and s[pos] in " \t":
        pos += 1
    return pos


def _skip_code_span(s: str, pos: int, limit: int) -> int:
    k = 1
    while pos + k < limit and s[pos + k] == "`":
        k += 1
    cur = pos + k
    while (nxt := s.find("`", cur, limit)) != -1:
        run = 1
        while nxt + run < limit and s[nxt + run] == "`":
            run += 1
        if run == k:
            return nxt + k
        cur = nxt + run
    return pos + k


def _parse_dest(s: str, pos: int, limit: int) -> tuple[int, int, str, int] | None:
    pos = _skip_ws(s, pos, limit)
    if pos >= limit:
        return None
    if s[pos] == "<":
        m = _ANGLE_DEST_RE.match(s, pos, limit)
        return (pos, m.end(), m.group(1), m.end()) if m else None
    j, depth = pos, 0
    while j < limit:
        ch = s[j]
        if ch == "\\" and j + 1 < limit and s[j + 1] in _ASCII_PUNCT:
            j += 2
            continue
        if ch in " \t\r\n" or (ch == ")" and depth == 0):
            break
        depth += 1 if ch == "(" else (-1 if ch == ")" else 0)
        if depth > 32:
            return None
        j += 1
    return (pos, j, s[pos:j], j) if (j > pos and depth == 0) else None


def _parse_bracket(s: str, pos: int, limit: int) -> tuple[str, int] | None:
    if pos >= limit or s[pos] != "[":
        return None
    j, depth = pos + 1, 1
    while j < limit:
        ch = s[j]
        if ch == "\\" and j + 1 < limit and s[j + 1] in _ASCII_PUNCT:
            j += 2
        elif ch == "`":
            j = _skip_code_span(s, j, limit)
        else:
            depth += 1 if ch == "[" else (-1 if ch == "]" else 0)
            if depth == 0:
                return s[pos + 1 : j], j
            j += 1
    return None


def _parse_ref_def_line(s: str, start: int, text_end: int, full_end: int) -> _RefDef | None:
    i = min(start + 3, _skip_ws(s, start, text_end)) if s[start:text_end].startswith(" ") else start
    br = _parse_bracket(s, i, text_end)
    if br is None or not (key := _norm_label(br[0])) or br[1] + 1 >= text_end or s[br[1] + 1] != ":":
        return None
    if (pd := _parse_dest(s, br[1] + 2, text_end)) is None:
        return None
    d_start, d_end, raw_dest, cur = pd
    after_ws = _skip_ws(s, cur, text_end)
    title_raw = ""
    if after_ws < text_end:
        m_t = _TITLE_RE.match(s, after_ws, text_end) if after_ws > cur else None
        if m_t is None or s[m_t.end() : text_end].strip(" \t"):
            return None
        title_raw = m_t.group(0)
    return _RefDef(key, start, full_end, d_start, d_end, raw_dest, title_raw)


def _classify_target(raw_target: str, context: str) -> tuple[bool, bool]:
    target = raw_target.strip()
    if not target or any(target.startswith(p) for p in _PASSTHROUGH_PREFIXES):
        return False, False
    if m_scheme := _SCHEME_RE.match(target):
        scheme = m_scheme.group(1).lower()
        if scheme == "data" or (scheme in ("javascript", "vbscript") and context in ("image", "html_media", "ref_def_unused")):
            raise MarkdownAssetError(f"Forbidden URI scheme: {scheme}", code="markdown_asset_forbidden_scheme", http_status=403)
        return (True, context in ("image", "html_media")) if scheme == "file" else (False, False)
    if context in ("image", "html_media"):
        return True, True
    ext = Path(target.replace("\\", "/")).suffix.lower() or (Path(unquote(target).replace("\\", "/")).suffix.lower() if "%" in target else "")
    if ext in ATTACHMENT_EXTENSIONS:
        return True, False
    return False, False


def _scan_active_ranges_and_refs(s: str) -> tuple[list[tuple[int, int]], dict[str, _RefDef], list[_RefDef]]:
    fence_char, fence_len, in_indented, prev_blank, pos = "", 0, False, True, 0
    ranges, primary_refs, all_refs = [], {}, []
    for raw_line in s.splitlines(keepends=True):
        start, full_end, text_end = pos, pos + len(raw_line), pos + len(raw_line.rstrip("\r\n"))
        pos, line = full_end, s[start:text_end]
        if fence_char:
            if re.match(rf"^ {{0,3}}{re.escape(fence_char)}{{{fence_len},}}[ \t]*$", line):
                fence_char, fence_len = "", 0
            prev_blank, in_indented = False, False
            continue
        if (m_open := _FENCE_OPEN_RE.match(line)) and not (m_open.group(1)[0] == "`" and "`" in m_open.group(2)):
            fence_char, fence_len, prev_blank, in_indented = m_open.group(1)[0], len(m_open.group(1)), False, False
            continue
        if not line.strip(" \t"):
            prev_blank = True
            continue
        indent = 4 if line.startswith("\t") else (len(line) - len(line.lstrip(" ")))
        if (in_indented and indent >= 4) or (not in_indented and prev_blank and indent >= 4):
            in_indented, prev_blank = True, False
            continue
        in_indented, prev_blank = False, False
        if (rdef := _parse_ref_def_line(s, start, text_end, full_end)) is not None:
            all_refs.append(rdef)
            primary_refs.setdefault(rdef.key, rdef)
            continue
        if ranges and ranges[-1][1] == start:
            ranges[-1] = (ranges[-1][0], full_end)
        else:
            ranges.append((start, full_end))
    return ranges, primary_refs, all_refs


def _scan_markdown_ops(s: str, *, ingest_html_media: bool, inline_local_ref_images: bool) -> list[_SpanOp]:
    ranges, primary_refs, all_refs = _scan_active_ranges_and_refs(s)
    ops: list[_SpanOp] = []
    for seg_start, seg_end in ranges:
        i = seg_start
        while i < seg_end:
            ch = s[i]
            if ch == "`":
                i = _skip_code_span(s, i, seg_end)
            elif ch == "\\" and i + 1 < seg_end and s[i + 1] in _ASCII_PUNCT:
                if s[i : i + 3] == r"\![":
                    i += 3
                elif s[i : i + 2] == r"\<" and s[i + 2 : i + 9].lower() == "file://":
                    gt = s.find(">", i + 2, seg_end)
                    i = (gt + 1) if gt != -1 else (i + 2)
                else:
                    i += 2
            elif ch == "<" and (m_al := _AUTOLINK_FILE_RE.match(s, i, seg_end)):
                ops.append(_SpanOp(i, m_al.end(), "autolink_file", m_al.group(1)))
                i = m_al.end()
            elif ch == "<" and ingest_html_media and (m_tag := _HTML_MEDIA_TAG_RE.match(s, i, seg_end)):
                if m_src := _HTML_SRC_ATTR_RE.search(s, i + 1, m_tag.end() - 1):
                    grp = 1 if m_src.group(1) is not None else (2 if m_src.group(2) is not None else 3)
                    should, req_m = _classify_target(m_src.group(grp), "html_media")
                    if should:
                        ops.append(_SpanOp(m_src.start(grp), m_src.end(grp), "html_unquoted" if grp == 3 else "dest", m_src.group(grp), req_m))
                i = m_tag.end()
            elif ((ch == "!" and i + 1 < seg_end and s[i + 1] == "[") or ch == "[") and (br := _parse_bracket(s, i + (1 if ch == "!" else 0), seg_end)) is not None:
                is_img, (label_txt, br_end) = (ch == "!"), br
                nxt = br_end + 1
                if nxt < seg_end and s[nxt] == "(" and (pd := _parse_dest(s, nxt + 1, seg_end)) is not None:
                    d_start, d_end, raw_d, cur = pd
                    cur = _skip_ws(s, cur, seg_end)
                    if cur < seg_end and (m_t := _TITLE_RE.match(s, cur, seg_end)) is not None:
                        cur = _skip_ws(s, m_t.end(), seg_end)
                    if cur < seg_end and s[cur] == ")":
                        should, req_m = _classify_target(raw_d, "image" if is_img else "link")
                        if should:
                            ops.append(_SpanOp(d_start, d_end, "dest", raw_d, req_m))
                        i = (i + 1) if (not should and not is_img and ("![" in label_txt or "<" in label_txt)) else (cur + 1)
                        continue
                ref_key, ref_end = (_norm_label(br2[0] or label_txt), br2[1]) if (nxt < seg_end and s[nxt] == "[" and (br2 := _parse_bracket(s, nxt, seg_end)) is not None) else (_norm_label(label_txt), br_end)
                if ref_key and ref_key in primary_refs:
                    rdef = primary_refs[ref_key]
                    if is_img:
                        rdef.used_by_image = True
                        should, req_m = _classify_target(rdef.raw_dest, "image")
                        if should and inline_local_ref_images:
                            ops.append(_SpanOp(i, ref_end + 1, "ref_image", rdef.raw_dest, req_m, label_txt, rdef.title_raw))
                    else:
                        rdef.used_by_link = True
                    i = ref_end + 1
                else:
                    i += 1
            elif (i == seg_start or s[i - 1] in " \t\r\n([{") and (m_bf := _BARE_FILE_RE.match(s, i, seg_end)):
                ops.append(_SpanOp(i, m_bf.end(), "bare_file", m_bf.group(0)))
                i = m_bf.end()
            else:
                i += 1

    for rdef in all_refs:
        if rdef.used_by_image and not rdef.used_by_link and inline_local_ref_images:
            if _classify_target(rdef.raw_dest, "image")[0]:
                ops.append(_SpanOp(rdef.line_start, rdef.full_end, "remove_line"))
        else:
            should, req_m = _classify_target(rdef.raw_dest, "image" if rdef.used_by_image else ("link" if rdef.used_by_link else "ref_def_unused"))
            if should:
                ops.append(_SpanOp(rdef.dest_start, rdef.dest_end, "dest", rdef.raw_dest, req_m))
    return sorted(ops, key=lambda op: op.start)


def ingest_markdown_assets(
    markdown: str, *, base_dir: Path | None, uploader: MediaUploaderFn | None,
    dry_run: bool = False, allowed_root: Path | None = None,
    ingest_html_media: bool = True, inline_local_ref_images: bool = True,
    max_assets: int = MAX_MARKDOWN_EMBEDDED_ASSETS, max_total_bytes: int = MAX_MARKDOWN_TOTAL_ASSET_BYTES,
) -> MarkdownAssetIngestionResult:
    if not markdown or not (ops := _scan_markdown_ops(markdown, ingest_html_media=ingest_html_media, inline_local_ref_images=inline_local_ref_images)):
        return MarkdownAssetIngestionResult(markdown=markdown, assets=())
    payloads: list[LocalAssetPayload | None] = []
    unique_keys: set[tuple[str, str]] = set()
    total_bytes = 0
    for op in ops:
        if op.kind == "remove_line":
            payloads.append(None)
            continue
        pl = read_local_asset(op.target, base_dir=base_dir, allowed_root=allowed_root, require_media_only=op.require_media_only)
        key = (pl.sha256, pl.mime_type)
        if key not in unique_keys:
            if len(unique_keys) + 1 > max_assets or total_bytes + pl.size_bytes > max_total_bytes:
                raise MarkdownAssetError("Markdown asset quota exceeded: markdown", code="markdown_asset_quota_exceeded", http_status=400)
            unique_keys.add(key)
            total_bytes += pl.size_bytes
        payloads.append(pl)
    if not dry_run and unique_keys and uploader is None:
        raise CompanionValidationError("Media uploader is required", code="invalid_request")

    uploaded: dict[tuple[str, str], tuple[str, str]] = {}
    assets, repls = [], []
    for op, pl in zip(ops, payloads):
        if op.kind == "remove_line" or pl is None:
            repls.append((op.start, op.end, ""))
            continue
        key = (pl.sha256, pl.mime_type)
        if key in uploaded:
            med_id, rw, dedup = uploaded[key][0], uploaded[key][1], True
        elif dry_run:
            med_id = f"med_dryrun_{pl.sha256[:12]}"
            rw, dedup = f"/api/v1/media/{med_id}", False
            uploaded[key] = (med_id, rw)
        else:
            assert uploader is not None
            up = uploader(pl.raw_bytes, pl.mime_type)
            med_id, rw, dedup = str(up["mediaId"]), str(up.get("url") or f"/api/v1/media/{up['mediaId']}"), bool(up.get("deduplicated", False))
            uploaded[key] = (med_id, rw)
        assets.append(IngestedMarkdownAsset(pl.basename, pl.kind, pl.mime_type, pl.size_bytes, pl.sha256, med_id, rw, dedup))
        lbl = pl.basename.replace("]", "\\]")
        rep = (
            f"![{op.alt}]({rw}{' ' + op.title_raw if op.title_raw else ''})" if op.kind == "ref_image"
            else (f"![{lbl}]({rw})" if pl.kind == "image" else f"[{lbl}]({rw})") if op.kind == "autolink_file"
            else f"[{lbl}]({rw})" if op.kind == "bare_file" else (f'"{rw}"' if op.kind == "html_unquoted" else rw)
        )
        repls.append((op.start, op.end, rep))
    out = markdown
    for st, en, rep in reversed(repls):
        out = out[:st] + rep + out[en:]
    return MarkdownAssetIngestionResult(markdown=out, assets=tuple(assets))


def make_store_media_uploader(store: Any, *, conversation_id: str | None = None) -> MediaUploaderFn:
    def _upload(raw_bytes: bytes, mime_type: str) -> dict[str, Any]:
        if conversation_id is not None:
            rec = store.save_media(raw_bytes=raw_bytes, mime_type=mime_type, conversation_id=conversation_id)
        else:
            rec = store.save_media(raw_bytes=raw_bytes, mime_type=mime_type)
        return {"mediaId": rec.media_id, "url": f"/api/v1/media/{rec.media_id}", "deduplicated": bool(rec.deduplicated)}
    return _upload


def ingest_markdown_blocks(
    blocks: Sequence[Mapping[str, Any]], *, store: Any,
    base_dir: Path | None = None, allowed_root: Path | None = None,
    conversation_id: str | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    uploader = make_store_media_uploader(store, conversation_id=conversation_id)
    out_blocks, all_assets = [], []
    for blk in blocks:
        blk_copy = dict(blk)
        payload = blk_copy.get("payload")
        if blk_copy.get("type") == "markdown_text" and isinstance(payload, Mapping) and isinstance(payload.get("text"), str) and payload["text"]:
            res = ingest_markdown_assets(payload["text"], base_dir=base_dir, allowed_root=allowed_root, uploader=uploader)
            blk_copy["payload"] = {**payload, "text": res.markdown}
            all_assets.extend(res.to_dicts())
        out_blocks.append(blk_copy)
    return out_blocks, all_assets

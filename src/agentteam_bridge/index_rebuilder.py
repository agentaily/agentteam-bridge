"""Rebuildable SQLite acceleration index detector and atomic rebuilder (TD-485)."""
from __future__ import annotations

from contextlib import nullcontext
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import secrets
import sqlite3
import time
from typing import Any, Callable, Literal, Mapping

from ._canonical_json import (
    canonical_file_lock,
    load_machine_bindings,
    load_machine_devices,
    load_machine_skills,
    load_workspace_favorites,
    load_workspace_media_index,
    load_workspace_quick_phrases,
    read_json_nofollow,
)
from ._canonical_ledger import WorkspaceLedgerStore, replay_ledger_into_conn
from ._store_bindings import sanitize_cwd_label
from ._store_schema import INIT_SCHEMA_SQL
from ._workspace_paths import (
    FALLBACK_DIR_NAME,
    FALLBACK_WORKSPACE_KEY,
    INDEX_SCHEMA_VERSION,
    assert_contained_nofollow,
    resolve_workspace_storage,
)
from .config import CompanionError, ensure_dir_0700
from .telemetry import ZeroPIITelemetry

_O_NOFOLLOW: int = getattr(os, "O_NOFOLLOW", 0)


@dataclass(frozen=True)
class RebuildReport:
    trigger: str
    outcome: Literal["ok", "degraded", "failed"]
    workspaces_scanned: int
    missing_workspaces: int
    conversations_restored: int
    messages_restored: int
    favorites_restored: int
    media_restored: int
    documents_restored: int
    quick_phrases_restored: int
    devices_restored: int
    skipped_lines: int
    elapsed_ms: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.outcome != "failed",
            "trigger": self.trigger,
            "outcome": self.outcome,
            "workspacesScanned": self.workspaces_scanned,
            "missingWorkspaces": self.missing_workspaces,
            "conversationsRestored": self.conversations_restored,
            "messagesRestored": self.messages_restored,
            "favoritesRestored": self.favorites_restored,
            "mediaRestored": self.media_restored,
            "documentsRestored": self.documents_restored,
            "quickPhrasesRestored": self.quick_phrases_restored,
            "devicesRestored": self.devices_restored,
            "skippedLines": self.skipped_lines,
            "elapsedMs": self.elapsed_ms,
        }


def _stat_sig(path: Path) -> tuple[str, int, int] | None:
    try:
        st = os.lstat(path)
    except OSError:
        return None
    h = hashlib.sha256(str(path).encode("utf-8")).hexdigest()[:16]
    return h, int(st.st_size), int(st.st_mtime_ns)


class IndexRebuilder:
    """Detects missing/corrupt/drifted cache/index.db and atomically rebuilds from Canonical files."""

    def __init__(
        self,
        machine_dir: str | Path,
        *,
        clock: Callable[[], float] = time.time,
        telemetry: ZeroPIITelemetry | None = None,
    ) -> None:
        self.machine_dir = Path(machine_dir).expanduser().resolve()
        self.cache_dir = self.machine_dir / "cache"
        self.index_db_path = self.cache_dir / "index.db"
        self._clock = clock
        self._telemetry = telemetry

    def _emit_rebuild(self, report: RebuildReport, *, error_code: str = "") -> None:
        if self._telemetry is not None:
            self._telemetry.emit(
                "at_storage_index_rebuild",
                {
                    "trigger": report.trigger,
                    "outcome": report.outcome,
                    "workspacesScanned": report.workspaces_scanned,
                    "missingWorkspaces": report.missing_workspaces,
                    "messagesRestored": report.messages_restored,
                    "mediaRestored": report.media_restored,
                    "documentsRestored": report.documents_restored,
                    "skippedLines": report.skipped_lines,
                    "elapsedMs": report.elapsed_ms,
                    "errorCode": error_code,
                },
            )

    def _active_workspace_dirs(self) -> list[tuple[str, Path]]:
        found: dict[str, Path] = {FALLBACK_WORKSPACE_KEY: (self.machine_dir / FALLBACK_DIR_NAME).resolve()}
        for item in load_machine_bindings(self.machine_dir).values():
            try:
                ws = resolve_workspace_storage(
                    machine_dir=self.machine_dir,
                    workspace_root=str(item.get("workspaceRoot") or ""),
                    data_dir_override=str(item.get("dataDirOverride") or ""),
                )
            except CompanionError:
                continue
            if ws.status == "ready":
                found[ws.workspace_key] = ws.data_dir
        return sorted(found.items(), key=lambda kv: kv[0])

    def compute_canonical_fingerprint(self) -> str:
        sigs: list[tuple[str, int, int]] = []
        for name in ("paired-devices.json", "session-bindings.json", "skills.json"):
            s = _stat_sig(self.machine_dir / name)
            if s is not None:
                sigs.append(s)
        for _, ws_dir in self._active_workspace_dirs():
            if not ws_dir.is_dir():
                continue
            for rel in ("ledger/favorites.json", "media/index.json", "documents/index.json", "quick-phrases.json"):
                s = _stat_sig(ws_dir / rel)
                if s is not None:
                    sigs.append(s)
            conv_dir = ws_dir / "ledger" / "conversations"
            if conv_dir.is_dir():
                for f in sorted(conv_dir.glob("dm__*.jsonl"), key=lambda p: p.name):
                    s = _stat_sig(f)
                    if s is not None:
                        sigs.append(s)
        raw = json.dumps(sorted(sigs), separators=(",", ":")).encode("utf-8")
        return hashlib.sha256(raw).hexdigest()

    def detect_rebuild_trigger(self) -> str | None:
        if not self.index_db_path.is_file():
            return "missing"
        conn: sqlite3.Connection | None = None
        try:
            conn = sqlite3.connect(str(self.index_db_path), isolation_level=None)
            chk = conn.execute("PRAGMA quick_check").fetchone()
            if not chk or str(chk[0]).lower() != "ok":
                return "corrupt"
            rows = conn.execute("SELECT key, value FROM index_meta").fetchall()
            meta = {str(r[0]): str(r[1]) for r in rows}
            if meta.get("index_schema_version") != str(INDEX_SCHEMA_VERSION) or meta.get("rebuild_status") == "rebuilding":
                return "schema_upgrade"
            if meta.get("canonical_fingerprint") != self.compute_canonical_fingerprint():
                return "canonical_drift"
            return None
        except sqlite3.DatabaseError:
            return "corrupt"
        except sqlite3.Error:
            return "schema_upgrade"
        finally:
            if conn is not None:
                try:
                    conn.close()
                except sqlite3.Error:
                    pass

    def _replay_machine_canonical(
        self, conn: sqlite3.Connection
    ) -> tuple[int, dict[str, Path], set[str], dict[str, str]]:
        devices_restored = 0
        for dev in load_machine_devices(self.machine_dir).values():
            conn.execute(
                "INSERT OR REPLACE INTO paired_devices (device_id, device_name, x25519_pubkey_b64,"
                " token_hash, status, paired_at_ms, last_seen_at_ms) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    str(dev["deviceId"]), str(dev.get("deviceName") or ""),
                    str(dev.get("x25519PubkeyB64") or ""), str(dev.get("tokenHash") or ""),
                    str(dev.get("status") or "active"), int(dev.get("pairedAtMs") or 0),
                    int(dev.get("lastSeenAtMs") or 0),
                ),
            )
            devices_restored += 1
        for sk in load_machine_skills(self.machine_dir).values():
            conn.execute(
                "INSERT OR REPLACE INTO skills_registry (skill_id, command, title, description, source, updated_at_ms)"
                " VALUES (?, ?, ?, ?, ?, ?)",
                (
                    str(sk["skillId"]), str(sk["command"]), str(sk["title"]),
                    str(sk.get("description") or ""), str(sk.get("source") or "custom"),
                    int(sk.get("updatedAtMs") or 0),
                ),
            )
        ready_ws: dict[str, Path] = {FALLBACK_WORKSPACE_KEY: (self.machine_dir / FALLBACK_DIR_NAME).resolve()}
        missing_ws: set[str] = set()
        binding_ws_by_cid: dict[str, str] = {"dm:default": FALLBACK_WORKSPACE_KEY}
        for cid, b in load_machine_bindings(self.machine_dir).items():
            ws_root = str(b.get("workspaceRoot") or "")
            ov = str(b.get("dataDirOverride") or "")
            local_cwd = str(b.get("localCwd") or ws_root)
            try:
                ws = resolve_workspace_storage(
                    machine_dir=self.machine_dir, workspace_root=ws_root, data_dir_override=ov
                )
                ws_key, ws_status = ws.workspace_key, ws.status
                if ws.status == "ready":
                    ready_ws[ws.workspace_key] = ws.data_dir
                    binding_ws_by_cid[cid] = ws.workspace_key
                else:
                    binding_ws_by_cid[cid] = ""
                    if str(b.get("status") or "active") == "active":
                        missing_ws.add(ws.workspace_key)
            except CompanionError:
                ws_key, ws_status = FALLBACK_WORKSPACE_KEY, "missing"
                binding_ws_by_cid[cid] = ""
                if str(b.get("status") or "active") == "active":
                    missing_ws.add(cid)
            meta_json = json.dumps(b.get("terminalMeta") or {}, ensure_ascii=False, separators=(",", ":"))
            conn.execute(
                "INSERT OR REPLACE INTO session_bindings (conversation_id, title, adapter_kind, adapter_preset,"
                " cli_session_id, local_cwd, workspace_root, data_dir_override, workspace_key, workspace_status,"
                " cwd_label, terminal_meta_json, status, created_at_ms, updated_at_ms, last_active_at_ms)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    cid, str(b.get("title") or "My Agent"), str(b.get("adapterKind") or ""),
                    str(b.get("adapterPreset") or ""), str(b.get("cliSessionId") or ""),
                    local_cwd, ws_root, ov, ws_key, ws_status,
                    str(b.get("cwdLabel") or sanitize_cwd_label(local_cwd or ws_root)),
                    meta_json, str(b.get("status") or "active"),
                    int(b.get("createdAtMs") or 0), int(b.get("updatedAtMs") or 0), int(b.get("lastActiveAtMs") or 0),
                ),
            )
            conn.execute(
                "INSERT OR IGNORE INTO conversations (conversation_id, workspace_key, latest_seq, max_epoch_ms,"
                " reset_generation, updated_at_ms) VALUES (?, ?, 0, 0, 0, ?)",
                (cid, ws_key, int(b.get("updatedAtMs") or 0)),
            )
        return devices_restored, ready_ws, missing_ws, binding_ws_by_cid

    def _replay_workspace_canonical(
        self,
        conn: sqlite3.Connection,
        *,
        ws_key: str,
        ws_dir: Path,
        binding_ws_by_cid: Mapping[str, str],
        strict: bool,
        counts: dict[str, int],
    ) -> bool:
        degraded = False

        def _guarded(fn: Callable[[], None]) -> None:
            nonlocal degraded
            try:
                fn()
            except CompanionError:
                if strict:
                    raise
                degraded = True
            except (ValueError, KeyError, TypeError, OSError) as exc:
                if strict:
                    raise CompanionError(
                        "Corrupt canonical workspace file detected",
                        code="corrupt_canonical_ledger",
                        http_status=500,
                    ) from exc
                degraded = True

        ledger = WorkspaceLedgerStore(ws_dir, telemetry=self._telemetry)
        cids: list[str] = []
        _guarded(lambda: cids.extend(ledger.list_conversation_ids()))
        for cid in cids:
            if binding_ws_by_cid.get(cid) != ws_key:
                continue

            def _replay_cid(cur_cid: str = cid) -> None:
                nonlocal degraded
                records, stats = ledger.iter_records(cur_cid, strict=strict)
                counts["skip"] += stats.torn_tail_skipped + stats.corrupt_lines
                if stats.corrupt_lines > 0:
                    degraded = True
                replay_ledger_into_conn(conn, ws_key, cur_cid, records)
                counts["conv"] += 1

            _guarded(_replay_cid)

        def _replay_favorites() -> None:
            for fav in load_workspace_favorites(ws_dir, telemetry=self._telemetry):
                conn.execute(
                    "INSERT OR REPLACE INTO favorites (workspace_key, message_id, conversation_id,"
                    " category, summary_json, created_at_ms) VALUES (?, ?, ?, ?, ?, ?)",
                    (
                        ws_key, str(fav["messageId"]), str(fav.get("conversationId") or "dm:default"),
                        str(fav.get("category") or "text"),
                        json.dumps(fav.get("summary") or {}, ensure_ascii=False, separators=(",", ":")),
                        int(fav.get("createdAtMs") or 0),
                    ),
                )
                counts["fav"] += 1

        def _replay_media() -> None:
            for med_id, obj in load_workspace_media_index(ws_dir, telemetry=self._telemetry).items():
                rel = str(obj.get("relPath") or "")
                if not rel:
                    continue
                try:
                    blob = assert_contained_nofollow(ws_dir / "media" / rel, root=ws_dir, resource_kind="media")
                except CompanionError:
                    continue
                if not blob.is_file():
                    continue
                conn.execute(
                    "INSERT OR REPLACE INTO media_objects (media_id, workspace_key, sha256, mime_type,"
                    " size_bytes, rel_path, created_at_ms) VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (
                        med_id, ws_key, str(obj.get("sha256") or ""),
                        str(obj.get("mimeType") or "application/octet-stream"),
                        int(obj.get("sizeBytes") or 0), rel, int(obj.get("createdAtMs") or 0),
                    ),
                )
                counts["med"] += 1

        def _replay_documents() -> None:
            doc_index = read_json_nofollow(ws_dir / "documents" / "index.json", root=ws_dir, telemetry=self._telemetry)
            docs_map = (doc_index or {}).get("documents")
            if isinstance(docs_map, Mapping):
                for did, dobj in docs_map.items():
                    if not isinstance(dobj, Mapping):
                        continue
                    mode = str(dobj.get("mode") or "").strip().lower()
                    if mode not in ("", "snapshot"):
                        continue
                    conn.execute(
                        "INSERT OR REPLACE INTO document_index (workspace_key, doc_id, title, doc_type,"
                        " content_hash, size_bytes, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                        (
                            ws_key, str(did), str(dobj.get("title") or did),
                            str(dobj.get("docType") or "report"), str(dobj.get("contentHash") or ""),
                            int(dobj.get("sizeBytes") or 0), str(dobj.get("updatedAt") or ""),
                        ),
                    )
                    counts["doc"] += 1

        def _replay_quick_phrases() -> None:
            for qp in load_workspace_quick_phrases(ws_dir, telemetry=self._telemetry):
                conn.execute(
                    "INSERT OR REPLACE INTO quick_phrases (workspace_key, id, text, updated_at_ms, deleted)"
                    " VALUES (?, ?, ?, ?, 0)",
                    (ws_key, str(qp["id"]), str(qp["text"]), int(qp.get("updatedAtMs") or 0)),
                )
                counts["qp"] += 1

        for step in (_replay_favorites, _replay_media, _replay_documents, _replay_quick_phrases):
            _guarded(step)
        return degraded

    def rebuild(self, *, strict: bool = False, trigger: str = "cli_manual", store: Any = None) -> RebuildReport:
        t0 = self._clock()
        ensure_dir_0700(self.cache_dir)
        store_lock = store._lock if store is not None else nullcontext()
        with canonical_file_lock(self.cache_dir / ".rebuild.lock"):
            with store_lock:
                tmp_path = self.cache_dir / f".index.db.{os.getpid()}.{secrets.token_hex(6)}.tmp"
                fd = os.open(str(tmp_path), os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_NOFOLLOW, 0o600)
                os.close(fd)
                conn: sqlite3.Connection | None = None
                degraded = False
                counts = {"ws": 0, "conv": 0, "fav": 0, "med": 0, "doc": 0, "qp": 0, "skip": 0}
                try:
                    conn = sqlite3.connect(str(tmp_path), isolation_level=None)
                    conn.execute("PRAGMA journal_mode=WAL")
                    conn.execute("PRAGMA synchronous=FULL")
                    conn.execute("PRAGMA foreign_keys=ON")
                    conn.executescript(INIT_SCHEMA_SQL)
                    conn.execute("INSERT OR REPLACE INTO index_meta (key, value) VALUES ('index_schema_version', ?)", (str(INDEX_SCHEMA_VERSION),))
                    conn.execute("INSERT OR REPLACE INTO index_meta (key, value) VALUES ('rebuild_status', 'rebuilding')")

                    devices_restored, ready_ws, missing_ws, binding_ws_by_cid = self._replay_machine_canonical(conn)
                    for ws_key, ws_dir in sorted(ready_ws.items(), key=lambda kv: kv[0]):
                        counts["ws"] += 1
                        if not ws_dir.is_dir():
                            continue
                        if self._replay_workspace_canonical(
                            conn, ws_key=ws_key, ws_dir=ws_dir, binding_ws_by_cid=binding_ws_by_cid,
                            strict=strict, counts=counts,
                        ):
                            degraded = True

                    msg_row = conn.execute("SELECT COUNT(*) FROM messages").fetchone()
                    messages_restored = int(msg_row[0]) if msg_row else 0
                    fp = self.compute_canonical_fingerprint()
                    rebuilt_ms = max(1, int(self._clock() * 1000))
                    status_val = "degraded" if degraded else "ready"
                    for k, v in (
                        ("index_schema_version", str(INDEX_SCHEMA_VERSION)),
                        ("rebuilt_at_ms", str(rebuilt_ms)),
                        ("canonical_fingerprint", fp),
                        ("rebuild_status", status_val),
                    ):
                        conn.execute("INSERT OR REPLACE INTO index_meta (key, value) VALUES (?, ?)", (k, v))
                    conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
                    conn.close()
                    conn = None
                    for suf in ("-wal", "-shm"):
                        Path(f"{tmp_path}{suf}").unlink(missing_ok=True)
                    if store is not None:
                        try:
                            store._conn.close()
                        except Exception:
                            pass
                        for suf in ("-wal", "-shm"):
                            Path(f"{self.index_db_path}{suf}").unlink(missing_ok=True)
                        try:
                            os.replace(str(tmp_path), str(self.index_db_path))
                            if os.name == "posix":
                                os.chmod(self.index_db_path, 0o600)
                        finally:
                            store.reopen_db()
                    else:
                        for suf in ("-wal", "-shm"):
                            Path(f"{self.index_db_path}{suf}").unlink(missing_ok=True)
                        os.replace(str(tmp_path), str(self.index_db_path))
                        if os.name == "posix":
                            os.chmod(self.index_db_path, 0o600)
                    elapsed_ms = max(0, int((self._clock() - t0) * 1000))
                    report = RebuildReport(
                        trigger=str(trigger),
                        outcome="degraded" if degraded else "ok",
                        workspaces_scanned=counts["ws"],
                        missing_workspaces=len(missing_ws),
                        conversations_restored=counts["conv"],
                        messages_restored=messages_restored,
                        favorites_restored=counts["fav"],
                        media_restored=counts["med"],
                        documents_restored=counts["doc"],
                        quick_phrases_restored=counts["qp"],
                        devices_restored=devices_restored,
                        skipped_lines=counts["skip"],
                        elapsed_ms=elapsed_ms,
                    )
                    self._emit_rebuild(report)
                    return report
                except Exception as exc:
                    err_code = str(getattr(exc, "code", "") or type(exc).__name__)
                    err_rep = RebuildReport(
                        trigger=str(trigger), outcome="failed", workspaces_scanned=counts["ws"],
                        missing_workspaces=0, conversations_restored=counts["conv"], messages_restored=0,
                        favorites_restored=counts["fav"], media_restored=counts["med"],
                        documents_restored=counts["doc"], quick_phrases_restored=counts["qp"],
                        devices_restored=0, skipped_lines=counts["skip"],
                        elapsed_ms=max(0, int((self._clock() - t0) * 1000)),
                    )
                    self._emit_rebuild(err_rep, error_code=err_code)
                    raise
                finally:
                    if conn is not None:
                        try:
                            conn.close()
                        except sqlite3.Error:
                            pass
                    for suf in ("", "-wal", "-shm"):
                        Path(f"{tmp_path}{suf}").unlink(missing_ok=True)

    def ensure_ready(self, *, store: Any = None) -> RebuildReport | None:
        trig = self.detect_rebuild_trigger()
        if trig is None:
            return None
        return self.rebuild(strict=False, trigger=trig, store=store)


__all__ = ["IndexRebuilder", "RebuildReport"]

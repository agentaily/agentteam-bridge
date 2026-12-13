"""Read-only AGY runtime activity signal primitives: SQLite WAL frame validation & zero-body messages/ wake probe (L0 leaf)."""
from __future__ import annotations

from dataclasses import dataclass
import errno
import os
from pathlib import Path
import re
import stat
import struct
import time
from typing import Any, Callable, Literal

DEFAULT_WAL_AFTER_TRANSCRIPT_SEC: float = 2.0
DEFAULT_WAL_FRESH_WINDOW_SEC: float = 25.0
DEFAULT_MESSAGES_AFTER_TRANSCRIPT_SEC: float = 0.2
DEFAULT_MESSAGES_FRESH_WINDOW_SEC: float = 120.0
AGY_ERROR_BACKOFF_WINDOW_SEC: float = 180.0
AgyErrorClass = Literal["retrying", "terminal", "expired"]
MAX_WAL_FRAMES_SCAN: int = 512
MAX_MESSAGE_ENTRIES_SCAN: int = 512

WAL_MAGIC_LE: int = 0x377F0682
WAL_MAGIC_BE: int = 0x377F0683
WAL_FORMAT_VERSION: int = 3007000
WAL_HEADER_SIZE: int = 32
WAL_FRAME_HEADER_SIZE: int = 24

_UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_BG_TASK_START_RE = re.compile(r"task id:\s*([0-9a-f-]+/task-\d+)", re.IGNORECASE)
_BG_CRON_DESC_RE = re.compile(r"Task Description:\s*Cron:", re.IGNORECASE)
_BG_TASK_DONE_RE = re.compile(
    r'Task(?:\s+id)?\s+"([0-9a-f-]+/task-\d+)"\s+'
    r"(?:finished|was\s+cancell?ed|cancell?ed|failed|errored|timed\s+out|stopped|killed)",
    re.IGNORECASE,
)
_BG_TASK_STATUS_RE = re.compile(r"Task:\s*([0-9a-f-]+/task-\d+)\s*\n\s*Status:\s*([A-Z_]+)", re.IGNORECASE)
_BG_TASK_SENDER_RE = re.compile(r"\bsender=([0-9a-f-]+/task-\d+)(?=\s|$)", re.IGNORECASE)
_FALLBACK_BG_KEY: str = "__generic_bg_task__"


@dataclass(frozen=True)
class WalActivitySignal:
    exists: bool
    size_bytes: int
    mtime_epoch: float
    valid_header: bool
    has_valid_commit: bool
    valid_commit_frames: int
    frames_scanned: int
    is_active: bool
    error_code: str = ""


@dataclass(frozen=True)
class MessagesWakeSignal:
    exists: bool
    has_undelivered: bool
    latest_undelivered_mtime: float
    latest_message_mtime: float
    read_json_mtime: float
    wake_epoch: float
    is_active: bool
    error_code: str = ""


@dataclass(frozen=True)
class AgyActivitySignals:
    is_active: bool
    source: Literal["none", "wal", "messages", "wal+messages"]
    activity_epoch: float
    wal: WalActivitySignal
    messages: MessagesWakeSignal


_INACTIVE_WAL = WalActivitySignal(
    exists=False,
    size_bytes=0,
    mtime_epoch=0.0,
    valid_header=False,
    has_valid_commit=False,
    valid_commit_frames=0,
    frames_scanned=0,
    is_active=False,
    error_code="",
)
_INACTIVE_MSG = MessagesWakeSignal(
    exists=False,
    has_undelivered=False,
    latest_undelivered_mtime=0.0,
    latest_message_mtime=0.0,
    read_json_mtime=0.0,
    wake_epoch=0.0,
    is_active=False,
    error_code="",
)


def _wal_error(
    error_code: str,
    *,
    exists: bool = False,
    size_bytes: int = 0,
    mtime_epoch: float = 0.0,
) -> WalActivitySignal:
    return WalActivitySignal(
        exists=exists,
        size_bytes=size_bytes,
        mtime_epoch=mtime_epoch,
        valid_header=False,
        has_valid_commit=False,
        valid_commit_frames=0,
        frames_scanned=0,
        is_active=False,
        error_code=error_code,
    )


def _msg_error(error_code: str, *, exists: bool = False) -> MessagesWakeSignal:
    return MessagesWakeSignal(
        exists=exists,
        has_undelivered=False,
        latest_undelivered_mtime=0.0,
        latest_message_mtime=0.0,
        read_json_mtime=0.0,
        wake_epoch=0.0,
        is_active=False,
        error_code=error_code,
    )


def _validate_raw_path(path: Any) -> str | None:
    if isinstance(path, Path):
        raw_path = str(path)
    elif isinstance(path, str):
        raw_path = path
    else:
        return None
    if not raw_path.strip() or "\x00" in raw_path:
        return None
    segs = raw_path.replace("\\", "/").split("/")
    if any(seg == ".." or seg.lower() == "vault" for seg in segs):
        return None
    return raw_path


def _read_exact(fd: int, offset: int, size: int) -> bytes:
    if size <= 0:
        return b""
    os.lseek(fd, offset, os.SEEK_SET)
    chunks: list[bytes] = []
    remaining = size
    while remaining > 0:
        buf = os.read(fd, remaining)
        if not buf:
            break
        chunks.append(buf)
        remaining -= len(buf)
    return b"".join(chunks)


def _wal_checksum(data: bytes, *, big_endian: bool, s0: int = 0, s1: int = 0) -> tuple[int, int]:
    fmt = ">2I" if big_endian else "<2I"
    for x0, x1 in struct.iter_unpack(fmt, data):
        s0 = (s0 + x0 + s1) & 0xFFFFFFFF
        s1 = (s1 + x1 + s0) & 0xFFFFFFFF
    return s0, s1


def probe_agy_wal_activity(
    wal_path: str | Path,
    *,
    transcript_mtime_epoch: float = 0.0,
    now_epoch: float | None = None,
    after_transcript_sec: float = DEFAULT_WAL_AFTER_TRANSCRIPT_SEC,
    fresh_window_sec: float = DEFAULT_WAL_FRESH_WINDOW_SEC,
    max_frames_scan: int = MAX_WAL_FRAMES_SCAN,
    clock: Callable[[], float] = time.time,
) -> WalActivitySignal:
    """Validate an AGY SQLite WAL binary header and bounded commit frames via O_NOFOLLOW read-only I/O."""
    raw_path = _validate_raw_path(wal_path)
    if raw_path is None:
        return _wal_error("invalid_path")

    try:
        lst = os.lstat(raw_path)
    except FileNotFoundError:
        return _wal_error("not_found")
    except OSError:
        return _wal_error("read_error")

    if stat.S_ISLNK(lst.st_mode):
        return _wal_error("symlink_rejected")
    if not stat.S_ISREG(lst.st_mode):
        return _wal_error("not_regular_file")

    open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(raw_path, open_flags)
    except FileNotFoundError:
        return _wal_error("not_found")
    except OSError as exc:
        if exc.errno in (errno.ELOOP, getattr(errno, "EMLINK", -1)):
            return _wal_error("symlink_rejected")
        return _wal_error("read_error")

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return _wal_error("not_regular_file")
        fsize = int(st.st_size)
        wal_mtime = float(st.st_mtime)
        now = float(clock()) if now_epoch is None else float(now_epoch)

        if fsize < WAL_HEADER_SIZE:
            return _wal_error("empty_or_truncated", exists=True, size_bytes=fsize, mtime_epoch=wal_mtime)

        hdr = _read_exact(fd, 0, WAL_HEADER_SIZE)
        if len(hdr) < WAL_HEADER_SIZE:
            return _wal_error("empty_or_truncated", exists=True, size_bytes=fsize, mtime_epoch=wal_mtime)

        magic, fmt_ver, page_size, _ckpt_seq, salt1, salt2, hdr_ck1, hdr_ck2 = struct.unpack(">8I", hdr)
        if magic not in (WAL_MAGIC_LE, WAL_MAGIC_BE):
            return _wal_error("invalid_magic", exists=True, size_bytes=fsize, mtime_epoch=wal_mtime)
        if fmt_ver != WAL_FORMAT_VERSION or not (512 <= page_size <= 65536) or (page_size & (page_size - 1)) != 0:
            return _wal_error("invalid_header", exists=True, size_bytes=fsize, mtime_epoch=wal_mtime)
        if _wal_checksum(hdr[:24], big_endian=(magic == WAL_MAGIC_BE)) != (hdr_ck1, hdr_ck2):
            return _wal_error("invalid_header", exists=True, size_bytes=fsize, mtime_epoch=wal_mtime)

        frame_stride = WAL_FRAME_HEADER_SIZE + page_size
        total_frames = (fsize - WAL_HEADER_SIZE) // frame_stride
        scan_cap = max(1, min(4096, int(max_frames_scan)))
        scan_limit = min(total_frames, scan_cap)

        valid_commit_frames = 0
        frames_scanned = 0
        salt_broken = False

        for idx in range(scan_limit):
            offset = WAL_HEADER_SIZE + idx * frame_stride
            fh = _read_exact(fd, offset, WAL_FRAME_HEADER_SIZE)
            if len(fh) < WAL_FRAME_HEADER_SIZE:
                salt_broken = True
                break
            frames_scanned += 1
            page_no, db_pages, f_salt1, f_salt2, _f_ck1, _f_ck2 = struct.unpack(">6I", fh)
            if f_salt1 != salt1 or f_salt2 != salt2:
                salt_broken = True
                break
            if page_no > 0 and db_pages > 0:
                valid_commit_frames += 1
                break

        if valid_commit_frames == 0 and not salt_broken and total_frames > scan_cap:
            last_offset = WAL_HEADER_SIZE + (total_frames - 1) * frame_stride
            fh = _read_exact(fd, last_offset, WAL_FRAME_HEADER_SIZE)
            if len(fh) == WAL_FRAME_HEADER_SIZE:
                frames_scanned += 1
                page_no, db_pages, f_salt1, f_salt2, _f_ck1, _f_ck2 = struct.unpack(">6I", fh)
                if f_salt1 == salt1 and f_salt2 == salt2 and page_no > 0 and db_pages > 0:
                    valid_commit_frames = 1
    except OSError:
        return _wal_error("read_error")
    finally:
        os.close(fd)

    has_valid_commit = valid_commit_frames > 0
    tp_m = max(0.0, float(transcript_mtime_epoch or 0.0))
    after_tp = (wal_mtime > tp_m + float(after_transcript_sec)) if tp_m > 0.0 else (wal_mtime > 0.0)
    wal_age = now - wal_mtime
    is_fresh = 0.0 <= wal_age <= float(fresh_window_sec)
    is_active = bool(has_valid_commit and after_tp and is_fresh)

    return WalActivitySignal(
        exists=True,
        size_bytes=fsize,
        mtime_epoch=wal_mtime,
        valid_header=True,
        has_valid_commit=has_valid_commit,
        valid_commit_frames=valid_commit_frames,
        frames_scanned=frames_scanned,
        is_active=is_active,
        error_code="",
    )


def probe_agy_messages_wake(
    messages_dir: str | Path,
    *,
    transcript_mtime_epoch: float = 0.0,
    now_epoch: float | None = None,
    after_transcript_sec: float = DEFAULT_MESSAGES_AFTER_TRANSCRIPT_SEC,
    fresh_window_sec: float = DEFAULT_MESSAGES_FRESH_WINDOW_SEC,
    max_entries_scan: int = MAX_MESSAGE_ENTRIES_SCAN,
    clock: Callable[[], float] = time.time,
) -> MessagesWakeSignal:
    """Zero-body lstat/scandir probe over AGY messages/ and messages/undelivered/ wake timestamps."""
    raw_path = _validate_raw_path(messages_dir)
    if raw_path is None:
        return _msg_error("invalid_path")

    try:
        lst = os.lstat(raw_path)
    except FileNotFoundError:
        return _msg_error("not_found")
    except OSError:
        return _msg_error("read_error")

    if stat.S_ISLNK(lst.st_mode):
        return _msg_error("symlink_rejected")
    if not stat.S_ISDIR(lst.st_mode):
        return _msg_error("not_directory")

    cap = max(1, min(4096, int(max_entries_scan)))
    latest_message_mtime = 0.0
    read_json_mtime = 0.0
    has_undelivered = False
    latest_undelivered_mtime = 0.0

    scanned = 0
    try:
        with os.scandir(raw_path) as it:
            for entry in it:
                scanned += 1
                if scanned > cap:
                    break
                name = entry.name
                if not name or name.startswith(".") or not name.endswith(".json"):
                    continue
                try:
                    est = os.lstat(entry.path)
                except OSError:
                    continue
                if stat.S_ISLNK(est.st_mode) or not stat.S_ISREG(est.st_mode):
                    continue
                mt = float(est.st_mtime)
                if name == "read.json":
                    read_json_mtime = max(read_json_mtime, mt)
                else:
                    latest_message_mtime = max(latest_message_mtime, mt)
    except OSError:
        return _msg_error("read_error", exists=True)

    undel_path = os.path.join(raw_path, "undelivered")
    try:
        ust = os.lstat(undel_path)
    except OSError:
        ust = None

    if ust is not None and not stat.S_ISLNK(ust.st_mode) and stat.S_ISDIR(ust.st_mode):
        u_scanned = 0
        try:
            with os.scandir(undel_path) as uit:
                for uentry in uit:
                    u_scanned += 1
                    if u_scanned > cap:
                        break
                    uname = uentry.name
                    if not uname or uname.startswith("."):
                        continue
                    try:
                        uest = os.lstat(uentry.path)
                    except OSError:
                        continue
                    if stat.S_ISLNK(uest.st_mode) or not stat.S_ISREG(uest.st_mode):
                        continue
                    has_undelivered = True
                    latest_undelivered_mtime = max(latest_undelivered_mtime, float(uest.st_mtime))
        except OSError:
            pass

    now = float(clock()) if now_epoch is None else float(now_epoch)
    tp_m = max(0.0, float(transcript_mtime_epoch or 0.0))
    after_sec = float(after_transcript_sec)

    candidates: list[float] = []
    if has_undelivered and latest_undelivered_mtime > 0.0 and (tp_m <= 0.0 or latest_undelivered_mtime > tp_m):
        candidates.append(latest_undelivered_mtime)
    if latest_message_mtime > 0.0 and (tp_m <= 0.0 or latest_message_mtime > tp_m + after_sec):
        candidates.append(latest_message_mtime)
    if read_json_mtime > 0.0 and (tp_m <= 0.0 or read_json_mtime > tp_m + after_sec):
        candidates.append(read_json_mtime)

    wake_epoch = max(candidates) if candidates else 0.0
    wake_age = now - wake_epoch
    is_active = bool(
        wake_epoch > 0.0
        and 0.0 <= wake_age <= float(fresh_window_sec)
        and (tp_m <= 0.0 or tp_m < wake_epoch)
    )

    return MessagesWakeSignal(
        exists=True,
        has_undelivered=has_undelivered,
        latest_undelivered_mtime=latest_undelivered_mtime,
        latest_message_mtime=latest_message_mtime,
        read_json_mtime=read_json_mtime,
        wake_epoch=wake_epoch,
        is_active=is_active,
        error_code="",
    )


def _safe_dir_chain(base: str | Path, parts: tuple[str, ...]) -> tuple[Path | None, str]:
    raw_base = _validate_raw_path(base)
    if raw_base is None:
        return None, "invalid_path"
    cur = Path(raw_base)
    try:
        st = os.lstat(cur)
    except FileNotFoundError:
        return None, "not_found"
    except OSError:
        return None, "read_error"
    if stat.S_ISLNK(st.st_mode):
        return None, "symlink_rejected"
    if not stat.S_ISDIR(st.st_mode):
        return None, "not_directory"

    for part in parts:
        if not part or part in (".", "..") or "/" in part or "\\" in part or "\x00" in part or "vault" in part.lower():
            return None, "invalid_path"
        cur = cur / part
        try:
            pst = os.lstat(cur)
        except FileNotFoundError:
            return None, "not_found"
        except OSError:
            return None, "read_error"
        if stat.S_ISLNK(pst.st_mode):
            return None, "symlink_rejected"
        if not stat.S_ISDIR(pst.st_mode):
            return None, "not_directory"
    return cur, ""


def probe_agy_session_activity(
    *,
    session_id: str,
    brain_dir: str | Path | None = None,
    conversations_dir: str | Path | None = None,
    transcript_mtime_epoch: float = 0.0,
    is_killed: bool = False,
    now_epoch: float | None = None,
    wal_after_transcript_sec: float = DEFAULT_WAL_AFTER_TRANSCRIPT_SEC,
    wal_fresh_window_sec: float = DEFAULT_WAL_FRESH_WINDOW_SEC,
    messages_after_transcript_sec: float = DEFAULT_MESSAGES_AFTER_TRANSCRIPT_SEC,
    messages_fresh_window_sec: float = DEFAULT_MESSAGES_FRESH_WINDOW_SEC,
    clock: Callable[[], float] = time.time,
) -> AgyActivitySignals:
    """Fuse AGY WAL commit and messages/ wake signals with N4 KILLED zero-I/O short-circuit."""
    if is_killed:
        return AgyActivitySignals(
            is_active=False,
            source="none",
            activity_epoch=0.0,
            wal=_INACTIVE_WAL,
            messages=_INACTIVE_MSG,
        )

    cid = str(session_id or "").strip().lower()
    if not cid or not _UUID_RE.fullmatch(cid):
        return AgyActivitySignals(
            is_active=False,
            source="none",
            activity_epoch=0.0,
            wal=_wal_error("invalid_path"),
            messages=_msg_error("invalid_path"),
        )

    msg_sig = _INACTIVE_MSG
    raw_brain: str | None = None
    if brain_dir is not None:
        raw_brain = _validate_raw_path(brain_dir)
        if raw_brain is None:
            msg_sig = _msg_error("invalid_path")
        else:
            msg_dir, msg_err = _safe_dir_chain(raw_brain, (cid, ".system_generated", "messages"))
            if msg_dir is not None:
                msg_sig = probe_agy_messages_wake(
                    msg_dir,
                    transcript_mtime_epoch=transcript_mtime_epoch,
                    now_epoch=now_epoch,
                    after_transcript_sec=messages_after_transcript_sec,
                    fresh_window_sec=messages_fresh_window_sec,
                    clock=clock,
                )
            else:
                msg_sig = _msg_error(msg_err)

    wal_sig = _INACTIVE_WAL
    eff_conv: str | Path | None = conversations_dir
    if eff_conv is None and raw_brain is not None:
        eff_conv = Path(raw_brain).parent / "conversations"
    if eff_conv is not None:
        conv_dir, conv_err = _safe_dir_chain(eff_conv, ())
        if conv_dir is not None:
            wal_sig = probe_agy_wal_activity(
                conv_dir / f"{cid}.db-wal",
                transcript_mtime_epoch=transcript_mtime_epoch,
                now_epoch=now_epoch,
                after_transcript_sec=wal_after_transcript_sec,
                fresh_window_sec=wal_fresh_window_sec,
                clock=clock,
            )
        else:
            wal_sig = _wal_error(conv_err)

    wal_on = wal_sig.is_active
    msg_on = msg_sig.is_active
    if wal_on and msg_on:
        source: Literal["none", "wal", "messages", "wal+messages"] = "wal+messages"
    elif wal_on:
        source = "wal"
    elif msg_on:
        source = "messages"
    else:
        source = "none"
    activity_epoch = max(
        wal_sig.mtime_epoch if wal_on else 0.0,
        msg_sig.wake_epoch if msg_on else 0.0,
    )
    return AgyActivitySignals(
        is_active=bool(wal_on or msg_on),
        source=source,
        activity_epoch=activity_epoch,
        wal=wal_sig,
        messages=msg_sig,
    )


def update_agy_bg_tasks_state(active_tasks: dict[str, float], obj: dict[str, Any], step_epoch: float) -> None:
    """Track AGY GENERIC/RUNNING background tasks across transcript steps so PLANNER_RESPONSE DONE won't clear them."""
    stype = str(obj.get("type") or "")
    sstat = str(obj.get("status") or "").upper()
    content = str(obj.get("content") or "")
    if not content:
        return
    low = content.lower()
    if "background tasks have been stopped due to server restart" in low:
        active_tasks.clear()
        return

    if stype == "GENERIC":
        m_start = _BG_TASK_START_RE.search(content)
        if m_start:
            tid = m_start.group(1).lower()
            if sstat == "RUNNING":
                if not _BG_CRON_DESC_RE.search(content):
                    active_tasks[tid] = step_epoch
            else:
                active_tasks.pop(tid, None)
        elif sstat == "RUNNING" and "background task" in low and not _BG_CRON_DESC_RE.search(content):
            active_tasks[_FALLBACK_BG_KEY] = step_epoch

    if stype in ("GENERIC", "SYSTEM_MESSAGE", "TOOL_RESPONSE"):
        for m_done in _BG_TASK_DONE_RE.finditer(content):
            active_tasks.pop(m_done.group(1).lower(), None)
        for m_stat in _BG_TASK_STATUS_RE.finditer(content):
            if m_stat.group(2).upper() != "RUNNING":
                active_tasks.pop(m_stat.group(1).lower(), None)

    if stype == "SYSTEM_MESSAGE" and "background command is still running" not in low:
        for m_snd in _BG_TASK_SENDER_RE.finditer(content):
            active_tasks.pop(m_snd.group(1).lower(), None)
            active_tasks.pop(_FALLBACK_BG_KEY, None)


_AGY_EXHAUSTED_RETRY_RE = re.compile(r"\bretries remaining:\s*0\b", re.I)
_AGY_EXPLICIT_RETRY_RE = re.compile(r"\bretries remaining:\s*[1-9]\b", re.I)
_AGY_TERMINAL_HARD_RE = re.compile(
    r"user location is not supported|failed_precondition[\s\S]*location|location[\s\S]*failed_precondition|\bunauthenticated\b|\bpermission_denied\b|requested entity was not found|\binvalid_argument\b|\b(?:code|status(?:\s*code)?|http)\s*[:=]?\s*(?:401|403|404)\b|\bnot_found\b[\s\S]*(?:\b404\b|\bentity\b)|(?:\b404\b|\bentity\b)[\s\S]*\bnot_found\b",
    re.I,
)
_AGY_TERMINAL_CANCEL_RE = re.compile(r"cortex_step_status_canceled|\b(?:context|request|operation)\s+cancell?ed\b|\bstatus[:=\s]+cancell?ed\b", re.I)


def classify_agy_error_step(error_text: Any, age_sec: float, *, status: str = "", backoff_window_sec: float = AGY_ERROR_BACKOFF_WINDOW_SEC, process_alive: bool = True) -> AgyErrorClass:
    if not process_alive or str(status or "").strip().upper() in ("CANCELED", "CANCELLED"):
        return "terminal"
    txt = str(error_text or "")
    if _AGY_EXHAUSTED_RETRY_RE.search(txt) or _AGY_TERMINAL_HARD_RE.search(txt) or (not _AGY_EXPLICIT_RETRY_RE.search(txt) and _AGY_TERMINAL_CANCEL_RE.search(txt)):
        return "terminal"
    age = float(age_sec)
    return "expired" if (age < -5.0 or age >= float(backoff_window_sec)) else "retrying"


def is_agy_error_step_retrying(error_text: Any, age_sec: float, *, status: str = "", backoff_window_sec: float = AGY_ERROR_BACKOFF_WINDOW_SEC, process_alive: bool = True) -> bool:
    return classify_agy_error_step(error_text, age_sec, status=status, backoff_window_sec=backoff_window_sec, process_alive=process_alive) == "retrying"

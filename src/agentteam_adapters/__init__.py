"""Pluggable cross-OS AgentAdapter implementations."""
from __future__ import annotations

from ._cli_events import build_interactive_resume_argv
from ._persistent_cli import (
    PersistentCliProcess,
    PersistentStepReply,
    PersistentTurnResult,
    encode_agy_stream_user_frame,
)
from ._stream_dedup import (
    AgentResponseStepBuffer,
    deduplicate_result_blocks,
    deduplicate_result_text,
)
from .base import (
    ADAPTER_KINDS,
    AdapterDeliveryAck,
    AdapterKind,
    AgentAdapter,
    InboundTurnTask,
    LiveStatusSink,
    TurnSettlementSlot,
    create_adapter,
)
from .cli_exec import (
    AUTO_PRESET_ORDER,
    CLI_PRESETS,
    CliExecAdapter,
    CliPreset,
    DEFAULT_ENV_DENY_PREFIXES,
    extract_session_id_from_event,
    is_isolated_companion_env_key,
    validate_extra_flags,
)
from .conpty_win import ConPtyWinAdapter
from .macos_terminal import MacOSTerminalAdapter
from .session_lock import (
    ProcessScannerFn,
    SessionConflictError,
    SessionConflictInfo,
    SessionLockLease,
    SessionLockOwner,
    SessionOwnershipGuard,
    default_process_scanner,
)
from .session_store import (
    ADAPTER_PRESET_RE,
    CONVERSATION_ID_RE,
    MAX_SESSION_FILE_BYTES,
    MAX_STORED_SESSIONS,
    SESSION_ID_RE,
    CliSessionRecord,
    CliSessionStore,
    FileCliSessionStore,
    InMemoryCliSessionStore,
    validate_conversation_id,
    validate_session_id,
)
from .tmux_pty import TmuxPtyAdapter
from .webhook_pull import (
    DEFAULT_FORBIDDEN_PORTS,
    WebhookPullAdapter,
    validate_loopback_webhook_url,
)

__all__ = [
    "ADAPTER_KINDS",
    "ADAPTER_PRESET_RE",
    "AUTO_PRESET_ORDER",
    "CLI_PRESETS",
    "CONVERSATION_ID_RE",
    "AdapterDeliveryAck",
    "AdapterKind",
    "AgentAdapter",
    "AgentResponseStepBuffer",
    "CliExecAdapter",
    "CliPreset",
    "CliSessionRecord",
    "CliSessionStore",
    "ConPtyWinAdapter",
    "DEFAULT_ENV_DENY_PREFIXES",
    "DEFAULT_FORBIDDEN_PORTS",
    "FileCliSessionStore",
    "InMemoryCliSessionStore",
    "InboundTurnTask",
    "LiveStatusSink",
    "MAX_SESSION_FILE_BYTES",
    "MAX_STORED_SESSIONS",
    "MacOSTerminalAdapter",
    "PersistentCliProcess",
    "PersistentStepReply",
    "PersistentTurnResult",
    "ProcessScannerFn",
    "SESSION_ID_RE",
    "SessionConflictError",
    "SessionConflictInfo",
    "SessionLockLease",
    "SessionLockOwner",
    "SessionOwnershipGuard",
    "TmuxPtyAdapter",
    "TurnSettlementSlot",
    "WebhookPullAdapter",
    "build_interactive_resume_argv",
    "create_adapter",
    "deduplicate_result_blocks",
    "deduplicate_result_text",
    "default_process_scanner",
    "encode_agy_stream_user_frame",
    "extract_session_id_from_event",
    "is_isolated_companion_env_key",
    "validate_conversation_id",
    "validate_extra_flags",
    "validate_loopback_webhook_url",
    "validate_session_id",
]

"""Argument parser builder for the `agentteam` CLI (100% help coverage, single-source enums)."""
from __future__ import annotations

import argparse

from agentteam_adapters.base import ADAPTER_KINDS

from . import __version__
from ._protocol_document import DOCUMENT_TYPES
from .config import DEFAULT_AGENT_DISPLAY_NAME

_SET_ADAPTER_EPILOG: str = """--config-json formats:
  Inline JSON object, @/path/to/file.json, an existing file path, or '-' (stdin).

Adapter JSON keys:
  cli_exec:
    preset (claude|codex|agy|pi), executionMode (oneshot|persistent_stream),
    argvTemplate (list[str]), resumeArgvTemplate (list[str]), cwd (str),
    inputMode (argv|stdin), extraFlags (list[str]),
    envDenylist (list[str], optional; inherits user shell env while isolating Bridge secrets),
    sessionStorePath (str), lockDir (str)
  webhook_pull:
    webhookUrl (http://127.0.0.1:<port>/... or http://[::1]:<port>/...),
    webhookToken (str), maxQueue (int), forbiddenPorts (list[int])
  tmux_pty:
    targetPane (str, default "0:0.0")
  conpty_win:
    argv (list[str]), cwd (str)
  macos_terminal:
    terminalApp (str, default "Terminal")

Note: Changes are written to config.json; restart `agentteam start` to apply.
"""


def _add_send_parser(sub: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:
    doc_choices = sorted(DOCUMENT_TYPES)
    p_snd = sub.add_parser("send", help="Send a rich message or reply to the mobile client")
    p_snd.add_argument("--stdin", action="store_true", help="Read Markdown message text from stdin")
    p_snd.add_argument("--text", default="", help="Markdown message text")
    p_snd.add_argument("--request-id", default="", help="Optional idempotent clientMsgId")
    p_snd.add_argument("--media", action="append", default=[], help="Attach local image, video, or audio file (repeatable)")
    p_snd.add_argument("--audio", action="append", default=[], help="Attach local audio file as an audio block (repeatable)")
    p_snd.add_argument("--audio-title", action="append", default=[], help="Title for corresponding audio attachment (repeatable)")
    p_snd.add_argument("--audio-subtitle", action="append", default=[], help="Subtitle for corresponding audio attachment (repeatable)")
    p_snd.add_argument("--audio-duration", action="append", type=float, default=[], help="Duration in seconds for corresponding audio attachment (repeatable)")
    p_snd.add_argument("--questions", default="", help="Choice questions JSON array/object, @file, file path, or '-'")
    p_snd.add_argument("--form-json", default="", help="Full form_card block/payload JSON, @file, file path, or '-'")
    p_snd.add_argument("--chart-json", action="append", default=[], help="Chart block/payload JSON, @file, file path, or '-' (repeatable)")
    p_snd.add_argument("--miniapp-card", default="", help="Registered mini-app ID to attach as a jump card")
    p_snd.add_argument("--miniapp-card-json", action="append", default=[], help="Full miniapp_card block/payload JSON, @file, file path, or '-' (repeatable)")
    p_snd.add_argument("--miniapp-route", default=None, help="Target route inside --miniapp-card (defaults to '/' when --miniapp-card is set)")
    p_snd.add_argument("--miniapp-params-json", default="", help="JSON object of route params for --miniapp-card")
    p_snd.add_argument("--miniapp-title", default="", help="Override display title for --miniapp-card")
    p_snd.add_argument("--miniapp-subtitle", default="", help="Override subtitle for --miniapp-card")
    p_snd.add_argument("--miniapp-badge", default="", help="Optional badge label for --miniapp-card")
    p_snd.add_argument("--document", action="append", default=[], help="Publish local Markdown file as an immutable snapshot and attach document_card (repeatable)")
    p_snd.add_argument("--document-card", action="append", default=[], help="Attach existing published document by docId (repeatable)")
    p_snd.add_argument("--doc-id", default="", help="Explicit docId when attaching a single document")
    p_snd.add_argument("--doc-title", default="", help="Override title when attaching a single document")
    p_snd.add_argument("--doc-subtitle", default="", help="Optional subtitle when attaching a single document")
    p_snd.add_argument("--doc-type", default="report", choices=doc_choices, help="Document classification type")
    p_snd.add_argument("--doc-version", default="", help="Optional version tag when attaching a single document")
    p_snd.add_argument("--doc-badge", default="", help="Optional badge label when attaching a single document")
    p_snd.add_argument("--sender-role", default="assistant", choices=["assistant", "system"], help="Sender role for the outbound message")
    p_snd.add_argument("--invocation-id", default="", help="Associate message with an active async invocationId")
    p_snd.add_argument("--reply-to", default="", help="Optional user msgId to reply to")
    p_snd.add_argument("--no-voice", action="store_true", help="Suppress automatic voice synthesis on the mobile client")
    p_snd.add_argument("--conversation", default=None, help="Target conversation ID (fallback: AGENTTEAM_CONVERSATION_ID, then dm:default)")
    p_snd.add_argument("--asset-root", default="", help="Allowed root directory for local Markdown asset ingestion")
    p_snd.add_argument("--dry-run", action="store_true", help="Validate and print request JSON without contacting the daemon")


def _add_document_and_app_parsers(sub: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:
    doc_choices = sorted(DOCUMENT_TYPES)
    p_app = sub.add_parser("app", help="Manage reverse-proxy and static mini-apps")
    app_sub = p_app.add_subparsers(dest="app_action", required=True)
    p_ar = app_sub.add_parser("register", help="Register a static or loopback reverse-proxy mini-app")
    p_ar.add_argument("--id", required=True, help="Unique mini-app slug ID")
    p_ar.add_argument("--title", required=True, help="Display title in the mobile client")
    p_ar.add_argument("--subtitle", default="", help="Optional short subtitle")
    p_ar.add_argument("--icon", default="square.grid.2x2", help="SF Symbol icon name")
    p_ar.add_argument("--static-dir", default="", help="Local directory to serve in static mode")
    p_ar.add_argument("--spa-fallback", action="store_true", help="Serve index.html fallback for SPA routes")
    p_ar.add_argument("--upstream", default="", help="Loopback upstream URL (127.0.0.1 or [::1]) in proxy mode")
    p_ar.add_argument("--start-cmd-json", default="", help="JSON argv array to cold-start the proxy upstream")
    p_ar.add_argument("--cwd", default="", help="Working directory for cold-starting the proxy upstream")
    p_ar.add_argument("--health-path", default="/", help="Health check path for proxy cold-start readiness")
    p_ar.add_argument("--idle-sleep", type=int, default=600, help="Idle timeout in seconds before stopping managed upstream")
    p_ar.add_argument("--conversation", default=None, help="Target conversation ID (fallback: AGENTTEAM_CONVERSATION_ID, then dm:default)")
    p_als = app_sub.add_parser("list", help="List registered mini-apps")
    p_als.add_argument("--conversation", default=None, help="Target conversation ID (fallback: AGENTTEAM_CONVERSATION_ID, then dm:default)")
    p_arm = app_sub.add_parser("remove", help="Remove a registered mini-app")
    p_arm.add_argument("id", help="Mini-app ID to remove")
    p_arm.add_argument("--conversation", default=None, help="Target conversation ID (fallback: AGENTTEAM_CONVERSATION_ID, then dm:default)")
    p_ast = app_sub.add_parser("status", help="Show runtime status of a registered mini-app")
    p_ast.add_argument("id", help="Mini-app ID to inspect")
    p_ast.add_argument("--conversation", default=None, help="Target conversation ID (fallback: AGENTTEAM_CONVERSATION_ID, then dm:default)")

    p_doc = sub.add_parser("document", help="Manage native Markdown documents")
    doc_sub = p_doc.add_subparsers(dest="document_action", required=True)
    p_dp = doc_sub.add_parser("publish", help="Publish a Markdown document to the Bridge store")
    p_dp.add_argument("--file", required=True, help="Local Markdown file path to publish as an immutable snapshot")
    p_dp.add_argument("--doc-id", default="", help="Optional explicit immutable document ID (content-hash derived if omitted)")
    p_dp.add_argument("--title", default="", help="Explicit document title (derived from H1 if omitted)")
    p_dp.add_argument("--subtitle", default="", help="Optional document subtitle")
    p_dp.add_argument("--doc-type", default="report", choices=doc_choices, help="Document classification type")
    p_dp.add_argument("--version", default="", help="Optional version label")
    p_dp.add_argument("--badge", default="", help="Optional badge label")
    p_dp.add_argument("--asset-root", default="", help="Allowed root directory for local Markdown asset ingestion")
    p_dp.add_argument("--conversation", default=None, help="Target conversation ID (fallback: AGENTTEAM_CONVERSATION_ID, then dm:default)")
    p_dp.add_argument("--dry-run", action="store_true", help="Validate and print request JSON without contacting the daemon")
    p_dls = doc_sub.add_parser("list", help="List published native Markdown documents")
    p_dls.add_argument("--doc-type", default=None, choices=doc_choices, help="Filter documents by classification type")
    p_dls.add_argument("--conversation", default=None, help="Target conversation ID (fallback: AGENTTEAM_CONVERSATION_ID, then dm:default)")
    p_dls.add_argument("--json", action="store_true", help="Pretty-print structured JSON output")
    p_dg = doc_sub.add_parser("get", help="Fetch a published Markdown document by ID")
    p_dg.add_argument("doc_id", help="Document ID to fetch")
    p_dg.add_argument("--conversation", default=None, help="Target conversation ID (fallback: AGENTTEAM_CONVERSATION_ID, then dm:default)")
    p_dg.add_argument("--raw", action="store_true", help="Write raw Markdown body to stdout")
    p_dg.add_argument("--json", action="store_true", help="Pretty-print structured JSON output")
    p_dd = doc_sub.add_parser("delete", help="Delete a published Markdown document by ID")
    p_dd.add_argument("doc_id", help="Document ID to delete")
    p_dd.add_argument("--conversation", default=None, help="Target conversation ID (fallback: AGENTTEAM_CONVERSATION_ID, then dm:default)")


def _add_skill_and_session_parsers(sub: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:
    p_sk = sub.add_parser("skill", help="Inspect or install the bundled AgentTeam skill")
    sk_sub = p_sk.add_subparsers(dest="skill_action", required=True)
    p_skp = sk_sub.add_parser("print", help="Print bundled SKILL.md or a reference document to stdout")
    p_skp.add_argument("--reference", default=None, help="Reference filename under references/ (e.g. blocks-examples.md)")
    p_ski = sk_sub.add_parser("install", help="Install bundled skill files atomically to a target directory")
    p_ski.add_argument("--dest", required=True, help="Destination directory to write SKILL.md and references/")
    p_ski.add_argument("--force", action="store_true", help="Overwrite existing skill files in the destination directory")

    p_ses = sub.add_parser("session", help="Manage headless CLI session handoff, reclaim, and rebind")
    ses_sub = p_ses.add_subparsers(dest="session_action", required=True)
    p_ss = ses_sub.add_parser("status", help="Inspect current CLI session ownership and resume command")
    p_ss.add_argument("--conversation", default=None, help="Target conversation ID (fallback: AGENTTEAM_CONVERSATION_ID, then dm:default)")
    p_sh = ses_sub.add_parser("handoff", help="Hand off headless CLI control to an interactive terminal")
    p_sh.add_argument("--conversation", default=None, help="Target conversation ID (fallback: AGENTTEAM_CONVERSATION_ID, then dm:default)")
    p_sh.add_argument("--grace", type=float, default=10.0, help="Grace period in seconds to wait for in-flight turns (0.1..60.0)")
    p_sh.add_argument("--reason", default="", help="Optional short reason for the handoff")
    p_sr = ses_sub.add_parser("reclaim", help="Reclaim CLI session control back to the Bridge daemon")
    p_sr.add_argument("--conversation", default=None, help="Target conversation ID (fallback: AGENTTEAM_CONVERSATION_ID, then dm:default)")
    p_sr.add_argument("--session-id", default="", help="Optional CLI session ID override to bind on reclaim")
    p_srb = ses_sub.add_parser("rebind", help="Rebind a conversation to a new CLI session ID while preserving chat history")
    p_srb.add_argument("--conversation", default=None, help="Target conversation ID (fallback: AGENTTEAM_CONVERSATION_ID, then dm:default)")
    p_srb.add_argument("--session-id", required=True, help="New CLI session ID to bind")
    p_srst = ses_sub.add_parser("reset", help="Reset stored CLI session mapping")
    p_srst.add_argument("--conversation", default=None, help="Target conversation ID to reset (fallback: AGENTTEAM_CONVERSATION_ID, then dm:default unless --all)")
    p_srst.add_argument("--all", action="store_true", help="Reset stored CLI sessions for all conversations")
    p_sb = ses_sub.add_parser("bind", help="Create or update a local workspace conversation binding without QR pairing")
    p_sb.add_argument("--new", action="store_true", help="Allocate a new conversation binding")
    p_sb.add_argument("--conversation", default="", help="Explicit dm:* conversation ID to bind")
    p_sb.add_argument("--name", default="", help="Display title for the conversation binding")
    p_sb.add_argument("--workspace", default="", help="Workspace root directory for <workspace>/.agentteam storage")
    p_sb.add_argument("--cwd", default="", help="Local working directory for CLI adapter execution")
    p_sb.add_argument("--data-dir", dest="workspace_data_dir", default="", help="Override workspace storage directory instead of <workspace>/.agentteam")
    p_sb.add_argument("--session-id", default="", help="Optional CLI session ID to bind")
    p_sb.add_argument("--adapter", default="", choices=["", *ADAPTER_KINDS], help="Optional adapter kind")
    p_sb.add_argument("--adapter-preset", default="", help="Optional adapter preset label")
    p_sb.add_argument("--relocate", action="store_true", help="Relocate a binding whose previous workspace directory is missing")
    p_sb.add_argument("--force-switch-workspace", action="store_true", help="Force switching workspace on a conversation with existing messages")
    p_sb.add_argument("--offline", action="store_true", help="Write canonical session-bindings.json directly without contacting a running daemon")
    p_sb.add_argument("--json", action="store_true", help="Output structured JSON")
    p_sshow = ses_sub.add_parser("show", help="Show local workspace storage mapping for conversations (0-Secret)")
    p_sshow.add_argument("--conversation", default=None, help="Target conversation ID")
    p_sshow.add_argument("--all", action="store_true", help="Show all active conversation storage mappings")
    p_sshow.add_argument("--offline", action="store_true", help="Read canonical session-bindings.json directly without contacting a running daemon")
    p_sshow.add_argument("--json", action="store_true", help="Output structured JSON")

    p_idx = sub.add_parser("index", help="Manage the rebuildable local SQLite acceleration index")
    idx_sub = p_idx.add_subparsers(dest="index_action", required=True)
    p_irb = idx_sub.add_parser("rebuild", help="Rebuild cache/index.db losslessly from Canonical files")
    p_irb.add_argument("--strict", action="store_true", help="Fail closed if any Canonical ledger line is corrupted")
    p_irb.add_argument("--json", action="store_true", help="Output structured JSON")


def build_parser() -> argparse.ArgumentParser:
    """Build the complete `agentteam` CLI argument parser across all 16 command groups."""
    parser = argparse.ArgumentParser(prog="agentteam", description="AgentTeam local Bridge CLI")
    parser.add_argument(
        "-V",
        "--version",
        action="version",
        version=f"agentteam {__version__} (agentteam-bridge)",
        help="Show AgentTeam Bridge version and exit",
    )
    parser.add_argument("--data-dir", default=None, help="Override ~/.agentteam data directory (fallback: AGENTTEAM_HOME)")
    parser.add_argument(
        "--control-port",
        dest="control_port",
        type=int,
        default=None,
        help="Override loopback control plane port (fallback: AGENTTEAM_CONTROL_PORT, then config.json)",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser("init", help="Initialize Bridge configuration")
    p_init.add_argument("--adapter", default="auto", choices=["auto", *ADAPTER_KINDS], help="Adapter backend to configure (auto detects installed CLI agents)")
    p_init.add_argument("--name", default=DEFAULT_AGENT_DISPLAY_NAME, help="Display name shown for this agent in the mobile client")

    p_cfg = sub.add_parser("config", help="Inspect or update Bridge configuration")
    cfg_sub = p_cfg.add_subparsers(dest="config_action", required=True)
    cfg_sub.add_parser("show", help="Display redacted Bridge configuration")
    p_sn = cfg_sub.add_parser("set-name", help="Update agent display name (hot-reloads if daemon is running)")
    p_sn.add_argument("display_name", help="New agent display name (1..32 characters)")
    p_sa_cfg = cfg_sub.add_parser(
        "set-adapter",
        help="Configure adapter kind and JSON settings (requires daemon restart)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=_SET_ADAPTER_EPILOG,
    )
    p_sa_cfg.add_argument("kind", choices=list(ADAPTER_KINDS), help="Target adapter kind")
    p_sa_cfg.add_argument("--config-json", default="", help="Adapter config JSON object, @file, file path, or '-' for stdin")
    p_sm_cfg = cfg_sub.add_parser("set-mcp", help="Enable or disable loopback Streamable HTTP /mcp (requires daemon restart)")
    sm_grp = p_sm_cfg.add_mutually_exclusive_group(required=True)
    sm_grp.add_argument("--enable", action="store_true", help="Enable loopback /mcp Streamable HTTP endpoint in config.json")
    sm_grp.add_argument("--disable", action="store_true", help="Disable loopback /mcp Streamable HTTP endpoint in config.json")

    p_start = sub.add_parser("start", help="Start Bridge daemon")
    p_start.add_argument("--lan-host", default=None, help="LAN bind host for this process only")
    p_start.add_argument("--lan-port", type=int, default=None, help="LAN bind port for this process only")
    p_start.add_argument(
        "--control-port",
        dest="start_control_port",
        type=int,
        default=None,
        help="Bind loopback control plane port for this process only (does not modify config.json)",
    )
    p_start.add_argument("--agent-display-name", default=None, help="In-memory display name override for this process only (fallback: AGENTTEAM_DISPLAY_NAME)")
    p_start.add_argument("--adapter", default=None, choices=list(ADAPTER_KINDS), help="In-memory adapter override for this process only (fallback: AGENTTEAM_ADAPTER)")
    p_start.add_argument("--adapter-config-json", default=None, help="In-memory adapter config JSON object, @file, file path, or '-' for this process only")
    p_start.add_argument("--relay-url", default=None, help="Override E2EE cloud relay URL for this process only (fallback: AGENTTEAM_RELAY_URL)")
    p_start.add_argument("--relay-token", default=None, help="Override E2EE cloud relay token for this process only (fallback: AGENTTEAM_RELAY_TOKEN)")
    p_start.add_argument("--no-relay", action="store_true", help="Disable cloud relay connection for this process")
    p_start.add_argument("--no-bonjour", action="store_true", help="Disable Bonjour/mDNS LAN advertisement for this process")
    p_start.add_argument("--mcp", action="store_true", help="Enable loopback /mcp Streamable HTTP endpoint for this process only")

    sub.add_parser("stop", help="Stop Bridge daemon")
    sub.add_parser("doctor", help="Run 0-PII environment and daemon diagnostics")

    p_pair = sub.add_parser("pair", help="Generate single-use QR pairing code")
    p_pair.add_argument("--ttl", type=int, default=180, help="Pairing ticket validity in seconds")
    p_pair.add_argument("--lan-host", default="", help="Override advertised LAN IP/host in pairing URI")
    p_pair.add_argument("--revoke-pending", action="store_true", help="Revoke any previously unredeemed pairing tickets first")
    p_pair.add_argument("--new", action="store_true", help="Create a new independent terminal conversation binding")
    p_pair.add_argument("--name", default="", help="Display title for the paired conversation (1..32 characters)")
    p_pair.add_argument("--cwd", default="", help="Local working directory to associate with this terminal binding")
    p_pair.add_argument("--workspace", default="", help="Workspace root directory for <workspace>/.agentteam storage")
    p_pair.add_argument("--workspace-data-dir", default="", help="Override workspace storage directory instead of <workspace>/.agentteam")
    p_pair.add_argument("--session-id", default="", help="Initial CLI session ID to bind to this conversation")
    p_pair.add_argument("--conversation", default="", help="Explicit dm:* conversation ID to pair or re-pair")
    p_pair.add_argument("--json", action="store_true", help="Output structured JSON instead of terminal ASCII QR")

    p_dev = sub.add_parser("devices", help="List or revoke paired mobile devices")
    dev_sub = p_dev.add_subparsers(dest="devices_action", required=True)
    p_dl = dev_sub.add_parser("list", help="List paired mobile devices")
    p_dl.add_argument("--json", action="store_true", help="Output structured JSON")
    p_dr = dev_sub.add_parser("revoke", help="Revoke a single paired device")
    p_dr.add_argument("device_id", help="Target device ID to revoke")
    p_dr.add_argument("--json", action="store_true", help="Output structured JSON")
    p_dra = dev_sub.add_parser("revoke-all", help="Revoke all paired devices")
    p_dra.add_argument("--json", action="store_true", help="Output structured JSON")

    p_conv = sub.add_parser("conversations", help="List or unbind paired terminal conversations")
    conv_sub = p_conv.add_subparsers(dest="conversations_action", required=True)
    p_cl = conv_sub.add_parser("list", help="List active terminal conversation bindings")
    p_cl.add_argument("--json", action="store_true", help="Output structured JSON")
    p_cr = conv_sub.add_parser("remove", help="Unbind a terminal conversation binding")
    p_cr.add_argument("conversation_id", help="Target conversation ID to unbind")
    p_cr.add_argument("--json", action="store_true", help="Output structured JSON")

    _add_send_parser(sub)

    p_st = sub.add_parser("status", help="Query Bridge health or report live thinking status")
    p_st.add_argument("--phase", default=None, choices=["idle", "thinking", "tool_running", "responding"], help="Execution phase to report (omit to query Bridge status)")
    p_st.add_argument("--activity", default="", help="Short 0-PII activity summary")
    p_st.add_argument("--detail", default="", help="Optional 0-PII detail string")
    p_st.add_argument("--ttl", type=float, default=None, help="Status expiry TTL in seconds (default: 30)")
    p_st.add_argument("--tool-name", default="", help="Active tool name when phase is tool_running")
    p_st.add_argument("--pid", type=int, default=None, help="Optional process ID associated with this status")
    p_st.add_argument("--conversation", default=None, help="Target conversation ID (fallback: AGENTTEAM_CONVERSATION_ID, then dm:default)")

    p_sa = sub.add_parser("subagent", help="Manage live subagent status")
    sa_sub = p_sa.add_subparsers(dest="subagent_action", required=True)
    p_sau = sa_sub.add_parser("upsert", help="Create or update a live subagent entry")
    p_sau.add_argument("--id", required=True, help="Unique subagent identifier")
    p_sau.add_argument("--role", required=True, help="Display role of the subagent")
    p_sau.add_argument("--status", required=True, choices=["running", "waiting", "done"], help="Current subagent lifecycle state")
    p_sau.add_argument("--activity", default="", help="Short 0-PII activity summary")
    p_sau.add_argument("--detail", default="", help="Optional 0-PII detail string")
    p_sau.add_argument("--model", default="", help="Optional model label")
    p_sau.add_argument("--branch", default="", help="Optional Git branch name")
    p_sau.add_argument("--depth", type=int, default=None, help="Nesting depth of this subagent")
    p_sau.add_argument("--parent-id", default="", help="Parent subagent ID")
    p_sau.add_argument("--parent-role", default="", help="Parent subagent role")
    p_sau.add_argument("--tool-name", default="", help="Active tool name")
    p_sau.add_argument("--pid", type=int, default=None, help="Optional process ID")
    p_sau.add_argument("--conversation", default=None, help="Target conversation ID (fallback: AGENTTEAM_CONVERSATION_ID, then dm:default)")

    _add_document_and_app_parsers(sub)

    p_in = sub.add_parser("inbox", help="Pull and ack inbound messages")
    in_sub = p_in.add_subparsers(dest="inbox_action", required=True)
    p_ip = in_sub.add_parser("pull", help="Long-poll inbound messages in webhook_pull mode")
    p_ip.add_argument("--wait", type=float, default=25.0, help="Maximum long-poll wait time in seconds (0..60)")
    p_ip.add_argument("--conversation", default=None, help="Filter pull to a target conversation ID (fallback: AGENTTEAM_CONVERSATION_ID)")
    p_ia = in_sub.add_parser("ack", help="Acknowledge receipt of an inbound message invocation")
    p_ia.add_argument("--id", required=True, help="Invocation ID to acknowledge")

    _add_skill_and_session_parsers(sub)
    sub.add_parser("mcp", help="Run local stdio JSON-RPC 2.0 MCP server bridged to the running daemon")
    return parser


__all__ = ["build_parser"]

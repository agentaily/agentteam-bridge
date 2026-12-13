# agentteam-bridge

Lightweight Python 3.11+ L2 local Bridge daemon (`0.3.0`) that assembles `agentteam-e2ee`, `agentteam-proxy`, `agentteam-adapters`, and `agentteam-status` to connect any local AI coding agent and local `127.0.0.1` web tools to the AgentTeam mobile client over LAN or end-to-end encrypted cloud relay.

## Features

- **Thin L2 shell over modular pure-stdlib packages**:
  - `agentteam-e2ee`: X25519/HKDF-SHA256/AES-256-GCM E2EE (`cryptography` optional, clean OpenSSL `libcrypto` fallback) and single-use pairing URI/ticket state machine.
  - `agentteam-proxy`: Zero-process static directory serving and strict loopback-only HTTP/SSE/WebSocket reverse proxy with on-demand cold start and idle sleep.
  - `agentteam-adapters`: Pluggable cross-OS adapters (`cli_exec`, `webhook_pull`, `tmux_pty`, `conpty_win`, and `macos_terminal`) decoupled via `LiveStatusSink`.
  - `agentteam-status`: Live thinking phase and subagent status tracking.
- **Same-core dual exits (CLI + optional MCP)**:
  - Default recommended interface: `agentteam` CLI + `agentskills.io` standard `SKILL.md`.
  - Optional pure-stdlib MCP over Streamable HTTP (`127.0.0.1:47891/mcp`, disabled by default; enable via `agentteam start --mcp` or `agentteam config set-mcp --enable`) and local stdio (`agentteam mcp`).
- **Dual-surface isolation**:
  - LAN client surface (`0.0.0.0:47890`, Bearer HMAC token auth, Bonjour `_agentteam._tcp`; never mounts `/mcp`).
  - Loopback-only local control surface (`127.0.0.1:47891`, `0600` local token, rejects proxy headers, anti-DNS-Rebinding `Host` and `Origin` guards on `/mcp`).
- **Two-tier Local-First storage**:
  - Machine tier (`~/.agentteam/`, `0700`): keys, tokens (`local-agent.token`, `event-ingest.token`), `config.json`, `paired-devices.json`, `session-bindings.json`, `skills.json`, `cli_sessions.json`, and 100% rebuildable SQLite acceleration index `cache/index.db` (`0600`), plus `fallback/` for unbound conversations.
  - Workspace tier (`<workspace>/.agentteam/`, overridable via `--data-dir`): append-only JSONL ledgers (`ledger/conversations/dm__*.jsonl`), `media/`, immutable `documents/`, declarative `miniapps.json` and `quick-phrases.json`, and managed `.agentteam/.gitignore` (never touches host repo root `.gitignore`).
- **Zero-coupling Skill distribution**: install via `npx skills add agentaily/agentteam-bridge` (or offline fallback `agentteam skill print` / `agentteam skill install --dest <dir> [--force]`) without hardcoding third-party agent directories.

## Installation

```bash
uv tool install agentteam-bridge
# or
pipx install agentteam-bridge
# or install the AgentSkills package directly
npx skills add agentaily/agentteam-bridge
# or run directly from source workspace
python3 -m agentteam_bridge.cli --help
```

## Quick Start

```bash
agentteam --version
agentteam init --adapter auto --name "My Agent"
agentteam start
agentteam pair --ttl 180
```

When `--adapter auto` is selected, `agentteam init` probes installed CLI binaries in `AUTO_PRESET_ORDER` (`claude`, `codex`, `agy`, `pi`) and selects `cli_exec` if any is found on `PATH`, falling back to `webhook_pull`.

## Core CLI Commands

Global options: `--version` (`-V`), `--data-dir <dir>`, and `--control-port <port>` apply across all subcommands. Run `agentteam <command> --help` for full option and adapter JSON key documentation.

- `agentteam init --adapter auto|cli_exec|webhook_pull|tmux_pty|conpty_win|macos_terminal [--name "..."]`
- `agentteam config show` / `agentteam config set-name "<DisplayName>"` / `agentteam config set-adapter <kind> [--config-json <json|@file|file|->]` / `agentteam config set-mcp --enable|--disable`
- `agentteam start [--lan-host ...] [--lan-port ...] [--control-port ...] [--agent-display-name ...] [--adapter ...] [--adapter-config-json ...] [--no-relay] [--no-bonjour] [--mcp]`
  - Runtime overrides on `start` (including `--mcp`) stay in memory only and never mutate `config.json`.
- `agentteam stop` / `agentteam doctor`
- `agentteam status` (query Bridge health) / `agentteam status --phase idle|thinking|tool_running|responding --activity "..." [--ttl 30]`
- `agentteam pair [--ttl 180] [--lan-host <ip>] [--revoke-pending] [--json]`
- `agentteam devices list [--json]` / `agentteam devices revoke <deviceId> [--json]` / `agentteam devices revoke-all [--json]`
- `agentteam send [--stdin | --text "..."] [--media <path>] [--audio <path>] [--questions <json|@file|file|->] [--form-json <json|@file|file|->] [--chart-json <json|@file|file|->] [--miniapp-card <appId>] [--document <path>] [--document-card <docId>] [--reply-to <msgId>] [--dry-run]`
- `agentteam subagent upsert --id <id> --role "..." --status running|waiting|done --activity "..."`
- `agentteam app register|list|remove|status`
- `agentteam document publish --file <path> [--doc-id <id>] [--doc-type ...]` / `agentteam document list [--doc-type ...] [--json]` / `agentteam document get <docId> [--raw] [--json]` / `agentteam document delete <docId>`
- `agentteam inbox pull [--wait 25]` / `agentteam inbox ack --id <invocationId>`
- `agentteam skill print [--reference <name>]` / `agentteam skill install --dest <dir> [--force]`
- `agentteam session bind [--new] [--conversation <id>] [--workspace <dir>] [--data-dir <wsDir>] [--relocate] [--offline] [--json]`
- `agentteam session show [--conversation <id> | --all] [--offline] [--json]`
- `agentteam session status [--conversation <id>]` / `agentteam session handoff [--grace 10] [--reason "..."]` / `agentteam session reclaim [--session-id <sid>]` / `agentteam session rebind --session-id <sid>` / `agentteam session reset [--conversation <id> | --all]`
- `agentteam index rebuild [--strict] [--json]` (losslessly rebuild `~/.agentteam/cache/index.db` from Canonical files)
- `agentteam mcp` (local stdio JSON-RPC 2.0 MCP server compatible with AGY / Claude Desktop / Cursor)

## Environment Variables

- `AGENTTEAM_HOME`: Override default `~/.agentteam` data directory (overridden by `--data-dir`).
- `AGENTTEAM_CONTROL_PORT`: Override loopback control plane port (overridden by `--control-port`, falls back to `config.json` `controlPort` then `47891`).
- `AGENTTEAM_DISPLAY_NAME`: In-memory display name override for `agentteam start` (overridden by `--agent-display-name`, does not modify `config.json`).
- `AGENTTEAM_ADAPTER`: In-memory adapter override for `agentteam start` (overridden by `--adapter`).
- `AGENTTEAM_RELAY_URL`: Override cloud E2EE relay URL for `agentteam start` (overridden by `--relay-url` or disabled by `--no-relay`).
- `AGENTTEAM_RELAY_TOKEN`: Override cloud E2EE relay token for `agentteam start` (overridden by `--relay-token` or disabled by `--no-relay`).
- `AGENTTEAM_MCP_ENABLED`: In-memory override (`1`/`true`/`yes` or `0`/`false`/`no`) for Streamable HTTP `/mcp` on `agentteam start` (overridden by `--mcp`).

### `cli_exec` Environment Inheritance & Local File Boundary

- **`cli_exec` environment inheritance**: Spawned CLI agent subprocesses inherit the user's terminal environment by default while automatically isolating Bridge internal credentials and tokens (`AGENTTEAM_PAIR_*`, `AGENTTEAM_RELAY_*`, `AGENTTEAM_LAN_*`, `AGENTTEAM_LOCAL_TOKEN`, `AGENTTEAM_NODE_*`, and other `AGENTTEAM_*` secret keys). Configure optional `envDenylist` in `cli_exec` adapter JSON to filter additional variables.
- **Local file boundary**: Outbound `agentteam send` and `agentteam document publish` operate under the paired local user's permissions, allowing user-owned directories, sibling relative paths, and symlinks by default. Pass `--asset-root <dir>` to confine Markdown asset ingestion to a specific root directory. Active script blocking, MIME/magic-byte verification, non-blocking regular-file checks, size/count quotas, and LAN/E2EE pairing authentication remain enforced fail-closed.

## License

MIT

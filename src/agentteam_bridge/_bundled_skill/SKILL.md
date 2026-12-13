---
name: agentteam
description: Connect this computer's local AI agent and 127.0.0.1 web apps to AgentTeam mobile via agentteam CLI or local MCP.
metadata:
  version: "0.3.0"
  homepage: "https://at.agentaily.com"
  repository: "https://github.com/agentaily/agentteam-bridge"
---

# AgentTeam Bridge Skill

Use `agentteam` for rich messages, docs, live status/subagents, devices & workspace sessions, mini-apps, inbox pull, index rebuild, or local MCP (`127.0.0.1:47891`). Run `agentteam <cmd> --help` for flags.

## Setup, Config, Pairing & Devices

`cli_exec` inherits env while isolating secrets (`envDenylist` optional). Subprocesses inherit `AGENTTEAM_CONVERSATION_ID` (`--conversation` overrides).

```bash
agentteam init --adapter auto --name "My Agent"
agentteam config show
agentteam config set-name "Workspace Agent"
agentteam config set-adapter cli_exec --config-json '{"cwd":"."}'
agentteam config set-mcp --enable
agentteam start --mcp
agentteam pair --ttl 180 --revoke-pending
agentteam pair --new --name "Backend" --workspace "$PWD"
agentteam conversations list --json
agentteam devices list --json
```

## Messages & Documents

Local files/symlinks allowed (`--asset-root` optional); validate via `--dry-run`. Schemas: `references/blocks-examples.md`.

```bash
agentteam send --text "Build passed."
agentteam send --stdin --reply-to <msgId> <<'EOF'
Summary here.
EOF
agentteam send --audio ./brief.mp3 --document ./spec.md --dry-run
agentteam document publish --file ./report.md --doc-type report
agentteam document list --json
```

## Status, Subagents, Mini-Apps & MCP

Keep status 0-PII (no paths/secrets):

```bash
agentteam status
agentteam status --phase tool_running --activity "Running tests" --ttl 30
agentteam subagent upsert --id worker-1 --role "Verifier" --status running --activity "Checking"
agentteam app register --id notes --title "Notes" --static-dir ./dist --spa-fallback
agentteam app list
agentteam mcp
```

## Sessions, Index Rebuild & Inbox

```bash
agentteam session bind --new --workspace "$PWD" --name "Repo" --json
agentteam session show --all --json
agentteam session status
agentteam session handoff
agentteam session reclaim
agentteam session rebind --session-id <sid>
agentteam session reset
agentteam index rebuild --strict --json
agentteam inbox pull --wait 25
agentteam inbox ack --id <invocationId>
```

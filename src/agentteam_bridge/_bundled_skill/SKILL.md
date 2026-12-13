---
name: agentteam
description: Connect this computer's local AI agent and local 127.0.0.1 web apps to the AgentTeam mobile client via the lightweight agentteam CLI or optional local MCP endpoint.
metadata:
  version: "0.2.0"
  homepage: "https://at.agentaily.com"
  repository: "https://github.com/agentaily/agentteam-bridge"
---

# AgentTeam Bridge Skill

Use `agentteam` to send rich messages, publish Markdown documents, update live status/subagents, manage paired devices, register local mini-apps, pull webhook turns, hand off a CLI session, or expose optional local MCP tools over loopback (`127.0.0.1:47891`).

Run `agentteam <command> --help` to discover all flags and adapter JSON keys.

## Setup, Config, Pairing & Devices

`cli_exec` inherits user shell env while isolating Bridge secrets (`envDenylist` optional).

```bash
agentteam init --adapter auto --name "My Agent"
agentteam config show
agentteam config set-name "Workspace Agent"
agentteam config set-adapter cli_exec --config-json '{"cwd":"."}'
agentteam config set-mcp --enable
agentteam start --mcp
agentteam pair --ttl 180 --revoke-pending
agentteam devices list --json
```

## Sending Messages & Native Documents

Local files and symlinks are allowed for the paired user (`--asset-root` optional); validate payloads with `--dry-run`. Block schemas: `references/blocks-examples.md`.

```bash
agentteam send --text "Build passed."
agentteam send --stdin --reply-to <msgId> <<'EOF'
Detailed summary here.
EOF
agentteam send --audio ./brief.mp3 --document ./spec.md --dry-run
agentteam document publish --file ./report.md --doc-type report
agentteam document list --json
```

## Live Status, Subagents, Mini-Apps & MCP

Keep status text concise and 0-PII (no local paths or secrets):

```bash
agentteam status
agentteam status --phase tool_running --activity "Running tests" --ttl 30
agentteam subagent upsert --id worker-1 --role "Verifier" --status running --activity "Checking"
agentteam app register --id notes --title "Notes" --static-dir ./dist --spa-fallback
agentteam app list
agentteam mcp
```

## Session Handoff & Pull Inbox

Hand off headless CLI control to a local terminal, then reclaim when done:

```bash
agentteam session status
agentteam session handoff
agentteam session reclaim
agentteam session reset
agentteam inbox pull --wait 25
agentteam inbox ack --id <invocationId>
```

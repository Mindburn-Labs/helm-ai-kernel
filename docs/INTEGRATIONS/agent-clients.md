---
title: Agent Clients
last_reviewed: 2026-08-19
---

# Agent Clients

Start with `setup`. It shows the supported clients without writing config.

```bash
helm-ai-kernel setup
helm-ai-kernel setup --json
```

## Direct Setup

| Client | Command |
| --- | --- |
| Claude Code | `helm-ai-kernel setup claude-code --yes` |
| Codex | `helm-ai-kernel setup codex --yes` |
| Hermes | `helm-ai-kernel setup hermes --scope user --yes` (fail-closed shell hook only; not MCP) |
| DeepSeek | `helm-ai-kernel setup deepseek --scope user --yes` (Kernel hook + stock DSH `dsh-hooks-claude-code` `configPath`; not a HELM-native runtime) |

Preview writes first:

```bash
helm-ai-kernel setup claude-code --dry-run --json
helm-ai-kernel setup codex --dry-run --json
helm-ai-kernel setup hermes --scope user --dry-run --json
helm-ai-kernel setup deepseek --scope user --dry-run --json
```

## Config Print

| Client | Command |
| --- | --- |
| Cursor | `helm-ai-kernel setup --client cursor --print-config` |
| Windsurf | `helm-ai-kernel setup --client windsurf --print-config` |
| VS Code | `helm-ai-kernel setup --client vscode --print-config` |

Claude Desktop starts an MCP server from its settings file. Open **Settings >
Developer > Edit Config** and add HELM with full paths; `command -v
helm-ai-kernel` prints the first one:

```json
{
  "mcpServers": {
    "helm-ai-kernel": {
      "command": "/opt/homebrew/bin/helm-ai-kernel",
      "args": ["mcp", "serve", "--transport", "stdio", "--data-dir", "/Users/you/.helm-ai-kernel"]
    }
  }
}
```

Do not use the release file `helm-ai-kernel.mcpb` for this. It holds only a Linux
program and does not start in Claude Desktop.

## What HELM Does

```text
agent/tool requests action
-> HELM evaluates before dispatch
-> ALLOW: action runs
-> DENY: action is blocked
-> ESCALATE: action is blocked and a receipt is written
```

Setup writes local config and draft policy files only when `--yes` is present.
It does not approve detected tools.

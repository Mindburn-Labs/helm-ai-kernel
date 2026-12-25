# Protect Local Coding Agents

HELM can sit around Codex, Claude Code, Hermes, DeepSeek Harness, and similar
local agent workflows. The goal is narrow: selected effects cross a HELM
boundary before dispatch, and each decision leaves a local receipt.

HELM is not a competing coding agent. It evaluates the actions your agent wants
to take.

## Agent Adapters

Codex, Claude Code, Hermes, and DeepSeek use local setup hooks. OpenClaw still
uses adapter helpers from `helm-agent-integrations`; those demos are not the
Hermes or DeepSeek ship.

- [OpenClaw](/integrations/openclaw) normalizes skill calls before dispatch.
- [Hermes](/integrations/hermes) installs a `pre_tool_call` shell hook only.
- [DeepSeek](/integrations/deepseek) installs a Kernel hook file plus a stock DSH hook-bridge `configPath`.

Whether an action is blocked when the HELM program itself is missing, crashes or
hangs depends on the client: see [the table by client](/integrations/agent-clients).

## Install A Local Hook

Inspect the writes first:

```bash
helm-ai-kernel setup codex --dry-run --json
helm-ai-kernel setup claude-code --dry-run --json
helm-ai-kernel setup hermes --scope user --dry-run --json
helm-ai-kernel setup deepseek --scope user --dry-run --json
```

Install the local integration:

```bash
helm-ai-kernel setup codex --yes
helm-ai-kernel setup claude-code --yes
helm-ai-kernel setup hermes --scope user --yes
helm-ai-kernel setup deepseek --scope user --yes
```

Setup writes draft policy and quarantine artifacts. It does not approve tools
or grant broad operating permissions.

## Scan The Agent Surface

Before installing an in-path hook, you can run the local risk scanner against the
repo and agent config files. It is a separate binary that you
[build from source](../reference/agent-risk-scan.md#where-it-runs):

```bash
mkdir -p out
helm-risk-scan scan \
  --path . \
  --risk-envelope out/risk-envelope.json \
  --preview out/risk-report.md
```

The scan emits an anonymized local envelope and preview. It does not change
runtime dispatch, approve tools, or upload anything.

## Prove A Denial

Ask the local agent to attempt an action the starter policy denies, such as a
risky shell cleanup. HELM should block before dispatch and write a receipt.

Verify the receipt:

```bash
helm-ai-kernel workstation verify-decision \
  --receipt ~/.helm-ai-kernel/receipts/hooks/wpd_<decision>.json
```

Expected fields:

```text
verdict: DENY
reason: OPERATE_PERMISSIONS_EMPTY
effect: WORKSTATION_SHELL_COMMAND
integrity: true
trusted: true
```

`integrity` checks that the receipt has not been altered relative to the key
named in the receipt. `trusted` checks that this is the expected local signer.
Both must be `true`. For a receipt moved to another machine, use
`--trusted-public-key-file` with a public key obtained from a trusted channel.

The installed hook has a deliberately narrow shell guard: it recognizes only
selected literal destructive commands. It does not claim to parse every shell
expansion, wrapper, or destructive tool.

## Prove An Escalation

For MCP-backed local tools, unknown servers and missing scoped approvals should
pause as `ESCALATE`:

```bash
helm-ai-kernel mcp authorize-call \
  --server-id helm-demo-shell \
  --tool-name pwd
```

Use the approval loop in [Quickstart](/quickstart#see-an-escalation). Then
rerun the original action. Approval never resumes it automatically.

## Revoke Access

```bash
helm-ai-kernel mcp revoke \
  --server-id helm-demo-shell \
  --reason "repo inspection finished"
```

The next evaluation must fail closed when the approval is revoked, expired, or
outside its server, tool, or effect scope.

## Inspect Receipts

```bash
helm-ai-kernel mcp pending --json
helm-ai-kernel mcp receipts --json
helm-ai-kernel boundary records --json
```

The report is receipt-scoped and covers only configured hooks and adapters.

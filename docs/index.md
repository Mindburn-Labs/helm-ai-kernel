---
title: HELM documentation
last_reviewed: 2026-08-21
---

# HELM documentation

Block unsafe AI-agent actions before they run.

HELM sits between an agent and a tool call:

```text
agent/tool requests action
-> HELM evaluates before dispatch
-> ALLOW: action runs
-> DENY: action is blocked
-> ESCALATE: action is blocked and a decision receipt is written
```

Install, connect your coding agent, and watch every action live:

```bash
brew install mindburn-labs/tap/helm-ai-kernel
helm-ai-kernel setup claude-code
helm-ai-kernel console
```

In a terminal, `helm-ai-kernel` alone opens the operator view, and
`helm-ai-kernel help --all` lists every command.

Pick a path below.

## Start

- [Public docs index](PUBLIC_DOCS_INDEX.md)
- [Local proof journey](LOCAL_PROOF_JOURNEY.md)
- [Quickstart](QUICKSTART.md)
- [HELM proof loop](PROOF_LOOP.md)
- [Protect local coding agents](quickstart/workstation-governance.md)
- [Kernel console](reference/cli.md#kernel-console)
- [Rules in your own words](reference/workstation-governance.md#a-persons-rules)
- [Scan agent risk](reference/agent-risk-scan.md)
- [OpenAI proxy](INTEGRATIONS/openai_baseurl.md)
- [Verify receipts](VERIFICATION.md)

## More

- [AI security categories](AI_SECURITY_CATEGORIES.md)
- [MCP](INTEGRATIONS/mcp.md)
- [Conformance](CONFORMANCE.md)
- [Troubleshooting](TROUBLESHOOTING.md)
- [CLI](reference/cli.md)
- [HTTP API](reference/http-api.md)
- [SDKs](sdks/00_INDEX.md)
- [Implementation partner handoff](guides/implementation-partner.md)

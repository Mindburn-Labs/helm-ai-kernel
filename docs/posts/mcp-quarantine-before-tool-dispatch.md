---
title: MCP Quarantine Before Tool Dispatch
last_reviewed: 2026-06-02
---

# MCP Quarantine Before Tool Dispatch

MCP makes tools discoverable to agents. That is powerful, but discovery is not
authorization. A server can be unknown, a tool can be new, or a schema can be
missing the pin needed for a dispatch decision.

HELM AI Kernel treats that state as quarantine. Unknown servers, unknown tools,
and missing schema pins return DENY or ESCALATE before fixture dispatch. A
schema pin identifies the tool schema. The local demo also needs verified
registry approval, so its pinned call stays quarantined.

## Quarantine Flow

```mermaid
flowchart LR
    Discovery["MCP discovery"] --> Registry["HELM registry check"]
    Registry --> Server{"Approved server?"}
    Server -->|No| Quarantine["Quarantine"]
    Server -->|Yes| Tool{"Known tool and schema pin?"}
    Tool -->|No| Quarantine
    Tool -->|Yes| Permit["Check approved scope and policy"]
    Quarantine --> Receipt["DENY or ESCALATE receipt"]
    Permit --> Outcome["Record the decision"]
```

![HELM MCP quarantine and receipt proof board](../assets/helm-mcp-quarantine-demo.svg)

The local MCP launch demo exercises the path end to end:

- inspect fixture metadata and schema
- create a fail-closed wrapper profile
- deny unknown server and unknown tool calls
- record an approval ceremony and attempt registry approval (HTTP 503)
- refuse the schema-pinned `local.echo` call while the server is quarantined (HTTP 403)

Run it locally:

```bash
git clone https://github.com/Mindburn-Labs/helm-ai-kernel.git
cd helm-ai-kernel
make build
bash scripts/launch/demo-mcp.sh
```

An [earlier demo transcript](https://github.com/Mindburn-Labs/helm-ai-kernel/blob/239d970d8ec2c4b61848f6c3ef7c10a252c672d9/examples/launch/assets/mcp-quarantine.transcript.txt) records a pinned call as ALLOW. Run the command above to see the current fixture outcomes.

For a source-owned proof bundle with signed denial/escalation receipts, sealed
EvidencePack output, and offline verifier output, run:

```bash
helm-ai-kernel mcp proof \
  --scenario all \
  --out /tmp/helm-mcp-proof \
  --run-id public-mcp-proof \
  --at 2026-06-09T00:00:00Z \
  --json
```

The command covers malicious or unknown MCP servers, prompt-injected tool
output, excessive agency, confused-deputy scope mismatch, missing schema pins,
schema drift, and replay or reordering attempts. Every case must report
`dispatched=false`.

See [MCP competitive threat conformance](../security/mcp-competitive-threat-conformance.md)
for the source files and validation commands.

## Source Truth

- [MCP integration](../INTEGRATIONS/mcp.md)
- [MCP launch demo](../../scripts/launch/demo-mcp.sh)
- [MCP fixture server](../../scripts/launch/mcp-fixture-server.py)
- [Launch assets](../../examples/launch/README.md)
- [MCP proof CLI](../../core/cmd/helm-ai-kernel/mcp_proof_cmd.go)

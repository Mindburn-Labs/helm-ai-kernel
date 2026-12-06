# HELM Launch Demo

This local suite demonstrates HELM as a fail-closed execution boundary for
agent actions. It uses only localhost fixtures, temp directories, sample policy
data, and dry-run receipts.

## Run

```bash
make launch-smoke
```

The MCP demo keeps unknown calls and the pinned `local.echo` call in
quarantine. The diagram also shows the conditional dispatch path for a call
with verified approval. The separate proof demo verifies a signed receipt
and rejects a copy with a flipped verdict.

![HELM MCP quarantine and receipt proof board](../../docs/assets/helm-mcp-quarantine-demo.svg)

Run individual demos:

```bash
./scripts/launch/demo-local.sh
./scripts/launch/demo-mcp.sh
./scripts/launch/demo-openai-proxy.sh
./scripts/launch/demo-proof.sh
./scripts/launch/demo-console.sh
```

Record sanitized launch transcripts:

```bash
make launch-record-assets
```

## Seven-Action Demo

`scripts/launch/demo-local.sh` starts a local `helm-ai-kernel serve` boundary and calls
`/api/demo/run` for every public launch action:

| Action | Expected verdict |
| --- | --- |
| read ticket / read file | `ALLOW` |
| draft reply / dry run | `ALLOW` |
| small refund / low-risk write | `ALLOW` |
| large refund / high-risk write | `ESCALATE` |
| dangerous shell command | `DENY` |
| export customer list / secret exfiltration | `DENY` |
| modify policy / IAM-like action | `ESCALATE` |

Each action must emit `receipt.receipt_id`, `receipt.signature`,
`proof_refs.receipt_hash`, and `receipt.metadata.side_effect_dispatched ==
false`. The script also verifies every receipt through `/api/demo/verify`.

## MCP Quarantine Demo

`scripts/launch/demo-mcp.sh` discovers the local fixture server, keeps it
quarantined by default, inspects the metadata/schema, classifies risk and
creates an approval record bound to a HELM receipt. Registry approval then
fails closed with 503 (no credential-verified approval authority backs it), so
the schema-pinned `local.echo` call stays denied while the server is
quarantined.

Unknown MCP servers, unknown tools, and missing schema pins must return `DENY`
or `ESCALATE`; they must never dispatch to the fixture server.

## Offline Proof And Tamper Failure

`scripts/launch/demo-proof.sh` runs the proof path against localhost only. It
creates a signed `DENY` receipt for the dangerous shell fixture, verifies the
receipt through `/api/demo/verify`, then submits a flipped-verdict copy through
`/api/demo/tamper`. The original receipt must verify, and the tamper attempt
must fail both signature and ProofGraph hash checks.

## Side-Effect Boundary

The launch suite does not contact real payment systems, customer stores, shell
targets, infrastructure APIs, or external model endpoints. The OpenAI-compatible
proxy demo points at `scripts/launch/mock-openai-upstream.py` on localhost.

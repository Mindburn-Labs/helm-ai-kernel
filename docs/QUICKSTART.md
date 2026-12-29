---
title: Quickstart
last_reviewed: 2026-10-01
---

# Quickstart

Connect your coding agent and watch what it does, or run a server and check three
receipts yourself. No account or model key is required.

## Install

```bash
brew install mindburn-labs/tap/helm-ai-kernel
helm-ai-kernel --version
```

The fully qualified install adds the tap and trusts only this formula. See
[Homebrew Tap Trust](https://docs.brew.sh/Tap-Trust).

To upgrade an existing installation with formula-scoped trust:

```bash
brew trust --formula mindburn-labs/tap/helm-ai-kernel
brew update
brew upgrade mindburn-labs/tap/helm-ai-kernel
```

From the released source tag:

```bash
git clone https://github.com/Mindburn-Labs/helm-ai-kernel.git
cd helm-ai-kernel
git checkout v0.16.0
mise trust
mise install
mise exec -- make build
./bin/helm-ai-kernel --version
```

The source build uses Go 1.26.12, pinned by `go.work` and `mise.toml`. The
recipe explicitly trusts the checked-out mise configuration and installs the
pinned toolchain before building. If mise is unavailable, use a compatible
native Go toolchain instead.

## Watch Your Coding Agent

```bash
helm-ai-kernel setup claude-code
helm-ai-kernel console
```

`codex`, `hermes --scope user` and `deepseek --scope user` stand in the place of
`claude-code` for the other agents. The console opens in your browser. Restart the
agent, give it a task, and each of its actions appears with HELM's answer and the
signed receipt.

Write a rule in the console, for example "ask me before git push". The next push
waits there for your yes; Claude Code and Codex then go on by themselves. See
[Kernel console](reference/cli.md#kernel-console) and
[A person's rules](reference/workstation-governance.md#a-persons-rules).

## Get An ALLOW, A DENY And An ESCALATE

Start a local server. It writes a starter policy and keeps it, its keys and its
receipts in the data directory:

```bash
helm-ai-kernel quickstart --data-dir ./helm-first --port 7714
```

In a second terminal in the same directory, run three sample actions in the
server's public sandbox and save each signed receipt. The sandbox needs no
credential, has a small policy of its own and dispatches nothing. The commands
use `jq`:

```bash
for action in read_ticket dangerous_shell large_refund; do
  curl -fsS http://127.0.0.1:7714/api/demo/run \
    -H 'Content-Type: application/json' \
    -d "{\"action_id\":\"$action\"}" | jq .receipt > "$action.receipt.json"
  jq -r .verdict "$action.receipt.json"
done
```

It prints `ALLOW`, `DENY` and `ESCALATE`. Stop the server with Ctrl-C, then
verify the receipts offline with the server's public key:

```bash
for action in read_ticket dangerous_shell large_refund; do
  helm-ai-kernel verify receipt --receipt "$action.receipt.json" \
    --trusted-public-key-file ./helm-first/root.pub
done
```

Each one is `ADMISSIBLE`. Change a verdict in a file and it becomes `TAMPERED`.
Keep `helm-first` private: it holds local signing keys and a one-time session
token.

## Run The Full Walkthrough

Install Python 3.10 or newer, then run the walkthrough from the tagged source
checkout used above.

```bash
mise exec -- make first-use
```

With a compatible native Go toolchain, use `make first-use` directly. This
builds `bin/helm-ai-kernel` and `bin/receipt_verify`, starts a loopback server
with a fresh HOME and a generated local credential, then submits two requests
under the sample policy: `read-ticket` must return `ALLOW` and
`dangerous-shell` must return `DENY`. The server's public sandbox adds an
`ESCALATE`. It also checks that requests without credentials or with the wrong
tenant are refused.

The walkthrough saves the corresponding `receipt.v5` records, exports
`root.pub` from its own server's data directory, stops the server, and verifies
the three receipts offline. Changing a verdict or using another public key must
fail verification. It prints `PASS` only when every check succeeds and prints
the evidence directory containing the requests' results, receipts, verifier
output and server log. This demonstrates policy evaluation; it dispatches no
tools and needs no provider account.

See the [executable walkthrough](../examples/first-use/README.md) to choose an
output directory or repeat verification.

## Delivery Surfaces

These are distinct delivery surfaces for the released `v0.16.0` Kernel. The
Homebrew, binary, container, and chart rows install or retrieve the Kernel;
the MCPB bundle is a release artifact and not a CLI substitute; SDKs
are client libraries, not executable Kernel installs.

| Surface | Install or artifact | Verification / boundary |
| --- | --- | --- |
| Homebrew CLI formula | `brew install mindburn-labs/tap/helm-ai-kernel` | Canonical formula `mindburn-labs/tap/helm-ai-kernel` |
| GitHub release binaries | [HELM Kernel v0.16.0 release](https://github.com/Mindburn-Labs/helm-ai-kernel/releases/tag/v0.16.0): macOS/Linux `amd64` and `arm64`, Windows `amd64` assets | Download `SHA256SUMS.txt` and the matching per-asset Cosign bundle |
| GHCR images | `docker pull ghcr.io/mindburn-labs/helm-ai-kernel:v0.16.0` or `docker pull ghcr.io/mindburn-labs/helm-ai-kernel:v0.16.0-slim` | Verify the image signature before use |
| OCI chart | `helm pull oci://ghcr.io/mindburn-labs/charts/helm-ai-kernel --version 0.16.0` | Verify the chart signature before deployment |
| MCPB bundle | `helm-ai-kernel.mcpb` release asset | Holds only a Linux program and does not start in Claude Desktop; use the [settings file](INTEGRATIONS/agent-clients.md#config-print) |
| SDKs | npm `@mindburn/helm-ai-kernel@0.16.0`; PyPI `helm-sdk==0.16.0`; crates `helm-sdk@0.16.0`; Maven `io.github.mindburnlabs:helm-sdk:0.16.0`; Go `github.com/Mindburn-Labs/helm-ai-kernel/sdk/go@v0.16.0` | Client libraries only; use the SDK docs for integration, not executable installation |

## Supported CLI Paths

| Surface | Public proof |
| --- | --- |
| Install | `brew install mindburn-labs/tap/helm-ai-kernel` or the source build above |
| Operator TUI | `helm-ai-kernel` or `helm-ai-kernel tui` (escape: `HELM_NO_TUI=1`, `TERM=dumb`). Catalog ranks Doctor/Watch/Policy/Freeze/Threat first. Ceremony is typed `APPROVE`/`DENY` only. |
| Kernel console | `helm-ai-kernel console` |
| Rules from a sentence | `helm-ai-kernel rules draft "never push to main"` |
| Setup inspect | `helm-ai-kernel setup status --format json` |
| Local proof | `helm-ai-kernel mcp proof --json --out ~/.helm-ai-kernel/proofs` |
| Codex setup | `helm-ai-kernel setup codex --dry-run --json` |
| Claude Code setup | `helm-ai-kernel setup claude-code --dry-run --json` |
| Hermes setup | `helm-ai-kernel setup hermes --scope user --dry-run --json` |
| DeepSeek setup | `helm-ai-kernel setup deepseek --scope user --dry-run --json` |
| Cursor / Windsurf / VS Code config | `helm-ai-kernel setup --client cursor --print-config` |
| OpenClaw / Hermes adapters | [tool runtime adapters](INTEGRATIONS/tool-runtime-adapters.md) |
| Framework adapters | [framework adapters](INTEGRATIONS/framework-adapters.md) |
| Skill Packs | `helm-ai-kernel skills search --json`, in a checkout of this repository: the packs are not inside the binary |
| Agent risk scan | `helm-risk-scan` is a separate binary that releases do not include yet; [build it from source](reference/agent-risk-scan.md#where-it-runs) |
| MCP quarantine and recovery | `mcp authorize-call`, `mcp list`, `mcp pending`, `mcp receipts`, `mcp revoke`; `mcp approve` rejects opaque local approval metadata |
| OpenAI proxy | `helm-ai-kernel proxy --port 9090` |
| Receipts | `helm-ai-kernel receipts status --format json`, `mcp receipts --json`, `boundary records --json` |
| Conformance | `helm-ai-kernel conform vectors --json` and `conform negative --json` |
| SDKs | source clients under `sdk/` with local test targets |

`receipts status`, `receipts list`, `authz health` and `authz check` contact the
server selected by `--server` or `HELM_URL`. Supply its admin credential through
`HELM_ADMIN_API_KEY` or a private `--api-key-file`. Receipt inspection also needs
the server's configured tenant and principal bindings, supplied with `--tenant`
and `--principal` or `HELM_RUNTIME_TENANT_ID` and `HELM_RUNTIME_PRINCIPAL_ID`.
Unavailable, unauthorized or malformed responses return a failure exit code.
Receipt availability checks inspect the response; they do not verify receipt
signatures. Use the verification commands for that proof.

Named `setup status claude-code` and `setup status codex` inspections default
to the current project; use `--scope user` to inspect a user installation.
`setup ... --dry-run --json` can preview configuration before the client is
installed. A real `setup ... --yes` installation still requires that client
on PATH.

## Prove The Boundary

```bash
helm-ai-kernel mcp proof --json --out ~/.helm-ai-kernel/proofs
```

Expected shape:

```json
{
  "schema_version": "helm.mcp.proof/v1",
  "offline_verified": true,
  "scenarios": [
    { "verdict": "ESCALATE", "dispatched": false },
    { "verdict": "DENY", "dispatched": false }
  ]
}
```

Verify the generated EvidencePack offline:

```bash
helm-ai-kernel verify --bundle ~/.helm-ai-kernel/proofs/<run-id>/evidencepacks/<run-id> --profile dev-local --allow-self-attested --json
```

The explicit opt-in is required because this local proof creates its own
signing key. It proves internal consistency, not provenance.

When the `v0.16.0` GitHub Release publishes an `evidence-pack.tar`, use that
release asset for release verification instead of a local proof bundle. Until
then, the local proof bundle above is the verifiable path.

For the full public flow, see [HELM Proof Loop](PROOF_LOOP.md).

## See An Escalation

Ask HELM to authorize a local MCP action before dispatch:

```bash
helm-ai-kernel mcp authorize-call \
  --server-id helm-governance \
  --tool-name file_read
```

Every verdict prints the same shape: verdict, decision id, reason, and the path
of a local record. A local quarantine escalation intentionally does not print a
command that could mint approval authority.

```text
HELM ESCALATE
decision: mcp-boundary-...
reason: unknown MCP server remains quarantined; credential verification is unavailable
approval: credential verification unavailable; the server remains quarantined
receipt: data/receipts/mcp/...
```

Nothing runs on `ESCALATE`. Local `helm-ai-kernel mcp approve` is retained only
for compatibility and rejects opaque approver names, receipt ids, tool lists,
and TTLs; it cannot create an MCP approval or side-effect grant.

To progress a bounded action, the governing approval integration must issue an
exact, credential-verified durable dispatch admission. The local CLI
deliberately has no command that can create that admission. A
verifier-backed runtime re-evaluates the exact request, schema pin, policy,
effect scope, expiry, and revocation before it dispatches.

Inspect the local, no-dispatch state and its evidence:

```bash
helm-ai-kernel mcp list --json
helm-ai-kernel mcp pending --json
helm-ai-kernel mcp receipts --json
```

They print `[]` until `mcp authorize-call` has checked a tool call on this
machine.

If an existing registry record must be invalidated, revocation remains
available; it never grants authority:

```bash
helm-ai-kernel mcp revoke \
  --server-id helm-governance \
  --reason "inspection finished"
```

See [Deny Reason Codes](guides/deny-reason-codes.md) for the evidence required
to resolve each reason code.

## Connect A Local Agent

See the supported matrix:

```bash
helm-ai-kernel setup --json
```

For Claude Code:

```bash
helm-ai-kernel setup claude-code --yes
```

For Codex:

```bash
helm-ai-kernel setup codex --yes
```

For Hermes (writes a `pre_tool_call` hook in
`~/.hermes/config.yaml`; this does not mean Hermes already sees DENY in
the wild, and it does not write MCP):

```bash
helm-ai-kernel setup hermes --scope user --yes
```

For DeepSeek (writes a Kernel `PreToolUse` hook in
`~/.dsh/hooks.json` and points the stock DSH `dsh-hooks-claude-code`
bridge `configPath` at that file; this is an adapter hop, not a
HELM-native agent runtime, and it does not mean
`npx @deepseek-ai/dsh web` sees DENY):

```bash
helm-ai-kernel setup deepseek --scope user --yes
```

Whether an action is blocked when the HELM program itself is missing, crashes or
hangs depends on the client. See
[the table by client](INTEGRATIONS/agent-clients.md#direct-setup).

Preview writes first:

```bash
helm-ai-kernel setup codex --dry-run --json
helm-ai-kernel setup --client cursor --print-config
```

Setup writes local config and draft policy artifacts. It does not approve
detected tools.

## Inspect

```bash
helm-ai-kernel mcp pending --json
helm-ai-kernel mcp receipts --json
helm-ai-kernel boundary records --verdict ESCALATE --json
```

Keep sensitive prompts, provider keys, endpoints, and unredacted receipts out of
public issues.

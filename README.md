# HELM AI Kernel

**Fail-closed execution firewall for AI agents.**

Your agents keep working. The Kernel decides on each action before it runs, asks you
where you want to be asked, and signs a receipt for every one.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/console-dark.png">
  <img alt="The Kernel console: a push of a coding agent waits for a yes, with every action of the day below" src="docs/assets/console-light.png">
</picture>

## Try It

```bash
brew install mindburn-labs/tap/helm-ai-kernel
helm-ai-kernel setup claude-code   # or: codex, hermes --scope user, deepseek --scope user
helm-ai-kernel console
```

Then give your agent its next task and watch. The fully qualified install adds the
tap and trusts only this formula
([Homebrew Tap Trust](https://docs.brew.sh/Tap-Trust)).

## What You Get

**A live view of every action.** The Kernel console shows what your agents ask to do, what
the Kernel answered and why. It opens on your own computer, needs no account, asks nothing of any other
host and is off until you start it. [Kernel console](docs/reference/cli.md#kernel-console)

**Your yes, where it counts.** Say yes to a push, and Claude Code or Codex goes on by
itself. A yes is signed, covers that one call and is spent when the call runs.

**Rules in your own words.** Write "never push to main". The Kernel shows which of the
recorded calls the rule would have stopped, and you turn it on. It reads the sentence
without any AI, or with a model you choose. It finds the command inside `sh -c`, a
pipeline, a script file or a Python program too.
[A person's rules](docs/reference/workstation-governance.md#a-persons-rules)

**An agent that pays, and only whom you allowed.** The money is in your own contract,
on BNB Smart Chain Testnet or a chain on your computer. You set who may be paid, how
much and until when. The Kernel checks each payment, and the contract checks it again:
whoever steals the agent's keys still meets your list. [On-chain agent wallet](docs/architecture/gateway-effect-api.md#on-chain-agent-wallet),
or [rob one yourself](examples/agent-wallet/README.md).

**Receipts anyone can check.** Every call that the Kernel answers leaves a signed receipt,
linked to the one before it, so a changed or missing one shows. Checking needs no
network:

```bash
helm-ai-kernel workstation verify-calls
```

## What It Decides

| Agent tries to... | The Kernel does this | Proof |
| --- | --- | --- |
| Run `rm -rf`, `git push --force` or `terraform destroy` | `DENY` | signed receipt |
| Use a tool of an MCP server you did not approve | `DENY` | signed receipt |
| Read a protected secret | `DENY` | signed receipt |
| Do something you want to see first | waits for your yes | signed yes and receipt |
| Run work that a policy allows | `ALLOW` | signed receipt |
| Export a review bundle | verifies offline | EvidencePack |

It works in Claude Code, Codex, Hermes and DeepSeek through their own hooks, and for
any other agent as an MCP server, a proxy or an API. What each path covers is in
[the coverage reference](docs/reference/workstation-governance.md#coverage-label-observed-only)
and the [execution security model](docs/EXECUTION_SECURITY_MODEL.md).

## Where To Go Next

| Need | Link |
| --- | --- |
| Local quickstart | [Quickstart](docs/QUICKSTART.md) |
| End-to-end proof loop | [HELM Proof Loop](docs/PROOF_LOOP.md) |
| Local AI-agent risk audit | [Agent Risk Scan](docs/reference/agent-risk-scan.md) |
| CLI commands | [CLI reference](docs/reference/cli.md) |
| Trusted receipt verification | [Local signer](docs/reference/workstation-governance.md#local-signer-and-trusted-verification) |
| Command source | [Command layout](core/cmd/README.md) |
| Security model | [Execution security model](docs/EXECUTION_SECURITY_MODEL.md) |
| MCP tool quarantine | [MCP integration](docs/INTEGRATIONS/mcp.md) |
| Client implementation handoff | [Implementation partner handoff](docs/guides/implementation-partner.md) |
| Evidence verification | [Verification](docs/VERIFICATION.md) |
| AI security category map | [AI Security Categories](docs/AI_SECURITY_CATEGORIES.md) |

## Free Forever

The open-source kernel is the complete boundary, not a trial:

- The local execution boundary — verdicts, signed receipts, offline
  verification — is free forever.
- Bring your own keys: BYOK and self-hosting are never paywalled.
- The commercial products are the organizational layer around the boundary
  (hosted retention, team control plane, certification) — never the boundary
  itself.

Contributions are Apache-2.0 ([CONTRIBUTING.md](CONTRIBUTING.md)); name and
logo use is covered by [TRADEMARK.md](TRADEMARK.md).

## Source Build

The source build uses Go 1.26.12 (the version pinned by `go.work` and
`mise.toml`). The supported reproducible recipe explicitly trusts the
checked-out mise configuration and installs the pinned toolchain. If mise is
unavailable, use a compatible native Go toolchain instead.

```bash
git clone https://github.com/Mindburn-Labs/helm-ai-kernel.git
cd helm-ai-kernel
git checkout v0.16.0
mise trust
mise install
mise exec -- make build
bin/helm-ai-kernel setup claude-code --yes
```

The [Quickstart delivery matrix](docs/QUICKSTART.md#delivery-surfaces) lists
the released binaries, container images, OCI chart, release-only MCPB
bundle, and SDK package surfaces. SDKs are client libraries, not
Kernel executable installs.

## Project

| Release target | SDK pointers after publication |
| --- | --- |
| `v0.16.0` | `github.com/Mindburn-Labs/helm-ai-kernel/sdk/go@v0.16.0` |
| `v0.16.0` | `io.github.mindburnlabs:helm-sdk:0.16.0` |

Apache-2.0. See [LICENSE](LICENSE), [SECURITY.md](SECURITY.md), and
[CONTRIBUTING.md](CONTRIBUTING.md).

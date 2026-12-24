# HELM AI Kernel

**Fail-closed execution firewall for AI agents.**

HELM evaluates agent actions that reach its hooks, wrappers, proxies, MCP
boundaries, or API. It returns `ALLOW`, `DENY`, or `ESCALATE`. For signed
decisions, use the receipt to verify integrity and check the signer against
a trusted public key. See [trusted verification](docs/reference/workstation-governance.md#local-signer-and-trusted-verification).

![HELM AI Kernel: one boundary, one decision, one receipt](docs/assets/readme-boundary-preview.png)

## Try It

```bash
brew install mindburn-labs/tap/helm-ai-kernel
helm-ai-kernel                 # interactive TTY → operator TUI
# Text catalog: HELM_NO_TUI=1 helm-ai-kernel   (also TERM=dumb / pipes)
helm-ai-kernel setup claude-code --yes
# Codex: helm-ai-kernel setup codex --yes
# Hermes: helm-ai-kernel setup hermes --scope user --yes
# DeepSeek: helm-ai-kernel setup deepseek --scope user --yes
```

The fully qualified Homebrew install adds the tap and trusts only this formula.
See [Homebrew Tap Trust](https://docs.brew.sh/Tap-Trust).

The verification command takes the recorded hook receipt path.

```bash
helm-ai-kernel workstation verify-decision \
  --receipt ~/.helm-ai-kernel/receipts/hooks/<decision>.json
```

This proves the receipt was not altered (`integrity_valid`). Signer trust is a
separate verdict (`signer_trusted`), evaluated against an expected workstation
public key — by default the one in your local `--data-dir`; for receipts copied
from another machine, pin the signer's key out of band with
`--trusted-public-key-file`. Receipts signed by the legacy derivable seed
(retired in the security patch line) always remain untrusted.

Receipt verification runs offline.

## Security model

Fail-closed by default: unknown tools escalate or deny before dispatch; signed
receipts prove the verdict; EvidencePacks verify offline. HELM does not replace
host OS isolation, secret scanning, or network firewalls, and it only governs
effects that cross a HELM adapter, hook, wrapper, proxy, or API route. Full
model: [Execution security model](docs/EXECUTION_SECURITY_MODEL.md).

Ceremony in the operator TUI requires typing `APPROVE` or `DENY`. The catalog
ranks Doctor, Watch, Policy, Freeze, and Threat before setup convenience.
Local `mcp approve` rejects opaque local approval metadata. For text output use
`HELM_NO_TUI=1`, `TERM=dumb`, or a pipe. See the [CLI I/O convention](docs/guides/cli-io-convention.md).

## What It Does

| Agent tries to... | HELM does this | Proof |
| --- | --- | --- |
| Run a destructive shell command¹ | `DENY` | signed receipt |
| Use a tool of an MCP server you did not approve | `DENY` | signed receipt |
| Read protected secrets from a shell command¹ | `DENY` | fail-closed receipt |
| Run work that a policy allows | `ALLOW` | signed receipt² |
| Export a review bundle | verify offline | EvidencePack |

¹ The local agent hook is an observed-only integration. The client must send
the tool call to the hook and honor its decision before dispatch. The hook
checks shell commands, MCP calls, sensitive file operations and web fetches.
With the default profile, an ordinary source-file read can proceed, while a
read of a protected credential file or a web fetch can be denied. The shell
guard checks selected command patterns and denies syntax it cannot evaluate.
See
[the guard's scope](docs/reference/workstation-governance.md#coverage-label-observed-only).

² The API and the MCP server sign a receipt for each decision. The local agent
hook does not: a call that it does not classify as an effect, such as `ls` or an
ordinary source-file read, passes without a receipt.

HELM only governs effects that reach its boundary. For example, evals showed
network egress blocks firing when an agent actually dispatched a LAN or
non-allowlisted HTTPS request. Prompt-only manipulation, model refusal, or an
agent that never attempts the tool call needs model, app, and sandbox controls
alongside HELM.

## Where To Go Next

| Need | Link |
| --- | --- |
| Local quickstart | [Quickstart](docs/QUICKSTART.md) |
| End-to-end proof loop | [HELM Proof Loop](docs/PROOF_LOOP.md) |
| Local AI-agent risk audit | [Agent Risk Scan](docs/reference/agent-risk-scan.md) |
| CLI commands | [CLI reference](docs/reference/cli.md) |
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
git checkout v0.14.1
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
| `v0.14.1` | `github.com/Mindburn-Labs/helm-ai-kernel/sdk/go@v0.14.1` |
| `v0.14.1` | `io.github.mindburnlabs:helm-sdk:0.14.1` |

Apache-2.0. See [LICENSE](LICENSE), [SECURITY.md](SECURITY.md), and
[CONTRIBUTING.md](CONTRIBUTING.md).

## Where HELM Fits

Examples are illustrative. HELM is the execution boundary, not the agent,
orchestrator, cloud control plane, or observability tool.

| Category | Examples | What They Do | Where They Stop | HELM AI Kernel |
| --- | --- | --- | --- | --- |
| **Agent permission modes** | Claude Code Auto Mode | Let agents work faster with fewer prompts. | Permission automation is not execution governance. | **HELM makes every governed action produce a verdict and proof.** |
| **Model-vendor agents** | OpenAI Agents, ChatGPT Agent, Claude agents | Provide agent runtimes, tools, guardrails, and HITL flows. | They are tied to their own agent stack and do not create neutral execution evidence. | **HELM is model-neutral: any agent can route actions through the same boundary.** |
| **Coding agents** | GitHub Copilot, Devin, Cursor, Replit Agent | Write, edit, test, and ship code faster. | They optimize developer productivity, not cross-runtime authority. | **HELM governs what the agent is allowed to execute.** |
| **Agent orchestration** | LangGraph, CrewAI, AutoGen, n8n | Decide what agents should do next. | Orchestration chooses attempts; it does not prove authorization. | **HELM decides whether the attempted action may happen.** |
| **MCP gateways and security** | Runlayer, Lasso, Obot, MintMCP, Operant | Route, scan, filter, and secure MCP/tool traffic. | Gateways protect traffic; they do not define the final authority record. | **HELM quarantines tools, issues verdicts, and records signed receipts.** |
| **Enterprise agent control planes** | Microsoft Agent 365, Entra Agent ID, ServiceNow AI Control Tower | Register, manage, and monitor agents inside enterprise platforms. | Identity and control-plane visibility are not portable execution proof. | **HELM proves whether a side effect was authorized under policy.** |
| **Cloud-native agent governance** | AWS Bedrock AgentCore, Google Agent Gateway / Model Armor | Govern agents inside cloud-provider ecosystems. | Strong inside one cloud estate; weaker as neutral cross-platform evidence. | **HELM provides a portable boundary and verifier.** |
| **Observability and evals** | LangSmith, Braintrust, Arize, Helicone, Weave | Show traces, metrics, evals, and debugging timelines. | Logs explain what happened after the fact. | **HELM decides before execution and leaves verifiable proof after.** |
| **AI security platforms** | Zenity, Noma, WitnessAI, HiddenLayer, Lakera | Detect, scan, monitor, and protect AI systems broadly. | Broad security coverage can blur runtime authority. | **HELM is narrow by design: fail-closed execution control.** |
| **Receipt and proof projects** | PipeLab / AAR, ACTA, Signet, ZeroClaw | Create receipts, signed records, or action proof. | Receipts alone do not equal governed execution. | **HELM binds receipt to policy verdict, effect, reason code, and EvidencePack.** |

**Bottom line:** most tools help agents act. HELM decides whether the action is
allowed, blocks it when it is not, and leaves proof an outside reviewer can
verify.

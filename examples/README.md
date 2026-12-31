# Examples

Start with [local HTTP first use](first-use/README.md) for an authenticated
ALLOW and DENY with offline receipt verification: `make first-use`.

The retained examples are small entry points for the OSS kernel, SDKs,
OpenAI-compatible proxy, policy fixtures, policy-pack examples, telemetry, and
provider starter layouts. A path is documented as runnable only when this
directory contains the script or source file needed to run it.

## Example Topology

```mermaid
flowchart LR
  server["HELM boundary on :7714"] --> sdk["SDK client examples"]
  server --> proxy["OpenAI base-url examples"]
  server --> mcp["MCP client example"]
  server --> receipts["receipt and golden fixtures"]
  policies["CEL / Rego / Cedar fixtures"] --> server
  packs["example policy packs"] --> server
  starters["provider starter layouts"] --> server
```

## Before Running Networked Examples

Most client examples expect a HELM boundary at `http://127.0.0.1:7714`.

```bash
make build
./bin/helm-ai-kernel serve --policy ./release.high_risk.v3.toml
```

Or run the binary directly with an explicit port:

```bash
./bin/helm-ai-kernel serve --policy ./release.high_risk.v3.toml --addr 127.0.0.1 --port 7714
```

## SDK Examples

| Path | Purpose | Validation status |
| --- | --- |
| `python_sdk/` | First-class Python SDK example covering ALLOW, DENY, MCP fail-closed denial, receipt verification, sandbox preflight, and evidence verification | `make sdk-examples-smoke` |
| `ts_sdk/` | First-class TypeScript SDK example covering ALLOW, DENY, MCP fail-closed denial, receipt verification, sandbox preflight, and evidence verification | `make sdk-examples-smoke` |
| `agent-wallet/` | Rob an AI agent's on-chain wallet: the real gateway, a real contract on a local or forked chain, and stolen keys | `cd examples/agent-wallet && go run ./cmd/agent-wallet` |
| `bnb-agent-sdk/` | BNB Chain's agent SDK pays through the gateway; the same attacks on its own key wallet and on this one | `cd examples/bnb-agent-sdk && .venv/bin/python -m pytest` |
| `go_client/` | Go SDK source example using `sdk/go/client` | `go test ./examples/go_client/... -run '^$'` |
| `java_client/` | Java SDK source example using `sdk/java` | Requires `cd sdk/java && mvn -q test package` before compiling `Main.java`. |
| `rust_client/` | Rust SDK source example using `sdk/rust` | Source example; the SDK itself is validated by `make test-sdk-rust`. |

## Proxy Examples

| Path | Purpose | Run |
| --- | --- |
| `js_openai_baseurl/` | JavaScript `fetch` client pointed at the HELM boundary | `cd examples/js_openai_baseurl && node main.js` |
| `python_openai_baseurl/` | Python SDK client pointed at the HELM boundary | `cd examples/python_openai_baseurl && python main.py` |
| `ts_openai_baseurl/` | TypeScript client pointed at the HELM boundary | `cd examples/ts_openai_baseurl && npx tsx main.ts` |
| `governed_local_inference/` | Governed local inference for a sealed or air-gapped host: proxy in front of a local model server, ALLOW plus DENY, signed receipts verified offline | `examples/governed_local_inference/run.sh` |

## Verification Examples

| Path | Purpose | Validation |
| --- | --- |
| `golden/` | Small static reference artifacts for documentation and demos | `make verify-fixtures` validates the canonical fixture roots under `fixtures/`; this directory is example material. |
| [`investor/`](investor/README.md) | Review sample refunds with an optional passkey and inspect the initial signed receipt | [Run the browser and API tests](investor/README.md#test). |
| `mcp_client/` | Simple MCP and OpenAI-compatible invocation flow | `cd examples/mcp_client && HELM_URL=http://127.0.0.1:7714 bash main.sh` |
| `openclaw/` | Browser split-compute runtime-adapter contract | Documentation-only contract example. |
| `otel-genai/` | OpenTelemetry GenAI semantic convention smoke example | `cd examples/otel-genai && go test ./...` |
| `policy-packs/` | Runnable example serve-policy wrappers plus JSON reference packs for shell, destructive operations, DB, CI/CD, and cloud mutation scenarios | `cd core/cmd/helm-ai-kernel && go test . -run TestPolicyPackExamplesLoad -count=1` |
| `policies/` | CEL, Rego, and Cedar policy fixtures | See `examples/policies/README.md`. |
| `receipt_verification/` | Python and TypeScript receipt verification examples | Requires a running HELM boundary with receipts. |
| `starters/` | Provider starter layouts for OpenAI, Anthropic, Google, and Codex profiles | See `examples/starters/README.md`. |

## Claim Rules

- Do not document an example as a supported integration unless it has a source
  path, a README, and a validation command in `docs/developer-coverage.manifest.json`.
- Provider starters are example-only layouts. They do not certify provider SDKs.
- Expected output depends on the running policy, upstream provider, and receipt
  store state; READMEs should describe response shape rather than fixed IDs,
  gate counts, or version strings.

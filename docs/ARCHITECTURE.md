---
title: Architecture
last_reviewed: 2026-05-05
---

# Architecture

<!-- quantum_posture: this page describes classical Ed25519 and SHA-256 proof surfaces and adds no post-quantum cryptographic control. -->

## Audience

Maintainers and operators who need the current HELM AI Kernel execution-boundary model before changing kernel, API, or integration docs.

## Source Truth

- Public route: `architecture`
- Source document: `helm-ai-kernel/docs/ARCHITECTURE.md`
- Public manifest: `helm-ai-kernel/docs/public-docs.manifest.json`
- Source inventory: `helm-ai-kernel/docs/source-inventory.manifest.json`
- Validation: `make docs-coverage`, `make docs-truth`, and `npm run coverage:inventory` from `docs-platform`

Use [Canonical diagrams](architecture/canonical-diagrams.md) for public
execution-boundary, MCP quarantine, evidence, drift, and long-horizon visuals.

HELM is organized around an execution boundary rather than around model prompting. The retained OSS implementation has five main pieces.

## 1. Policy Boundary

The policy boundary evaluates requests before tool dispatch. In the OSS kernel this includes:

- request parsing and normalization
- manifest and schema validation
- policy evaluation
- deterministic allow or deny decisions
- receipt generation for the decision outcome
- boundary records, checkpoints, approval ceremonies, MCP quarantine state, authz snapshots, sandbox grants, and evidence envelope manifests

The core implementation lives under `core/pkg/guardian/`, `core/pkg/manifest/`, `core/pkg/policy/`, `core/pkg/boundary/`, and related contract packages. `helm-ai-kernel serve` stores the boundary surface snapshot in the runtime database; local CLI-only workflows use the same contracts through the file-backed boundary registry.

## 2. Execution and Proxy Surface

The kernel exposes:

- a Go CLI in `core/cmd/helm-ai-kernel`
- an HTTP API and OpenAI-compatible proxy surface
- an MCP server surface for governed tool access
- route-backed API workspaces for boundary records, MCP registry/auth profiles, sandbox grants, approvals, budgets, conformance, evidence envelopes, telemetry exports, and coexistence manifests

The proxy path is the easiest way to insert HELM into an existing client without changing application control flow. Framework adapters and coexistence manifests must call HELM before dispatch; passive tracing is non-authoritative.

## 3. Receipts and Evidence

Every retained proof surface is built around durable, verifiable records:

- signed receipts
- proof graph data structures
- exported evidence bundles
- offline verification
- tamper-evident boundary checkpoints and optional DSSE, JWS, in-toto, SLSA, and Sigstore envelope wrappers over HELM-native roots

The export and verify paths are implemented in `core/pkg/evidence*`, `core/pkg/proofgraph/`, `core/pkg/tape/` (behind `helm-ai-kernel replay`), and supporting crypto packages.

## 4. Contracts and Schemas

Public contracts are kept in:

- `api/openapi/helm.openapi.yaml`
- `protocols/`
- `schemas/`

The SDK HTTP client/types layer is generated from the OpenAPI contract. Protobuf message bindings are generated from `protocols/proto/` where a language SDK ships them. The protocol and schema directories document the retained on-disk and over-the-wire shapes the kernel uses.

## 5. SDKs

The public client surface is:

- Go SDK in `sdk/go`
- Python SDK in `sdk/python`
- TypeScript SDK in `sdk/ts`
- Rust SDK in `sdk/rust`
- Java SDK in `sdk/java`

The repository does not include Console source code for organizations.
It remains a headless kernel and API whose only page is the Kernel console below;
the API itself serves no page. External frontends integrate through the
retained HTTP routes, OpenAPI schema, SDKs, CORS controls, receipts, and
conformance fixtures.

## 6. Kernel Console

`helm-ai-kernel console` is optional and off until a person starts it. It serves
one page on `127.0.0.1` from the same binary (`core/pkg/localconsole/`): the call
records that the pre-tool hook wrote on this computer, the checks of each
receipt, and the rules a person turns on for their own coding agents. It is no
part of `serve` or of a deployment, reads local files only, and takes no
decision: the hook decides, and the page asks the hook's own code what a rule
would do.

It answers only requests that carry the key of the link it printed, come from
its own origin and name its own address as host. The page asks nothing from
another host. The one thing that can leave the computer is the sentence of a rule
draft with the names of programs and tools seen, and only to the model that the
person chooses for that draft; without a model the sentence is read locally.

## Directory Layout

| Path | Role |
| --- | --- |
| `core/` | Kernel implementation, CLI, API, proxy, verification |
| `sdk/` | Public generated SDKs and their tests |
| `protocols/` | Protocol sources and specifications |
| `schemas/` | JSON schemas for receipts, work, connectors, and related contracts |
| `tests/conformance/` | Conformance profile and verification suite |
| `deploy/helm-chart/` | Kubernetes deployment chart |

## Non-Goals of the OSS Repo

This repository does not present a hosted SaaS control plane, a product UI for
organizations, or private operational material. The OSS shape is a kernel, its
CLI with one local page, its API contracts, its SDKs, and release/conformance
evidence for external clients.

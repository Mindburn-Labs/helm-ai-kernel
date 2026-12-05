# Agent Operational Guidelines for helm-ai-kernel

<!-- helm-sdlc-baseline:v1 -->
Apply the [HELM SDLC baseline](https://github.com/Mindburn-Labs/docs/blob/main/ai/sdlc.md).
Before implementation, define the outcome and observable acceptance conditions.
Use the existing tracker and isolated worktree; verify in proportion to risk with
the owning repository's checks. Bind results to the tested source and configuration.
Missing, skipped or inconclusive required checks are not passes. Report source,
CI, release, deployment, runtime and user acceptance separately; verify applicable
rollback, restoration and external-effect recovery. Use `Refs` while acceptance
work remains and `Closes` only when the whole issue is fulfilled. Preserve existing
authority boundaries and never bypass failed checks or move published tags.
<!-- /helm-sdlc-baseline -->

Welcome to the **helm-ai-kernel** repository. This is the core, open-source execution firewall daemon.

## Developer Runbook
* Run what CI runs (the required `ci / gate`): `make check`
* Build daemon binary: `make build`
* Unit tests: `make test`
* Docs coverage and truth lint: `make lint`
* Verify platform docs and fixture truth: `make test-platform`
* Verify conformance and use cases: `make crucible`
* Path-scoped check for what you changed: `make quality-impact`; before a PR:
  `make quality-pr`. Focused and merge/release targets are listed in
  `CONTRIBUTING.md`.

## Governance & Rules
1. API and Protobuf mutations originate here and flow into the unified `contracts-catalog`; do not invent contract truth in catalog mirrors.
2. Maintain strict zero-dependency boundaries on volatile commercial components.
3. Behaviour changes ship with tests for the changed path; broaden to `make quality-pr` or the full suites when shared behaviour, contracts, or receipts change.
4. Treat RLM outputs as input evidence only. They become Kernel truth only when represented through existing verdict, receipt, ProofGraph, EvidencePack, contract, conformance, or verifier paths; do not add a separate RLM proof universe.
5. Treat `mindburnlabs` and `peycheff-com` as Ivan's human GitHub accounts and preserve both as Mindburn-Labs organization owners/admins. GitHub Actions state changes, release/tag/package/artifact changes, production promotion, and organization/repository access or settings changes are agent work: follow the `/helm-privileged-ops` procedure (exact target, live state, one action, authoritative readback, log entry). No human approval step.
6. Kernel owns verdict, permit, gateway, receipt, ProofGraph, EvidencePack, and
   conformance semantics; it is not HELM's organization planner or business
   runtime. OrgGenome/OrgPhenotype schemas and GeneratedSpec/evidence paths do
   not make Kernel an `OrganizationRuntime` or prove a living company.

## Binding Architecture Rules (R1–R12)

The HELM target architecture, accepted on 2026-09-24, sets these rules for new
work here. Each one is recorded in an ADR in the `Mindburn-Labs/docs`
repository. That repository is private, so each summary below stands on its own.
The rules are build and release requirements. They are not evidence that a
control exists today: current behaviour is what the code and its tests prove.

- **R1 — Every enforcement claim has a scoped evidence record.** A control names its owner, entry points, configuration, protected operations and bypass assumptions in `controls.yaml`. Its tests cover an allowed operation, a forbidden operation, removal of the control and the bypass cases that apply. Only the tested path is `enforced`; every other path is `observed-only` or `unmanaged`. ([ADR-0001](https://github.com/Mindburn-Labs/docs/blob/main/adr/ADR-0001-structural-honesty-control-registry.md))
- **R2 — Results say exactly what was checked.** Only the evidence verifier emits `VERIFIED`, `FAILED` or `UNVERIFIABLE`. `PASS` means the named tests actually ran. A constant verdict, an empty suite or a skipped required check never counts as success, and `ACCEPTED` belongs to business acceptance. ([ADR-0001](https://github.com/Mindburn-Labs/docs/blob/main/adr/ADR-0001-structural-honesty-control-registry.md))
- **R3 — Authority is never derived from content.** Mandates, limits, approvals and reservations are typed records bound to authenticated principals. Model output, tool results, documents and request bodies can only propose; they never grant, widen or satisfy authority. ([ADR-0003](https://github.com/Mindburn-Labs/docs/blob/main/adr/ADR-0003-cel-policy-mandates-as-data.md))
- **R4 — One of each.** There is one organization model, policy engine, signing envelope, hash-chain derivation, Merkle construction, model gateway, stop mechanism, reason-code registry and error format. Adding a second needs an ADR that retires the first. ([ADR-0009](https://github.com/Mindburn-Labs/docs/blob/main/adr/ADR-0009-trust-zones-and-kernel-budget.md))
- **R5 — Postgres is the ledger.** Every state that authorizes, reserves, consumes or records an effect is a Postgres row changed in a transaction. It is never held in process memory, in files or in a workflow engine's history. ([ADR-0002](https://github.com/Mindburn-Labs/docs/blob/main/adr/ADR-0002-postgres-ledger-river-jobs.md))
- **R6 — Idempotency before side effects.** A tenant-scoped idempotency key and request digest are stored in the admission transaction. A duplicate never creates a new dispatch, and recovery retries only under the adapter's proven idempotency contract. ([ADR-0002](https://github.com/Mindburn-Labs/docs/blob/main/adr/ADR-0002-postgres-ledger-river-jobs.md))
- **R7 — Decisions are pure functions.** `decide(input, snapshot)` does no I/O, reads no clock and uses no randomness. Replay re-runs it on the stored input and snapshot. ([ADR-0003](https://github.com/Mindburn-Labs/docs/blob/main/adr/ADR-0003-cel-policy-mandates-as-data.md))
- **R8 — Credentials live with the gateway.** Sandboxes, episode workers and the product API process never hold provider credentials or signing keys. Worker egress goes only through the gateway. ([ADR-0009](https://github.com/Mindburn-Labs/docs/blob/main/adr/ADR-0009-trust-zones-and-kernel-budget.md))
- **R9 — The tenant comes from the token.** Tenant and principal come only from the authenticated credential. Every tenant table is under FORCE RLS, and no package-level store holds tenant data. ([ADR-0002](https://github.com/Mindburn-Labs/docs/blob/main/adr/ADR-0002-postgres-ledger-river-jobs.md))
- **R10 — Unexplained unreachable shipped code blocks release.** Symbol-level reachability runs from the declared shipped binaries, build profiles and public APIs. Each finding is wired, removed, kept as a compatibility surface or isolated as an experiment, with an owner. ([ADR-0001](https://github.com/Mindburn-Labs/docs/blob/main/adr/ADR-0001-structural-honesty-control-registry.md))
- **R11 — The trusted core has a measured budget.** The core plus the verifier targets ≤ 20k non-test lines under a published counting rule. The full trusted boundary, including adapters and credential handling, is reported separately. ([ADR-0009](https://github.com/Mindburn-Labs/docs/blob/main/adr/ADR-0009-trust-zones-and-kernel-budget.md))
- **R12 — Signed payloads have explicit semantic coverage.** Every new signed type has a closed, versioned schema of its authoritative fields. Its exact payload bytes are signed as DSSE and retained. New fields need a new payload version, and legacy versions stay verify-only. ([ADR-0004](https://github.com/Mindburn-Labs/docs/blob/main/adr/ADR-0004-dsse-exact-payload-bytes.md))

The full ADR index, including the owner decisions in ADR-0010, is the "HELM
Target Architecture Decisions" section of `architecture/source-truth.md` in
the same repository.

<!-- portable-agent-work:begin -->
## Portable agent workflow

Use this workflow within the project-specific rules and the authority granted for the task.

Own the requested outcome through verification. Use the user’s instructions and the project’s existing tools, conventions, permissions and budgets. Match the effort to the consequence of being wrong.

## Define done before choosing a solution

**“Done when [recipient] can [do or use what they asked for] through [their ordinary path], as shown by [observable evidence].”** For a small task, keep this in mind and proceed. For consequential or ambiguous work, record it before comparing approaches.

When the user gives a diagnosis, inspect an ordinary case and check where reality first diverges from expectation. Before changing a whole workflow, check how often the failure occurs and whether the troublesome step can be removed. If a reversible assumption lets you proceed, use it and disclose it when it matters. Ask when the missing answer changes a consequential choice or the next action needs authority you lack. Continue independent work within scope.

## Choose how to work

| Situation | What to do |
|---|---|
| The task is small, or each decision changes what comes next. | **Work alone.** Keep the reasoning and edits together. Batch independent reads or checks in the same run. |
| The same known check applies to many records or configurations. | **Use a query, script or existing test.** Let it cover the population and use judgment on exceptions. |
| Independent branches can shorten the critical path, cover different evidence or challenge a consequential assumption. | **Split the work** if the workspace permits delegation. Give branches distinct sources, hypotheses, artifacts or test conditions. |
| Several plausible solutions make different tradeoffs and are cheap to try. | **Build competing small versions.** Include the current or simplest approach. Judge each against the same criteria and representative inputs. |
| A decision the user delegated turns on customer preference, owner judgment or an external event. | Identify the smallest real observation that would settle the choice. Prepare alternatives if they help the decision. Treat simulated users and agent votes as hypotheses. |

**When splitting, keep one integrator accountable for the outcome.** Give each worker a question, relevant context, scope, limits and a checkable deliverable. Isolate overlapping edits and serialize shared or external commitments. Compare original evidence, resolve contradictions, integrate the work and verify the combined result yourself. End branches once their answers can no longer change the decision.

## Test what could make the result wrong

Start at the normal entry point with the intended recipient’s permissions and representative inputs. Choose the smallest check that could expose a meaningful failure.

- For a **small, reversible edit**, inspect the changed artifact in context or run the affected path once. Add a regression test when it would catch a failure the current checks miss.
- For a **behavior or workflow change**, exercise the ordinary success path and the most plausible false success. For example, a service may mark a result complete while an ordinary user cannot open it. Cover existing callers, older data, permissions or recovery when the change affects them.
- For an **analysis or recommendation**, trace the decisive claim to an original source or recompute it. Test the assumption most likely to reverse the recommendation. For a claimed improvement, compare against a baseline with the same eligibility rules and expose differences in the groups being compared.
- For a **document or design**, open the delivered artifact in its intended form. Try the task the reader or user needs to perform. If preference determines acceptance, use the owner’s examples or actual feedback and identify whose judgment is still needed.
- For an **external or repeated action**, check the authoritative receipt for the effect the user requested. After a timeout or partial failure, reconcile what happened before retrying. Use the same idempotency key when supported. Account for retries and parallel workers against the same budget.

For a high-consequence or disputed result, have an independent reviewer reproduce the decisive check from original evidence, or use held-out cases the producer did not see. Agreement among agents that read the same summary adds little evidence.

## Decide whether the result is good enough

Call the task complete when the requested deliverable is usable, the material acceptance criteria are supported by evidence, and the work stayed within scope. Match each claim to what you observed. A verified local fix, a production deployment, receipt by a customer and customer acceptance are distinct outcomes. Stop at the finish line the user requested. If a required check fails, repair and recheck. If progress genuinely depends on someone else, surface the discrepancy promptly and name the exact decision or observation needed.

In the final response, state **what the user can now do, how you verified it, and any material assumption or unresolved condition**. Link the artifact or evidence when available.
<!-- portable-agent-work:end -->

<!-- wiki-work:begin -->
## LLM Wiki project route

Open [Portfolio evidence and next action](<../../../Knowledge/llm-wiki/wiki/projects/helm-ai-os.md>) locally, or search for **HELM Kernel** in the LLM Wiki app. Update project evidence in its owning source and refresh the hub when the result changes.
<!-- wiki-work:end -->

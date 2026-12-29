# Gateway effect API (contract 1)

The initial [provider recovery fence](provider-recovery-fence.md) holds exact
native organization versions at the durable dispatch claim. It does not enable
provider backup, restore or resume.

<!-- quantum_posture: this note describes a wire contract that carries SHA-256
digests as opaque values and no signatures or keys. It adds no cryptographic
control and makes no post-quantum claim; token verification is ADR-0005's. -->

Status: draft wire contract, HELM-751 slice 1, 2026-09-25. This revision
includes WS-B's review of 2026-09-25 (PR #1015), which the coordinator
accepted; the coordinator's resolutions of 2026-09-26 (see "Resolved"); and
slice 1b (the delegated requester, whole-second approval digests). Under target architecture rev 3.4 §1 the contract is *Specified*: it
is versioned. Slice 2 adds a server, `helm-gateway`, for `Propose`,
`Approve`, `Reject`, `Cancel`, `GetAttempt` and `GetAttemptContent` (see "The
server (slice 2)"). Slice 3 adds `Dispatch` and `Observe` through the
GitHub adapter (see "Dispatch and Observe (slice 3)"). Slice 3b adds `Stop`
and `Lift`, and the River jobs that expire escalations and reconcile
`UNKNOWN` (see "Stop, Lift and jobs (slice 3b)").

- IDL: [`protocols/proto/helm/gateway/v1/gateway.proto`](../../protocols/proto/helm/gateway/v1/gateway.proto),
  package `helm.gateway.v1`, service `EffectGatewayService`.
- Go bindings: `sdk/go/gen/helm/gateway/v1`. `gateway.pb.go` holds the
  messages; `gateway.connect.go`, from `protoc-gen-connect-go`, sits in the
  same package.
- Contract tests: `sdk/go/gen/helm/gateway/v1/gateway_contract_test.go`.
- The authority rows admission reads are written through a second service in the
  same package, `AuthorityAdminService`: see
  [Gateway provisioning API](gateway-provisioning-api.md).
- Binding references: rev 3.4 §4.1–§4.6, §8, §10.1, §11 and the §12.3
  contract list; ADR-0001 (admission), ADR-0003 (settlement) and ADR-0005
  (tenant from the token). All of them live under
  `architecture/helm-rebuild-strategy-2026-09-23/` in the `Mindburn-Labs/docs`
  repository.

## Operations

Rev 3.4 §4.2 names six operations. Two of them are pairs, so the service has
eight RPCs for them. WS-B's review adds two more, `Cancel` and
`GetAttemptContent`.

| Operation | RPC | Idempotency | ADR-0001 reference |
|---|---|---|---|
| §4.2 `Propose` | `Propose` | `(tenant, idempotency_key)` plus request digest | `admission.Propose` |
| §4.2 `Approve` / `Reject` | `Approve`, `Reject` | on the attempt; one approval per attempt | `admission.Approve`, invariant I6 |
| added: cancel | `Cancel` | on the attempt | the `ADMITTED → CANCELLED` narrowing (ADR-0003 `ReleaseBeforeDispatch`) |
| §4.2 `Dispatch` | `Dispatch` | on the attempt; the permit is consumed once | `admission.ClaimDispatch` |
| §4.2 `Observe` | `Observe` | on the attempt; no transition outside `DISPATCHED`/`UNKNOWN` | §4.1 item 4 (no reference code) |
| §4.2 `Get` | `GetAttempt` (`NO_SIDE_EFFECTS`, so Connect allows GET) | read | — |
| added: content read | `GetAttemptContent` (`NO_SIDE_EFFECTS`) | read | §5.6 content blobs |
| §4.2 `Stop` / `Lift` | `Stop`, `Lift` | `(tenant, idempotency_key)` | `admission.Stop`, `admission.Lift` |
| added: receipt reads | `GetAttemptReceipts`, `ExportReceiptChain` (`NO_SIDE_EFFECTS`) | read | "Reading and verifying receipts offline" |

`Lift` widens authority, so it does not lift anything by itself. It creates a
`helm.authority.lift` effect attempt, which is approved with `Approve` (with
step-up) and applied by `Dispatch` like any other attempt (§4.1 item 7,
ADR-0001 §1). "Stop, Lift and jobs" gives its arguments.

`Cancel` handles two states:

- On an `ADMITTED` attempt it is ADR-0001's narrowing: the permit is voided
  and the reservation released in one transaction.
- On an `ESCALATED` attempt it withdraws the approval request. Nothing is
  reserved, so nothing is released.

Rev 3.4 §4.3 has no `ESCALATED → CANCELLED` edge, and §4.2 does not list
`Cancel` among the mutating entry points. Both are a recorded amendment to
rev 3.4 (see "Resolved"). `Cancel` fails once dispatch has started, because a
dispatched call cannot be retracted.

Two rules apply everywhere:

- **Decisions are states, not errors.** `DENIED`, `ESCALATED`, `CANCELLED` and
  `UNKNOWN` come back as the attempt's state in a successful response. A Connect
  error means the gateway could not evaluate the request. Each error carries one
  `helm.errors.v1.ErrorDetail` (#992). The service comment lists the codes.
  The exceptions are refused decisions (self-approval, digest mismatch, missing
  step-up), which are errors that leave the attempt `ESCALATED`.
- **A duplicate never dispatches twice (R6).** A repeated `Propose` with the
  same key and content returns the stored attempt in whatever state it is in,
  pending or `UNKNOWN` included, with `existing = true`. The same key with
  different content is `already_exists`. `Dispatch` on an attempt that is
  `CANCELLED`, `DISPATCHING` or later returns it unchanged.

## Messages and where they come from

| Message / field | Source |
|---|---|
| `ProposeRequest.idempotency_key`, request digest | R6, ADR-0001 §1 step 1. The digest covers every field except the key, plus the authenticated principal. |
| `ProposeRequest.mandate_id` | ADR-0001 `Request.Mandate`. Optional since s1b: the gateway resolves the mandate from `sub` and the effect type, and this selects among several. It must be held by `sub`; never a grant (R3). |
| `ProposeRequest.work_ref` (`commitment_id` or `case_id`) | Rev 3.4 §3, schema `work_ref`. Optional for `helm.authority.*` until contract 5. |
| `EffectDescriptor` (`effect_type`, `target`, `arguments`) | §4.1 item 1 effect descriptor. The log carries digests only (R13). |
| `ResourceAmount` (`quote`) | ADR-0001 `Request.Amounts`. Integer; money is minor units of an ISO 4217 currency (§3). Ignored for model calls, which the gateway prices itself. |
| `DistinctValue` | ADR-0001 `Request.Distinct`, rule class U. |
| `ProposeRequest.approval_expires_at` | WS-B review item 4. Optional, clamped to the mandate's approval window; when it is unset, the mandate's approval window applies. |
| `EffectAttempt.state` (`EffectAttemptState`) | §4.3, schema `effect_attempts.state`. See below. |
| `EffectAttempt.risk_class` | Effect-type control row. Never read from the request. |
| `EffectAttempt.reason_code` | ADR-0001 §6, registry strings. |
| `EffectAttempt.workspace_id` | The proposer's token (R9, ADR-0005). Output only. |
| `EffectAttempt.episode` (`EpisodeRef`), `ListAttemptsRequest.episode_id` | The token's `helm_episode` claim (HELM-752 K7): the worker run an attempt was proposed in. Output only, except the list filter; no request sets it. See "Episode attempts". |
| `EffectAttempt.requester_actor_id`, `Approval.approver_actor_id` | The token's `act.sub` (RFC 8693, ADR-0005 §2). Output only; empty for a direct call. See "The delegated requester". |
| `PendingApproval.approval_digest`, `ApproveRequest.approval_digest` | §10.1 approval digest, v1 below. An approval binds to the digest the approver saw. |
| `ApproveRequest.reason`, `RejectRequest.reason`, `Approval.reason` | WS-B review item 2. At most 2000 bytes; required on `Reject`. The log carries the digest (R13). |
| `Approval` | Schema `authority.approvals`, unique per attempt (I6). |
| `Permit`, `AuthorityVersion` | Schema `authority.permits` (`authority_versions`, `consumed_at`, `claim_id`, `void_reason`). These are the fields the dispatch claim compares. |
| `Exposure`, `ExposureKind` | ADR-0003, `authority.exposures`: one per attempt and counter bucket. |
| `ModelCallSettlement`, `SettlementState` | ADR-0003, `authority.model_calls`; §8's four quantities in integer micro-units. |
| `Observation` | §3 (source, freshness, trust class) and §4.1 item 4. `result_ref` is a content-addressed §5.6 blob readable with `helm.gateway.read`. |
| `Stop`, `StopScopeKind` | Schema `authority.stops` (`scope_kind`, `scope_key`, `expires_at`, `lifted_at`). |

### Held field numbers

Some fields wait on another slice's design. Their numbers are kept free, and
`TestHeldFieldNumbersStayFree` fails if anything takes them:

- `Observation` fields 10–15: typed, bounded result payloads for later effect
  types (fields 7–9 carry the GitHub results).

`ApproveRequest` field 4 was held for the §10.1 step-up assertion until the
step-up proof took it (see "Step-up proof").

They are not declared `reserved`. Under the `FILE` category, buf breaking would
reject the later change that uses such a number, because it deletes a reserved
range. The slice that adds a field updates the test list.

### State machine

The enum follows §4.3 literally. `OBSERVED` and `RECONCILED` carry the outcome
in a separate `outcome` field (`SUCCEEDED` or `FAILED`), and `outcome_basis`
keeps how it was established after the attempt moves on to `SETTLED`. The
reference schema folds these into `SUCCEEDED`/`FAILED` states; the implementing
slice stores the basis instead of losing it.

- `PROPOSED` exists only inside the admission transaction.
- `APPROVED` is transient: `Approve` re-runs admission in the same transaction
  (ADR-0001 §5.5), so a committed attempt is `ADMITTED` or `DENIED`.
- `UNKNOWN` is the domain state, not an unrecognised enum value. It keeps its
  reservation and is never re-dispatched by `Dispatch`.
- `CANCELLED` comes from three places:
  - a refused dispatch claim (a stop, any authority version change, or an
    expired permit), which sets a reason code;
  - `Cancel`, which sets none;
  - a release before dispatch.

  Any reservation is released in the same transaction.

### Self-approval is a refused call, not a denial

ADR-0001 §1 says `Approve` "requires state `ESCALATED` and an active approver
who is not the requester". The contract makes that a precondition. A
self-approval is `permission_denied` with `APPROVER_NOT_DISTINCT`, nothing is
written, and the attempt stays `ESCALATED`, so the distinct human who should
decide still sees it.

The reference `Decide` also denies `ApproverID == PrincipalID`, which in the
reference makes the attempt terminally `DENIED`. Under this contract that
branch is only a backstop that the precondition makes unreachable. The
Control Plane behaves the same way today: a 403 with nothing written, and the
Console's refusal UI (#230) relies on it.

### Approval digest v1

The Console recomputes the digest from what it displays and refuses to submit
on a mismatch. The construction is SHA-256 over the concatenation of:

1. `field("helm.gateway.v1.approval-digest.v1")`: the domain tag;
2. `field(attempt_id)`: the UTF-8 bytes of the lowercase, hyphenated UUID
   string;
3. `field(target_digest)`: SHA-256 of the target's UTF-8 bytes;
4. `field(argument_digest)`: SHA-256 of the argument bytes;
5. the quote, which is the exposure the approver accepts: `u64(entry count)`,
   then for each entry sorted by unit bytes, `field(unit) || u64(amount)`;
6. `field(expires_at)`: the RFC 3339 text of `expires_at` in UTC, whole
   seconds, with a `Z` suffix and no fractional part, for example
   `2026-09-26T12:00:00Z`.

`u64(n)` is an 8-byte big-endian unsigned integer, and `field(b)` is
`u64(len(b)) || b`. The attempt ID binds the effect type, mandate and
requester on the server, so the digest follows §10.1's list of fields and
adds nothing. The approval signature therefore holds the effect type, the
workspace, the requester and the mandate only through the attempt ID: for these
it rests on the gateway's own database.

**Timestamps are whole seconds (s1b).** Every timestamp in the digest is
encoded as RFC 3339 UTC text with `Z` and whole seconds. The gateway
truncates `expires_at` to the second when it writes it, and truncates
`ProposeRequest.approval_expires_at` the same way. A PostgreSQL `timestamptz`
round-trip keeps microseconds, so without truncation a stored
`12:00:00.987654Z` could come back in a different form than the client
hashed. With truncation, any fractional input produces the same digest as the
whole second. No server emits digests yet, so s1b changes the v1 encoding in
place rather than minting v2. The first revision encoded seconds and nanos as
binary integers.

Test vector:

| Input | Value |
|---|---|
| `attempt_id` | `0192f0c4-7a1e-7c3b-9d2a-5b8e4f1a2c3d` |
| target | `github.com/Mindburn-Labs/example/pull/42` |
| `target_digest` | `88075297ac48e169fc8304871a612a786d58f461cbd377e2a074c6a2b9070f64` |
| arguments | `{"merge_method":"squash"}` |
| `argument_digest` | `a251ae0221cb7e5b1c1fb10c05a07c4c17b6f776d117cb73ba78d200afd3ac0f` |
| quote | `count` = 1, `USD` = 2500 (sorted: `USD`, `count`) |
| `expires_at` | `2026-09-26T12:00:00Z`, encoded as that 20-byte text |
| **approval digest** | `7efd7515c4c739e32f6c61ef3214bff08013771f5fdc02da1dd2b1e3806edf31` |

Truncation case: the same inputs with `expires_at` =
`2026-09-26T12:00:00.987654Z` encode as `2026-09-26T12:00:00Z` and give the
same digest, `7efd7515…6edf31`.

`TestApprovalDigestVector` checks both cases against the Go reference and
against an independent Python implementation,
`sdk/go/gen/helm/gateway/v1/testdata/approval_digest.py`, which it runs. The
test also checks that a different second changes the digest, and it fails if
this note stops carrying the values.

For attempts the Control Plane proposed, it already holds the argument bytes.
For attempts proposed by others, the Console reads them with
`GetAttemptContent`. In both cases the client checks
`sha256(arguments) == argument_digest` before it renders them.

### The delegated requester (s1b)

The Control Plane proposes from its background runner on behalf of a human.
This uses RFC 8693 delegation, which ADR-0005 tokens already carry: the
Propose token's `sub` is the requesting human, and its `act.sub` is the
runner's workload identity.

- The gateway records `requester_principal_id = sub` and
  `requester_actor_id = act.sub`. `requester_actor_id` is empty when the
  principal proposed directly.
- Approver ≠ requester (ADR-0001 I6) is therefore checked against the human.
  The runner workload can neither approve nor count as a second person.
- A Propose token whose `sub` is a human principal is accepted only when its
  `act.sub` is a configured workload actor. Today that is
  `HELM_CP_IDENTITY_ACTOR`; later it is the gateway's own actor list. Any
  other actor is `permission_denied`.
- No request message carries `on_behalf_of` or an actor field (R9). The
  identity contract test rejects `actor`, `*_actor_id` and `on_behalf_of*`
  fields in every request.
- `Approval.approver_actor_id` is the same record for decisions: the
  `act.sub` of the decide token when a workload (the Control Plane) carries
  a human's decision, and empty when the approver's session calls the
  gateway directly. The coordinator asked for the requester's actor "on the
  Approval record if one exists". On a decision the relevant actor is the one
  that carried the approver's token, so the field is named for the approver.
  The requester's actor is already on the attempt.

### Mandate selection (s1b)

There is no mandate lookup RPC. At admission the gateway resolves the mandate
from the token's `sub` and the effect type, using the mandate rows of
HELM-750 s2b.

- `ProposeRequest.mandate_id` is an optional selector, for when more than one
  mandate applies.
- The selector is valid only if the mandate is held by `sub`. Otherwise the
  attempt is denied.
- The Control Plane's activation-ref stand-in works only against the fake
  gateway. The real gateway never takes an activation reference in place of
  a mandate.

### Typed observation results and the GitHub effects (HELM-753)

`Observation.result` is a oneof with one member per effect type that defines a
typed result. Fields 10–15 stay held for later result types
(`TestHeldFieldNumbersStayFree`). Clients read these fields, never the
provider's raw bytes.

The governed GitHub adapter exposes six effects. Their argument schemas
are closed JSON Schemas checked by the `json-schemas` gate:

| Effect type | Arguments | Risk | Result |
|---|---|---|---|
| `github.repository.get` | `protocols/json-schemas/effects/github/repository_get.v1.json` | low (admitted) | `github_repository` (field 9) |
| `github.branch.create_from_changes` | `protocols/json-schemas/effects/github/branch_create_from_changes.v1.json` | medium (admitted under a mandate) | `github_branch` (field 8) |
| `github.git.push` | `protocols/json-schemas/effects/github/git_push.v1.json` | medium (admitted under a mandate) | `github_branch` (field 8) |
| `github.pull_request.create_draft` | `protocols/json-schemas/effects/github/pull_request_create_draft.v1.json` | medium (escalated by mandate policy) | `github_pull_request` (field 7) |
| `github.pull_request.create` | `protocols/json-schemas/effects/github/pull_request_create.v1.json` | medium (admitted or escalated by mandate policy) | `github_pull_request` (field 7) |
| `github.pull_request.merge` | `protocols/json-schemas/effects/github/pull_request_merge.v1.json` | high (distinct approval and step-up) | `github_pull_request` (field 7) |

Rules for all six:

- **Target.** The target is `github.com/{owner}/{repo}`, with owner matching
  `^[A-Za-z0-9-]{1,39}$` and repo matching `^[A-Za-z0-9._-]{1,100}$`. It has
  no `#`, `?`, extra or trailing `/`. The repository comes only from the
  target; the arguments never name one (audit 09-02).
- **Bytes.** The arguments are exact UTF-8 bytes, at most 64 KiB. The gateway
  refuses duplicate keys, unknown fields and a missing required field before
  admission, and digests the bytes as sent. The Console shows the same bytes
  through `GetAttemptContent`.

**Risk and approval.** The draft pull request is medium risk: closing it
reverses it, it is not a production change, and it leaves the default branch
alone. It escalates because the mandate requires approval for
`github.pull_request.create_draft` (`approval_required`, an ADR-0001 rule
class), not because of its risk class. Step-up (§10.1) stays with high or
irreversible effects, such as merges to the default branch, releases and
publishes.

**Repository read.** `github.repository.get` reads the default branch and its
head commit, and the head of a named branch when one is requested. The Control
Plane proposes it first and copies `default_branch` and `default_branch_sha`
into the branch attempt's `base` and `base_sha`, so the base comes from a
gateway read, not from Zone B. It is the skeleton's allowed read.

**Branch.** The adapter creates the blobs, the tree, a commit whose only
parent is `base_sha`, and then `refs/heads/{head}` if it does not exist. Rules
the gateway enforces beyond the schema:

- `head` starts with the mandate's branch prefix, `helm/` for the skeleton, and
  is not the repository's default branch, read at Prepare and again at
  Dispatch.
- A `head` that already exists is refused at Prepare unless it already holds
  this very change, which Dispatch then reports without a second write.
- `.github/workflows/` is refused. A workflow file is code execution and gets
  its own effect type.

The read-back is SUCCEEDED only if all of these hold:

- the ref points at `commit_sha`;
- that commit's parents are exactly `[base_sha]`;
- `compare/{base_sha}...{commit_sha}` lists exactly the proposed paths;
- each blob's git SHA-1 equals the one computed from the proposed content,
  `sha1("blob <len>\0" + bytes)`.

Anything else is FAILED with `READBACK_MISMATCH`. If the ref already exists,
the same commit reconciles to SUCCEEDED and a different one is
`READBACK_MISMATCH`. Nothing is ever overwritten.

**Push.** `github.git.push` advances an existing non-default branch. Its
`base_sha` must equal that branch's current head at Prepare and Dispatch,
unless the head already holds this very push. The
adapter creates a commit with `base_sha` as its sole parent, then uses the
atomic GitHub `updateRefs` mutation with `beforeOid=base_sha` and `force=false`.
The expected OID check refuses concurrent head changes, including rewinds.
The `base` branch is a
distinct existing branch in the same repository. Readback uses the same parent,
proposed-path and blob checks as branch creation. After a lost reply, replay
first checks whether that exact change is already present and sends no second
ref update.

`files_digest` is SHA-256 over the files sorted by path, each encoded as
`path 0x00 mode 0x00 blob-sha1-hex 0x0A`. Vector, checked by
`TestGitHubBranchFilesDigestVector`:

| Path | Mode | Content | Blob SHA-1 |
|---|---|---|---|
| `docs/skeleton.md` | `100644` | `# Skeleton\n` | `41b86bfc1930f3be282f9d5dcb8b3816deda7b8c` |
| `scripts/ok.sh` | `100755` | `#!/bin/sh\necho ok\n` | `e37f89b3b76e73e0d000552c897006f0b8ba1b76` |

`files_digest` = `c361fc7cce27fa9aa3f9e7ef1b275961a2418fff20e16fa1846e5bc50b43ec54`

**Pull request creation.** `branch_attempt_id` names the branch-create or push attempt. At
Propose the gateway requires that attempt to meet all of these, or it refuses
with `PRECONDITION_FAILED` and creates no attempt:

- it is in the same tenant and has the same target;
- it is `github.branch.create_from_changes` or `github.git.push` in
  OBSERVED(SUCCEEDED) or RECONCILED(SUCCEEDED). Reconciliation runs the same ref, parent, compare
  and blob checks as Observe, so both prove the same commit;
- its `head` and `base` equal these;
- its `commit_sha` equals `head_sha`.

The approver's diff is therefore the branch attempt's files, and the gateway
has checked that they are what `head_sha` contains. At Dispatch the adapter
re-reads `refs/heads/{head}` and refuses unless it still equals `head_sha`, so
a push after approval is caught.

Idempotency is conditional: one open pull request per (head, base). On a lost
response, Observe finds the pull request by head and base. If the provider's
answer was not definitive, the attempt stays UNKNOWN and is never
re-dispatched blindly.

A dedicated publisher can set `HELM_GATEWAY_GITHUB_WINDOWED_PUBLISHER=true`.
It checks the head and existing open PR in parallel before creating a PR.
GitHub App custody and the adapter share an HTTP/1.1 connection pool.
The automatic readback uses the time left in `HELM_GATEWAY_DISPATCH_TIMEOUT`,
then closes idle connections. Its diagnostic log records the public head,
HTTP method, operation, status and request start and end times. The independent
qualification proxy enforces the signed schedule and observes actual socket
writes. A slow or inconclusive provider exchange can still return `UNKNOWN`.

The read-back is SUCCEEDED only if `draft` matches the effect type (`true`
for `create_draft`, `false` for `create`), `head_sha` equals the proposed value,
`base_ref` equals `base`, and the title matches. Otherwise it
is FAILED with `READBACK_MISMATCH`, and the result still records the URL.

**Dispatch-time refusal is a state, not an error.** When the Dispatch-time
`head` re-read refuses the write, `Dispatch` returns a successful
`DispatchResponse` whose attempt is OBSERVED(FAILED) with `reason_code`
`PRECONDITION_FAILED`. It does not return a Connect `failed_precondition`
error; per the wire rules, a Connect error means the gateway could not
evaluate the call.

A FAILED outcome carries its reason in `EffectAttempt.reason_code`:
`READBACK_MISMATCH`, or `PRECONDITION_FAILED` when the Dispatch-time `head`
re-read refused the write. No provider write happened then, so the outcome is
a certain FAILED and the reservation is released. The Propose-time
`branch_attempt_id` check creates no attempt; it answers a Connect
`failed_precondition` error whose `ErrorDetail.reason_code` is
`PRECONDITION_FAILED`.

The adapter is `core/pkg/gateway/adapters/github` (HELM-753). Since HELM-751
s3, `helm-gateway`'s `Dispatch` and `Observe` call it. It performs the effects above. It registers and emits `READBACK_MISMATCH` and `PRECONDITION_FAILED`, plus
`PERMIT_ARGUMENT_MISMATCH` (the permit's argument digest is not SHA-256 of the
bytes it is about to send, audit 09-01), `PROVIDER_CREDENTIAL_REJECTED`,
`PROVIDER_RESPONSE_TOO_LARGE` (audit 09-04) and `PROVIDER_ERROR`. Its dispatch
answers one of three statuses:

- `SENT`: the provider accepted the write, or already holds the ref or open
  pull request the write would create. The adapter never overwrites it, and
  `Observe` decides the outcome: SUCCEEDED if it is this effect, otherwise
  FAILED with `READBACK_MISMATCH`.
- `NOT_SENT`: nothing visible was written, so the outcome is certainly FAILED
  with the reason, and the gateway records OBSERVED(FAILED) and releases the
  reservation. Before the ref exists, the branch's new objects are
  unreachable. A `PRECONDITION_FAILED` at Dispatch (for example, the head
  moved) is always `NOT_SENT`, never UNKNOWN.
- `INDEFINITE`: the write may have happened, for example after a lost answer,
  a 5xx or a 422 to the write itself. The attempt is UNKNOWN, and `Observe`
  reconciles it; it is never dispatched again.

The read-back does not check file modes, because the comparison does not
report them. `files_digest` is computed from the proposal, and the read-back
has confirmed each blob ID in it but not the modes. `CheckBranchAttempt` in
the same package is the pure form of the Propose precondition above. The
gateway calls it for the head, base and `head_sha` checks, after its own
tenant, workspace, type and state checks.

### Reason codes

Reason codes are strings from `reason-codes-v1.json`. The proto marks each one
it names:

- `[reason_code: X]`: registered today. Used: `EMERGENCY_STOP_FENCED`,
  `BUDGET_EXCEEDED`, `APPROVAL_REQUIRED`, `APPROVAL_TIMEOUT`, `SCHEMA_VIOLATION`,
  and, registered by slice 2 because its admission emits them,
  `PRINCIPAL_INACTIVE`, `MANDATE_INACTIVE`, `MANDATE_OUTSIDE_VALIDITY`,
  `EFFECT_OUT_OF_SCOPE`, `PER_CALL_LIMIT`, `ARITHMETIC_OVERFLOW` and
  `IDEMPOTENCY_CONFLICT`; and, registered by slice 3 because its dispatch
  claim emits them, `AUTHORITY_CHANGED` and `PERMIT_EXPIRED`.
- `[reason_code_pending: X]`: registered by the slice that first emits it,
  because the registry gate rejects codes that nothing emits (ADR-0001 §6).
  These are the rest of ADR-0001 §6's list, plus `STEP_UP_REQUIRED`, which
  this contract adds for approvals that fail closed without step-up.

The contract test fails if a `reason_code` is not registered, and if a
`reason_code_pending` has been registered, so the markers stay true as codes
land.

## Token scopes

Tenant, workspace and principal come only from the token (R9, ADR-0005). No
request message has a tenant, workspace or caller-principal field, and the
contract test enforces that. The one listed exception is
`ExportReceiptChainRequest.workspace_id`: the caller restates the token's
workspace, and any other value is refused. ADR-0005 allows one scope per token. An RPC may
accept tokens of more than one scope; `Cancel` does.

WS-B (Control Plane) proposed the scopes on 2026-09-25: one per authority
class, not one per RPC and not one blanket scope. The coordinator resolved the
open points on 2026-09-26 (see "Resolved" below). Mapped onto the real RPC
names:

| Scope | RPCs | Minted for | Token rules |
|---|---|---|---|
| `helm.gateway.propose` | `Propose`; `Cancel` of one's own attempt; `Lift`, for a registered service only | any principal, humans included | — |
| `helm.gateway.decide` | `Approve`, `Reject` | a human principal only, from an interactive session, never a worker | single-use; bound by `authorization_details` |
| `helm.gateway.read` | `GetAttempt` (§4.2's `Get`), `GetAttemptContent`, `ListAttempts`, `GetAttemptReceipts`, `ExportReceiptChain`, `result_ref` blobs, and `GetProvisioning` and `ListEffectTypes` of `AuthorityAdminService` | any principal with workspace read | — |
| `helm.gateway.stop` | `Stop`, `Lift`; `Cancel` of another principal's attempt | human operators and admins only | single-use; a `Lift` token is bound by `authorization_details` |
| `helm.gateway.execute` | `Dispatch`, `Observe`, the model gateway's inference endpoint (§8), and `EndEpisode` for the Control Plane's own workload only | workload principals only: the Control Plane backend and SDK agent runtimes. Never a human session, and never a worker's propose token | — |

Two scopes serve one RPC each. `helm.gateway.provision` belongs to
`AuthorityAdminService.EnsurePrincipals` alone: the Control Plane's service
principal holds it, and none of the RPCs above takes it (see
[Gateway authority provisioning](gateway-provisioning-api.md)).
`helm.gateway.stepup` is the scope of the step-up proof that `Approve` may
carry (see "Step-up proof"); no RPC takes it as its own credential.

WS-B's table lists "Get, GetAttempt" for `helm.gateway.read`. They are one RPC:
§4.2's `Get` is `GetAttempt`.

### Binding decide and lift tokens (RFC 9396)

A decide token and a `Lift` token each name their one target in the RFC 9396
`authorization_details` claim. `txn` keeps its ADR-0005 meaning, a unique
transaction ID that is logged.

For `Approve` and `Reject`, the claim is:

```json
"authorization_details": [
  {"type": "helm_effect_decision", "attempt_id": "<attempt_id>", "action": "approve"}
]
```

`action` is `approve` or `reject`. The gateway requires exactly one entry of
this type. Its `attempt_id` must equal the request's, and its `action` must
match the RPC; otherwise the call is `permission_denied`.

For `Lift` with a stop token, the claim is:

```json
"authorization_details": [
  {"type": "helm_stop_lift", "stop_id": "<stop_id>"}
]
```

`stop_id` must equal the request's. The lift attempt that `Lift` creates is
then approved with a decide token bound to that attempt, like any other.

A `Stop` token names the stop request it was minted for (L1 of the slice 3b
review), so a token issued to cancel or lift cannot be spent on a tenant-wide
stop:

```json
"authorization_details": [
  {"type": "helm_stop", "idempotency_key": "<key>", "scope_kind": "tenant", "scope_key": ""}
]
```

An operator's stop token on `Cancel` names the attempt it withdraws (slice
3b; L4 of the slice 2 review):

```json
"authorization_details": [
  {"type": "helm_effect_cancel", "attempt_id": "<attempt_id>"}
]
```

A requester cancelling its own attempt with a propose token needs no binding.

### Model calls

A model call is admitted like any other effect, then dispatched differently
(§8, HELM-752):

1. `Propose` admits it. The gateway prices the quote from the route and the
   clamped `max_tokens`, and ignores the caller's `quote`.
2. The caller presents `permit_id` to the model gateway's inference endpoint
   with a `helm.gateway.execute` token.
3. The gateway injects the provider key (R8), claims the permit, streams the
   response and settles it (ADR-0003).

The status of a failed call says whether money is still held for it. The names
in brackets are the `code` of an error in the OpenAI form; the Anthropic form
has none.

- 502 from the gateway: the provider did nothing, for example because it could
  not be reached (`provider_unavailable`). The hold is released, so a repeat
  costs nothing more.
- 504 from the gateway: the request left, and no usable answer came back
  (`provider_answer_lost`, `provider_response_failed`,
  `provider_response_too_large`, `upstream_unverified`). The provider may
  charge for it, so the hold stays, and a repeat takes a hold of its own.
- A stream that breaks after its first bytes ends with a cut connection, and
  its hold stays too.

A provider's own error, a 502 or a 504 included, is relayed as it came, and its
hold is released.

Model calls keep this inference-endpoint path. Other effects are dispatched
through the `Dispatch` RPC. HELM-752 names the model-call effect type and the
endpoint.

## Resolved (coordinator, 2026-09-26)

The first revision of this note listed six points where WS-B's scope proposal
conflicted with rev 3.4 or the ADRs. They are resolved as follows.

1. **`Dispatch` and `Observe` are external RPCs**, as rev 3.4 §4.2 has them.
   Their scope is `helm.gateway.execute`, minted only for workload principals
   (the Control Plane backend and SDK agent runtimes), never from a human
   session or a worker's propose token. The product therefore still decides
   when an admitted effect is dispatched. Model calls keep the
   inference-endpoint path described above.
2. **Single-use decide and stop tokens: accepted.** This needs an ADR-0005
   amendment, proposed below for §9. It covers the `decide` and `stop` scopes
   only; every other scope keeps "no replay cache".
3. **`txn` is not overloaded.** Decide and lift tokens bind their target
   through RFC 9396 `authorization_details`, with the claim shapes above.
4. **`helm.gateway.propose` may be minted for any principal**, humans
   included: effects started from the Console, and authority changes proposed
   from the organization module (§12.4). Separation of duties comes from two
   things: propose and decide are different scopes, and the approver must
   differ from the requester (ADR-0001 I6). Limiting who can propose is not
   the mechanism.
5. **Approvers are humans only.** This narrows ADR-0001 I6, which requires a
   verified principal distinct from the requester. The narrowing is
   compatible. The gateway checks the approver's `kind` in its own principals
   table, not a claim from whoever minted the token.
6. **`Cancel` and the `ESCALATED → CANCELLED` edge** are a recorded amendment
   to rev 3.4 §4.2 (a new mutating entry point, narrowing, no approval) and
   §4.3 (a new edge). The coordinator reports it to Ivan.

### Proposed ADR-0005 amendment (for §9)

> **Single-use tokens for the gateway's `decide` and `stop` scopes.** A token
> with scope `helm.gateway.decide` or `helm.gateway.stop` is single-use. The
> gateway records each accepted token's `jti` in a Postgres table
> (`authority.token_replay`, keyed by issuer and `jti`) in the same
> transaction as the operation the token authorizes (R5). A second use of the
> same `jti` is refused with 403.
>
> - Rows carry the token's `exp` and are deleted once `exp` plus the 30 s skew
>   allowance has passed. At that point the token is invalid anyway, so no
>   replay window opens.
> - Process memory is never the replay store.
> - Every other scope, including the four Control Plane routes of §2, keeps
>   "no replay cache": replay there is bounded by the TTL and by the R6
>   idempotency keys.
>
> **Binding.** Decide tokens carry `authorization_details` (RFC 9396)
> `[{"type": "helm_effect_decision", "attempt_id", "action": "approve" | "reject"}]`.
> Lift tokens carry `[{"type": "helm_stop_lift", "stop_id"}]`. The gateway
> refuses a token whose binding does not match the call. `txn` keeps its §2
> meaning. Because a bound token names one target, the phase-2 cache (§5)
> does not apply to these two scopes: they are minted per decision, which
> costs one issuer signing hop at human approval rates.
>
> **Audience.** The gateway has its own audience, `helm-gateway:<env>`. A
> token for the kernel audience is refused by the gateway, and the reverse.

## WS-B's answers to the open questions (2026-09-25)

1. **Listing: `ListAttempts` in slice 2.** It is needed in R1 because SDK
   agents propose directly to the gateway, and the Console must find
   `ESCALATED` attempts the Control Plane never created. The name is recorded
   in the service comment. Shape:
   - scope `helm.gateway.read`;
   - filters: `repeated state`, `commitment_id`, `requester_principal_id`,
     `effect_type`, and an `updated_after` cursor;
   - `page_size` of at most 200, with a `page_token`;
   - ordered by (`updated_at`, `attempt_id`).

   The cursor also lets the Control Plane sync its projection incrementally.
2. **Cancel: yes, added in s1.** It is narrowing and needs no approval. It
   applies to `ESCALATED` and `ADMITTED` attempts, releasing any reservation
   (ADR-0003). It is idempotent on the attempt. The requester cancels with
   `helm.gateway.propose`; an operator cancels with `helm.gateway.stop`. The
   Control Plane calls it when a run is cancelled or its commitment is
   rejected.
3. **Workspace: attempts are workspace-scoped.** `workspace_id` is recorded
   from the token at `Propose`. Reads, lists and decisions require the token's
   workspace to match, and a mismatch is `not_found`, as a cross-tenant request
   is. Mandates stay tenant-wide, and so do stops.
4. **Audience and transport.** The gateway takes its own audience,
   `helm-gateway:<env>`, so kernel and gateway tokens cannot be replayed at each
   other. Once mTLS exists, `cnf` is required on every scope. The Control Plane
   presents human decide tokens too, so the binding is to its certificate
   either way.
5. **What the approver sees.** The digest construction and its test vector are
   above, and `GetAttemptContent` returns the argument bytes. The Console
   verifies both before it submits a decision.
6. **Step-up fails closed.** Approvals that need it (high or irreversible risk,
   authority widening, stop lifts) are `permission_denied` with
   `STEP_UP_REQUIRED` unless `ApproveRequest.step_up_proof`, field 4, carries a
   valid proof (see "Step-up proof").
   - Consequence: the proof must be served before R1's first high-risk
     approval (a GitHub merge) and before any authority widening.
   - The Control Plane already has WebAuthn, so WS-B builds its side in
     parallel: it verifies the assertion and signs the proof.
7. **Correlation for authority changes.** `work_ref` is optional for
   `helm.authority.*` types until contract 5 settles it.
8. **Units.** `ResourceAmount.unit` names a unit declared by the tenant's
   limits. The unit vocabulary belongs to the limit templates, which §17.3
   still lists as open. Model calls are priced by the gateway.
9. **Outcomes to Zone B.** Until contract 6 (effect and observation events)
   exists, the product reads attempts, incrementally through `ListAttempts`'
   `updated_after` cursor once s2 lands.

## The server (slice 2)

`core/cmd/helm-gateway` serves the contract; the server lives in
`core/pkg/gateway/...` and imports nothing from the legacy Guardian, proxy,
MCP or executor packages (`TestGatewayDoesNotImportTheLegacyRuntime`), so it
can move to its own repository.

| Command | What it does |
|---|---|
| `helm-gateway migrate` | Applies the gateway schema to `HELM_GATEWAY_DATABASE_URL`: the authority rows (`docs/architecture/authority-rows.md`) and the admission tables, each under forced tenant row security, recorded in the `gateway_schema_migrations` journal. It refuses a database newer than the binary. |
| `helm-gateway serve` | Serves Connect, gRPC and gRPC-Web on `:8443` over TLS (`HELM_TLS_CERT_FILE`, `HELM_TLS_KEY_FILE`; `HELM_TLS_CLIENT_AUTH=require` with `HELM_TLS_CLIENT_CA_FILE` for mutual TLS), and `/healthz` and `/readyz` on `:8081`. `/readyz` answers 200 only when the database is reachable and its schema is at the binary's head. |
| `helm-gateway serve --dev-insecure-listen 127.0.0.1:PORT` | Plain HTTP (h2c) on a loopback IP, for local development. Any other address is refused; token checks are unchanged. |
| `helm-gateway receipt-key` | Prints the public half of the receipt signing key as `<key_id>=<public key hex>`, the form `receipt_verify --key` takes; see "Signed decision receipts". `serve` refuses to start without that key. |

Tokens are ADR-0005 tokens, verified by the kernel's one verifier
(`core/pkg/auth/jwks`) from `HELM_CP_IDENTITY_JWKS_URL`, `_ISSUER`,
`_AUDIENCE` (the gateway's own, `helm-gateway:<env>`), `_ACTOR`,
`_MAX_TTL`, `_REQUIRE_CNF` and `_OUTBOUND_CA_BUNDLE_FILE`. A token must carry
exactly one audience and one scope, `sub`, `tenant_id` and `workspace_id`.
`act.sub`, when present, must be the configured actor. A human's Propose must
come through that actor (see "The delegated requester").
`HELM_GATEWAY_PERMIT_TTL` (default 10m) and `HELM_GATEWAY_APPROVAL_WINDOW`
(default 24h) tune admission.

**Propose** is ADR-0001's admission transaction, one READ COMMITTED
transaction bound to the token's tenant:

1. The request is validated first; a malformed request, including arguments
   that break their effect type's closed schema, is `invalid_argument` and
   creates no attempt. Every effect's arguments are one JSON object of at most
   64 KiB of UTF-8 with no duplicate key. Field names match exactly and
   case-sensitively: `Head` or `ſchema` is an unknown field, never a spelling
   of `head` or `schema`. The walking-skeleton effect types
   are checked against their HELM-753 schemas and the rules those schemas
   state in prose (`core/pkg/gateway/effectargs`). An adapter that is an
   `Assessor` then reads what the effect spends from those bytes: each
   assessed amount replaces the caller's for its unit, so a money limit counts
   a worker whose tool call quoted zero. An assessed amount above zero that no
   sum limit in the mandate's chain counts needs a person's approval of the act
   itself; otherwise the proposal is `failed_precondition` with `BUDGET_ERROR`
   and no attempt, so an act in euros does not pass a mandate that limits
   dollars. The adapter names the distinct values it can read, such as the
   recipient, in the same way. An amount or a value for a unit it does not name
   stays what the caller declared. Where the adapter is no `Assessor`, sum
   limits, `approval_threshold` and `per_call_limit` count the caller's own
   numbers; `ListEffectTypes` says so in the description of each such effect.

   The assessor may also name the act itself with a once-key, such as a payment
   and the amount already refunded from it. An admitted or escalated attempt
   claims the key's digest, and a second attempt of that act, from any work item
   or requester, is `already_exists` with `IDEMPOTENCY_CONFLICT`. The claim ends
   when the attempt is denied, rejected, expired or cancelled, or certainly
   failed: `NOT_SENT`, or absent at the read-back after the dispatch fence. An
   `UNKNOWN` attempt, and one handed to a person, keeps it: the act may have
   happened.

   The same work asked again gets the attempt it already has. It gets a new one
   only when that attempt certainly failed, or when the gateway itself refused
   it: it was denied, its permit lapsed unused, the claim was refused, or its
   account was disconnected. A stop ends and a budget starts again, so a denial
   is not the answer for ever. A person's rejection, an expired approval and a
   cancellation by the requester or an operator stay the answer to that act.

   Two kinds of call belong to the try (episode) that makes them, so a second
   try of the work gets its own: a read, which the adapter declares as writing
   nothing and freely repeatable, and an internal write declared `PerEpisode`,
   a try's own statement such as its report. The composing Control Plane bounds
   the latter itself, and the gateway does not start with the mark on a write
   that reaches a provider.

   A successor whose signed grant names an earlier try's read gets that one.

   Every other act is done once for the work. Another try that asks for it word
   for word is refused with `not_found`. When the same principal asks under the
   same organization version, the refusal carries `IDEMPOTENCY_CONFLICT` and
   says that an earlier try asked for the act and how it stands: done, failed,
   unknown, waiting for a person, refused, expired or cancelled. The attempt and
   its result come only with a signed continuation or reassignment that names
   them.

   The same act in other words has another identity, so the gateway cannot know
   it as a repeat. It compares kind and target instead, for writes outside the
   Control Plane (schema version 33 finds them by the work item). A session's own
   `Propose`, under a key it chose, is compared in the same way:

   - Beside an act that another try of the work has done, that a person refused
     or has to decide, or that was cancelled, the new one is escalated to a
     person. The reason is `APPROVAL_REQUIRED`, as for any other escalation:
     whoever shows it to the owner should show the work's earlier act of that
     kind beside it.
   - Beside an act that is on its way, or whose outcome nobody knows, the new one
     is refused with `failed_precondition` and `IDEMPOTENCY_CONFLICT`. The one
     exception is an act that is approved and not sent yet: the successor whose
     signed grant names it gets a person's decision too.
   - An act that was denied, expired or certainly did not happen does not count.

   The gateway does not compare acts within one try, and it leaves the Control
   Plane's internal writes to the Control Plane.
2. The attempt is inserted with `ON CONFLICT (tenant_id, idempotency_key) DO
   NOTHING`. The request digest covers every request field but the key, the
   token's principal and its workspace. The same key and digest return the
   stored attempt; another digest is `already_exists` with
   `IDEMPOTENCY_CONFLICT`.
3. For `github.pull_request.create_draft`, `branch_attempt_id` must name a
   branch attempt of the same tenant and target in `OBSERVED(SUCCEEDED)` or
   `RECONCILED(SUCCEEDED)`, with the same head and base, and a read-back
   commit equal to `head_sha`; otherwise
   `failed_precondition` with `PRECONDITION_FAILED`, and no attempt. The
   branch attempt must be in the caller's workspace; a missing one, another
   workspace's, another type or an unobserved one get the same refusal text,
   and the detail goes to the server log.
4. The mandate is resolved from `sub` and the effect type (the selector, when
   set, must be held by `sub`). Then the tenant row, every principal of the
   chain (the requester, and each holder and delegator), the mandates root to
   leaf, the effect-type row and the limits are locked `FOR SHARE`; stops are
   read after the locks; counters are locked `FOR UPDATE` in
   `(limit_id, bucket_start)` order.
5. `Decide` (`core/pkg/gateway/admission/decide.go`) is pure. It denies, in
   order, on a stop, an inactive principal, a missing or revoked mandate, a
   link wider than its parent (`DELEGATION_SCOPE_VIOLATION`), a validity
   window, an effect type or target outside a link, a per-call limit, a
   link's condition (`MISSING_REQUIREMENT`, or `PRG_EVALUATION_ERROR` when it
   cannot be evaluated), a missing effect-type row, and a counter. It
   escalates on a high or irreversible risk class (the effect-type row's,
   raised by any link's `risk_classes`), on a link whose `approval_required`
   names the effect type (how the skeleton's medium draft pull request
   escalates), or on an amount at an approval threshold.
6. Before an ALLOW or ESCALATE is stored, the effect's adapter reads the
   provider. The transaction is abandoned, `Prepare` runs outside any
   transaction with the tenant, workspace and requester and no claim, and the
   transaction runs again. A refusal is `failed_precondition`
   (`permission_denied` for `INSUFFICIENT_PRIVILEGE`) and creates no attempt,
   so no approver is asked about an effect that cannot happen. A denial, a key
   that already names an attempt and a model call are not prepared.
7. ALLOW writes a conditional hold on each counter, the exposure and its
   posting, and a permit that records every locked row's version; DENY and
   ESCALATE set the state. ESCALATED carries `approval_expires_at`, the
   request's value or the approval window, whichever is sooner, truncated to
   the second, and approval digest v1 over the stored attempt.

**GetAttempt** and **GetAttemptContent** read in the token's tenant and
workspace; anything else is `not_found`.

**Approve** and **Reject** take a `helm.gateway.decide` token whose
`authorization_details` holds exactly one `helm_effect_decision` entry for
this attempt and action; anything else is `permission_denied`. The token is
single-use: its `jti` is recorded in `authority_token_replay`, keyed by
tenant, issuer and `jti`, in the decision's own transaction, and a second use
is refused. A token whose `exp` plus 30 s has passed by the database clock
is refused too, and rows are purged only after that point, so clock skew
between the gateway and the database never lets a purge make a token
replayable. Process
memory is never the replay store. A refused call rolls the record back, so
only an accepted operation uses up its token. In the transaction the attempt
is locked `FOR UPDATE`; an attempt no longer `ESCALATED` returns unchanged
with `existing` true. The preconditions, each an error that leaves the
attempt `ESCALATED`:

- the approver is not the requester (`APPROVER_NOT_DISTINCT`), and is an
  active human principal of the tenant in the gateway's own rows
  (`INSUFFICIENT_PRIVILEGE`), read under the lock, so a person who was disabled
  while the request waited decides nothing;
- `approval_digest` equals the attempt's (`failed_precondition`);
- the escalation has not expired by the database's clock when the last lock is
  granted (`failed_precondition`, `APPROVAL_TIMEOUT`);
- Approve only: a high, irreversible or `helm.authority.*` effect needs
  step-up: a valid `step_up_proof` (see "Step-up proof"), and without one the
  approval fails closed (`STEP_UP_REQUIRED`). The risk is the one
  re-admission computes, so a class raised since the escalation counts. A
  medium effect that a
  mandate escalates through `approval_required`, such as the skeleton's draft
  pull request, is approved without it, unless
  `HELM_GATEWAY_OWNER_ASSERTION_REQUIRED` is on: then every approval needs the
  approver's own passkey (`OWNER_ASSERTION_REQUIRED`).

Approve then records the approval and re-runs admission on the stored
request, re-reading stops, the mandate chain and counters: the attempt
becomes `ADMITTED` with a hold and a permit, or `DENIED`. Reject records the
rejection and the attempt becomes `REJECTED` (`APPROVAL_REJECTED`). There is
one decision per attempt.

**Cancel** takes the requester's `helm.gateway.propose` token, or an active
human operator's single-use `helm.gateway.stop` token.

- `ESCALATED` becomes `CANCELLED`.
- `ADMITTED` becomes `CANCELLED`, with the permit voided (`voided_at`) and
  every held exposure released in the same transaction.
- `DENIED`, `REJECTED`, `EXPIRED` and `CANCELLED` return unchanged.
- `DISPATCHING` and later are `failed_precondition`.

A request message is capped at 128 KiB after decompression, and a request
body at 132 KiB as sent, before authentication or any handler runs. Propose
has a larger cap, because it carries an authority plan (at most
524288 bytes, which a JSON client sends base64-encoded): 764588 bytes of message
and 768684 bytes of body. Recovery RPCs have separate caps of 540672 bytes of
message and 544768 bytes of body, accommodating at most 4096 covered version
IDs, each at most 128 ASCII bytes. Other RPC limits remain unchanged.

Errors carry one `helm.errors.v1.ErrorDetail`. `invalid_argument` carries
`SCHEMA_VIOLATION`; `permission_denied` for a scope, an actor or a human's
direct Propose carries `INSUFFICIENT_PRIVILEGE`, and for a tenant with no
authority rows `TENANT_ISOLATION`; `unauthenticated` and `not_found` carry no
code; a gateway failure is `unavailable` with `retryable` set.

### Slice 2 decisions and open points

- **`ListAttempts` is served.** The proto carries the RPC and its messages (see
  "ListAttempts"); `helm-gateway` answers it under a `helm.gateway.read` token.
- **The approval window is gateway configuration.** The proto clamps
  `approval_expires_at` to "the mandate's approval window", but mandates have
  no such term yet; `HELM_GATEWAY_APPROVAL_WINDOW` stands in for it.
- **A plan and a mandate may raise a risk class.** `EffectAttempt.risk_class` is
  the highest of the class that the adapter declares, the effect-type row's and
  the chain's `risk_classes`. The declared class is the floor for every effect:
  a plan that lists an effect lower does not lower it. It is never taken from
  the request.
- **The draft pull request's branch attempt** is accepted in
  `OBSERVED(SUCCEEDED)` or `RECONCILED(SUCCEEDED)`. Slice 3's Observe writes
  those observations.
- **Conditions are compiled at activation** (`authorityrows` refuses one that
  does not compile) and once per condition text per gateway process, never per
  request.
- **A condition that reads an absent field denies.** A mandate covering
  several effect types must guard fields only some of them carry, for example
  `input.effect_type == "github.repository.get" ||
  input.args.head.startsWith("helm/")`, or the read is denied with
  `PRG_EVALUATION_ERROR`.
- **`github.repository.get`** (HELM-753, PR #1058) is validated like the other
  two skeleton types: its closed schema, a 4 KiB cap and a git branch name.

## Dispatch and Observe (slice 3)

`Dispatch` and `Observe` take a `helm.gateway.execute` token. The token's
principal must be an active `agent` or `service` principal of the tenant, per
the gateway's own principal rows; a human is `permission_denied`
(`INSUFFICIENT_PRIVILEGE`). Attempts are read in the token's tenant and
workspace, as for every other RPC.

Only the workload the attempt was proposed through may dispatch or observe
it (coordinator decision, 2026-09-27). That is its requester actor
(`requester_actor_id`, the `act.sub` that carried the Propose, such as the
Control Plane runner), or its requester principal when that principal is
itself the workload. Any other workload in the workspace is
`permission_denied` (`INSUFFICIENT_PRIVILEGE`), and the attempt is unchanged.
The claim records the dispatcher in the permit row
(`claimed_by_principal_id`, `claimed_by_actor_id`). `EffectAttempt` has no
field for it.

**The dispatch claim** (ADR-0001 §1, TA §4.1 item 3) is one transaction,
committed before any provider I/O:

1. The attempt is locked. Only `ADMITTED` is claimed. `CANCELLED`,
   `DISPATCHING` and every later state return unchanged with `existing` true.
   `PROPOSED`, `DENIED`, `ESCALATED`, `APPROVED`, `REJECTED` and `EXPIRED`
   are `failed_precondition`, and so is an effect type no adapter of this
   gateway performs.
2. The attempt's unused permit is locked. No unused permit (consumed or
   voided) is `failed_precondition`: a permit is consumed once.
3. The authority rows are locked `FOR SHARE` again in the global order, the
   approver's among them, and the stops and the clock are read after the locks.
4. `claimRefusal`, a pure function, decides in this order: an active stop, also
   of the person who approved (`EMERGENCY_STOP_FENCED`); an approval without a
   passkey while `HELM_GATEWAY_OWNER_ASSERTION_REQUIRED` is on
   (`OWNER_ASSERTION_REQUIRED`); an approver who is no active human any more
   (`PRINCIPAL_INACTIVE`); a requester or a work item that has read a classified result which may not go
   to this target (`INFORMATION_FLOW_DENIED`); an expired permit
   (`PERMIT_EXPIRED`); a changed policy or any difference between the permit's `authority_versions` and the rows just
   locked (`AUTHORITY_CHANGED`, ADR-0001 §5.4, even for an unrelated
   widening); a chain link outside its validity window
   (`MANDATE_OUTSIDE_VALIDITY`, because a window ends without a version
   change).
5. A refusal voids the permit (`void_reason_code`), releases every held
   exposure, and moves the attempt to `CANCELLED` with the reason. This is a
   successful response, not an error.
6. Otherwise the permit is consumed (`consumed_at`, `claim_id`) and the
   attempt becomes `DISPATCHING`, with its fence `dispatch_deadline` set to
   the claim time plus `HELM_GATEWAY_DISPATCH_TIMEOUT` (default 2m) plus one
   minute.

**The adapter call** runs after the commit, bounded by the dispatch timeout
and detached from the caller's request, so a client that hangs up does not
interrupt it. The adapter gets its credential from the connection custody for
each call. Its answer is recorded only if the attempt is still `DISPATCHING`
under the same `claim_id`:

| Adapter status | Attempt | Reservation |
|---|---|---|
| `SENT` | `DISPATCHED`, then read back at once: `OBSERVED` with the outcome, or `UNKNOWN` if inconclusive | settled with the outcome |
| `NOT_SENT` | `OBSERVED(FAILED)` with the adapter's `reason_code` (for example `PRECONDITION_FAILED`, `PROVIDER_CREDENTIAL_REJECTED`) and a `gateway.dispatch` observation | released |
| `INDEFINITE` (lost answer, 5xx, 422 to the write) | `UNKNOWN` with the adapter's reason. It is not read back at once, because the provider may still be applying the write | held |

An already existing ref or open pull request is `SENT` without a write. The
adapter never overwrites it, and the read-back decides: `SUCCEEDED` if it is
this effect, `FAILED` with `READBACK_MISMATCH` if not.

**Observe** reads back through the adapter and never dispatches.

- `DISPATCHED` becomes `OBSERVED`; `UNKNOWN` becomes `RECONCILED`.
- An inconclusive read-back leaves `UNKNOWN` (or makes a `DISPATCHED` attempt
  `UNKNOWN`) and records no observation.
- A `FAILED` that rests only on the object's absence (no ref, no pull
  request; the adapter sets `ObserveResult.Absent`) is inconclusive until the
  attempt's `dispatch_deadline` has passed, and so is one whose read began
  before that and ended after it. A write still in flight can make
  the object appear. The attempt stays `DISPATCHED` or `UNKNOWN`, with its
  reservation held. Only an object that contradicts the effect fails it
  early.
- A `DISPATCHING` attempt inside its fence may still be in flight and returns
  unchanged. Past its fence, which means the gateway died between the claim
  and recording the answer, it becomes `UNKNOWN` and is read back. It is never
  sent again. Worker death is not proof of failure (TA §4.3).
- Every other state returns unchanged with `existing` true and no provider
  I/O.

An established read-back records one observation row with the adapter's
`source`, `trust_class`, `evidence_digest` and `observed_at`. The typed result
must be exactly the member the effect type defines, or none for a type that
defines none. Any other shape breaks the contract and counts as inconclusive.
`result_ref` is `sha256:<hex>` over the result's RFC 8785 (JCS) form
(`core/pkg/canonicalize`). The row keeps the result as JSONB, which may
reorder keys, so anyone can recompute the reference from the stored or
returned JSON. `GetAttempt` returns it as `latest_observation.result`, converted from
the adapter's plain Go mirrors to the generated messages in the server.

**Settlement (ADR-0003, count units).** The observed outcome settles the held
exposure in the observing transaction. `SUCCEEDED` moves it to `confirmed`:
the counter moves the amount from `reserved` to `used`, with a reversing held
posting and a confirmed posting. A `FAILED` read-back is settled in one of
two ways:

- When an object contradicts the effect (`READBACK_MISMATCH` without
  `Absent`), the reservation is consumed the same way, because a write of
  ours may have made that object.
- When the object is absent after the fence, the reservation is released,
  because the effect did not happen. `UNKNOWN` and a
`DISPATCHING` attempt keep their hold. The attempt stays `OBSERVED` or
`RECONCILED`: this slice does not write the `SETTLED` state (see the open
points below).

**Connection custody (R8).** `core/pkg/gateway/custody` holds every provider
credential, routed by effect family; adapters get only a token for one call.
The accounts owners connect are described in
[Connected accounts](gateway-connections.md). For GitHub it mints App
installation tokens from these files, mounted into the gateway Pod only:

| Variable | Chart path | Content |
|---|---|---|
| `HELM_GATEWAY_GITHUB_APP_ID_FILE` | `/var/run/secrets/helm-gateway-github/app-id` | the numeric App ID |
| `HELM_GATEWAY_GITHUB_APP_PRIVATE_KEY_FILE` | `/var/run/secrets/helm-gateway-github/private-key.pem` | the App's RSA key, PKCS#1 or PKCS#8 PEM |
| `HELM_GATEWAY_GITHUB_API_URL` | — | optional; default `https://api.github.com`. Plain http only on loopback |

The two files are set together or not at all; `serve` refuses one alone, and it
refuses the installations file of earlier releases. Without the App, every
GitHub dispatch is `NOT_SENT` (`PROVIDER_CREDENTIAL_REJECTED`).

For each call, the custody takes the repository from the effect's target and
looks up the installation the caller's workspace connected for its owner. It
signs an RS256 App JWT (`iss` is the App ID, 9 minutes of lifetime) and posts
`/app/installations/{id}/access_tokens` with `repositories: [name]` and the
least `permissions` the effect type needs:

| Effect type | Permissions |
|---|---|
| `github.repository.get` | `contents: read`, `metadata: read` |
| `github.branch.create_from_changes` | `contents: write`, `metadata: read` |
| `github.git.push` | `contents: write`, `metadata: read` |
| `github.pull_request.create_draft` | `pull_requests: write`, `contents: read`, `metadata: read` |
| `github.pull_request.create` | `pull_requests: write`, `contents: read`, `metadata: read` |
| `github.pull_request.merge` | `contents: write`, `metadata: read` |

A token therefore reaches one repository with one operation's permissions.
Tokens are cached per (installation, repository, effect type) until 5 minutes
before GitHub's expiry. Each key mints under its own lock, so a slow mint
never blocks another key, and a waiter gives up when its context ends. Tokens
are never logged.

The mandate's `helm/` branch prefix is still the mandate's CEL condition, and
the adapter re-checks the default branch at `Dispatch`.

### Slice 3 decisions and open points

- **`Observe` on `DISPATCHING`.** The proto lists `DISPATCHED` and `UNKNOWN`
  as `Observe`'s inputs. Slice 3 adds `DISPATCHING` past its fence, which is
  the rev 3.4 §4.3 edge `DISPATCHING → UNKNOWN`. Without it, nothing could
  reconcile a gateway that died between the claim and the answer.
- **`SETTLED` is not written.** For count units, the observed outcome is the
  usage confirmation, so the exposure settles in the observing transaction,
  and the state stays `OBSERVED` or `RECONCILED`. The draft pull request's
  precondition needs those states. Whether effect attempts move on to
  `SETTLED` is left to settlement's owner (HELM-752), together with model
  calls.
- **`ESCALATED_TO_HUMAN`** and the polling of `UNKNOWN` are slice 3b's
  River jobs (below). A workload may still call `Observe` at any time.
- **The `Observe` scope** is `helm.gateway.execute`, as the proto says. The
  read scope does not reach it.

## Stop, Lift and jobs (slice 3b)

**Stop.** `Stop` takes a single-use `helm.gateway.stop` token from an active
human operator of the tenant. In one transaction it bumps the version of the
scope's control row (the tenant, a principal, a mandate or an effect type;
`mandates.BumpControlRow`, the same code the authority-row store uses) and
writes the stop row with its issuer.

- **Idempotency.** It is idempotent on `(tenant, idempotency_key)`, with a
  request digest over the principal, scope, reason and expiry (schema v4).
  The same key and request return the stored stop with `existing` true
  without using up the token, so a retry after a lost answer is safe.
  Another request under the key is `already_exists`
  (`IDEMPOTENCY_CONFLICT`).
- **Validation.** A tenant stop names no `scope_key`, because it is always
  the token's tenant. A scope the tenant does not have is `not_found`. A
  revoked mandate is `failed_precondition` (`PRECONDITION_FAILED`): a plan may
  have replaced it, and a stop on the old one would stop nothing. Stop the new
  mandate, or its holder.
- **Effect.** Admissions after the commit are `DENIED` and admitted attempts
  are `CANCELLED` at their dispatch claim, both `EMERGENCY_STOP_FENCED`. The
  gateway reads the stops once more when it gives the credential out, and with
  them whether the session that dispatches has ended. The GitHub, sandbox and page
  adapters ask for the credential again before each request that changes
  something. An act that was claimed and has not left ends as
  `NOT_SENT` with that reason, or with `EMERGENCY_STOP_UNVERIFIED` when the
  stops cannot be read. A request already on its way to the provider is not
  recalled: it is read back and recorded as usual. What the earlier requests of
  an act changed stays, such as the objects of a branch whose ref was not
  written. A plan, a reassignment or a lift reads the stops in the transaction
  that applies it. Other acts are asked less often:
  - a sandbox on the local Docker backend and a TON act without a wallet: at the
    claim only;
  - a model call: once more after its claim, before the provider's key is read. A
    call that is held back ends as `OBSERVED(FAILED)` with the same reasons, and
    its hold is released. A stop that comes after that second look does not hold
    the call back, and an answer that is already running continues. Each act that
    the model then asks for is checked against the stop like any other;
  - a TON act with a wallet: once more before the tool starts, which may run for
    two minutes before it sends.
- **Who a principal stop covers** (H1 of the slice 3b review):
  - the requester;
  - the workload that carries its call (the Propose token's `act.sub`, locked
    and versioned with the requester);
  - the principal that dispatches and its `act.sub`;
  - the approver and the workload carrying the decision: `Approve` is
    `permission_denied` (`EMERGENCY_STOP_FENCED`), and the attempt stays
    `ESCALATED` for another approver;
  - the approver of an act that is admitted and not sent, and the workload that
    carried the approval: the claim cancels it, and a provisioning plan or a
    reassignment that was claimed before the stop is not applied after it. An
    approver who was disabled ends it in the same places.

  A lift is the exception, see below.
- **Concurrent Stops under one key** make one stop. The request that loses
  the race, or its token's, answers with the winner's stop.
- **Order under load.** Every writing transaction of the gateway's admission
  first takes a place in the tenant's queue, a PostgreSQL advisory lock, and
  only then a row or another advisory lock (`mandates.SharePlace`,
  `mandates.TakePlace`). Acts share their place. What ends or narrows them has
  its place alone: a stop, the end of a session, a recovery fence and its
  checkpoint, a plan of `helm.authority.narrow.v1` and the revocation of
  reassigned work. Each waits for the transactions already under way and no
  longer; later acts wait behind it and then see it. A provisioning plan, a new
  assignment of work, the connecting of an account and a lift share a place too,
  and refuse once a stop that covers them has answered. A repeated stop, a caller
  who may not stop and a used token are answered before the queue.
- **A stop of one mandate while a plan replaces it.** The stop has its turn after
  the plan. If the plan revoked that mandate, the stop is refused
  (`PRECONDITION_FAILED`): stop the new mandate, or its holder. A stop of the
  tenant or of a principal does not depend on this.
- **How long.** No transaction in the queue holds a provider call. The gateway
  ends it after two minutes, and PostgreSQL ends one in the queue whose client
  has been silent for two minutes. One whose caller gives up leaves the queue at
  once.
- **Connections.** One gateway process opens at most 44: 6 for stops and
  fences, 2 for the calls that renew or end a connected account
  ([Connected accounts](gateway-connections.md#using)) and 36 for everything
  else. One tenant holds at most 16 of the 36 and one of the 6, so the others
  are served while the transactions of one or two tenants wait. A third waiting
  tenant can take the rest. The transaction that applies a plan or a
  reassignment is not counted in the 16.
- **Not in the queue** are the registration of principals and the activation of
  a policy generation. Under load they still wait for the rows they change.
  While instances of an older version run beside new ones, a stop waits for the
  older ones as it did before.
- **The Console's emergency stop (HELM-799)** is a tenant `Stop`.
- **No stop covers the whole gateway.** A stop belongs to one tenant. To halt
  every tenant at once, an operator stops the gateway's processes; what was
  admitted waits for its permit to end.

**Lift.** `Lift` proposes a `helm.authority.lift` attempt with the target
`stop:<stop_id>`. The caller names one stop, and the gateway writes the
arguments from its ledger, so the approver signs what is really stopped: the
stop's scope and every stop that is active on it, sorted.

```json
{"schema":"helm.authority.lift.v2","scope_kind":"principal","scope_key":"org:1f2e","stop_ids":["<stop_id>"]}
```

- **Who asks.** An operator, with a single-use `helm.gateway.stop` token bound
  to the stop (`helm_stop_lift`) and a mandate for the effect type. Or a
  registered service of the tenant, with `helm.gateway.propose` and no
  `mandate_id`, as it asks for an authority plan. The Control Plane asks this way
  for the owner, so one person can stop an organization and start it again. A
  service may ask for any stop of the tenant, except one that holds only
  organizations of other workspaces (`not_found`): asking decides nothing. A stop
  holds an organization when it names the organization, somebody in its applied
  plan, or a mandate that one of these holds or that stands below one.
- **Approval.** Every `helm.authority.*` effect escalates, whatever its risk
  row says, and needs a distinct human approver. A lift takes only that
  person's own passkey assertion, at the approval and again at the claim, also
  where `HELM_GATEWAY_OWNER_ASSERTION_REQUIRED` is off: whoever holds the Control
  Plane's issuer key could mint every other proof (`OWNER_ASSERTION_REQUIRED`).
  Any person whom an approved plan or the genesis gave a passkey in this tenant
  may approve it. For the same reason only a passkey approves a plan that gives
  somebody one, once a person of the tenant has one. The claim asks again, and so
  does the transaction that applies the plan, so an approval without a passkey
  from before that enrols nobody. The first
  passkey of a tenant that began without one is approved like any other plan, so
  until then the tenant is as safe as the issuer's key.
- **Whose organization.** The gateway knows no owner of a single organization:
  where a tenant holds several, a person with a passkey may start any of them
  again.
- **All at once.** Whoever asks for the end of one stop asks for the end of every
  stop on its scope, and one approval ends them all.
- **How many.** One lift names at most 1000 stops, the one that was asked for
  among them. A scope with more, which only an attack makes, takes one approval
  for each full list, and stays stopped until the last.
- **Stops.** Only a stop on the whole tenant blocks a lift, at admission, at
  the claim and when it is applied (`EMERGENCY_STOP_FENCED`), and nothing
  blocks the lift of that one. End it first. A stop on the asker, on the
  workload that carries the decision or on the effect type does not count, or
  two stops could keep each other up. A stopped person approves nothing, a lift
  of their own stop included, and what they approved before is not applied
  after the stop. If that is the only person with a passkey, only somebody with
  access to the database ends the stop.
- **Dispatch.** The gateway's own adapter ends the stops in `stop_ids` that are
  still active, in one transaction. When another one was pressed since, or none of
  them is active any more, it ends none (`PRECONDITION_FAILED`): ask again.
  `SUCCEEDED` means that every stop in the attempt's `stop_ids` has ended. Calls
  that the stop cancelled stay cancelled.
- **Only through Lift.** A `Propose` of `helm.authority.lift` is
  `invalid_argument` (`SCHEMA_VIOLATION`).
- **No limits.** Authority changes spend no resource, so no limit counts a
  `helm.authority.*` effect. `LiftRequest` carries no quote.
- **Idempotency.** A replayed key returns the stored attempt without using
  up the token.

**Sum limits fail closed** (L5 of the slice 2 review; the prerequisite for
HELM-797). Admission refuses a quote that carries no amount for a unit that
a `sum` limit counts: `invalid_argument` (`SCHEMA_VIOLATION`), and no attempt
is created. It does not read the missing unit as zero. A zero amount is
allowed. Distinct-value limits already worked this way. A distinct value keeps
its place in the limit when its call is cancelled or fails: it stays recorded as
seen, so later calls with it add nothing.

A limit with a window counts a call in the window it was admitted in. A permit
can be used until it ends (`HELM_GATEWAY_PERMIT_TTL`, 10 minutes), so around the
end of a window up to twice the limit's value can be sent within a short time:
what was admitted before the end, and what the new window allows.

This applies to reads too: a `github.repository.get` under a mandate with a
summed unit quotes that unit at 0. Limits belong to the mandate, not to an
effect type, so the quote names every unit the mandate's limits sum. The
Control Plane sends the tenant's unit set. An explicit 0 costs nothing, and
the gateway never has to guess that a unit was meant to be free.
`helm.authority.*` effects are the one exception above, because no limit
counts them.

**Jobs (TA §6.1-§6.3).** `core/pkg/gateway/jobs` runs River v0.44.1, the
newest release on Go 1.25, in the gateway's own Postgres.

- **Driver.** It uses River's `database/sql` driver over the same `lib/pq`
  pool, so a job is inserted in the admission transaction itself
  (transactional enqueueing). That driver has no LISTEN, so jobs are worked
  in poll-only mode.
- **Where it runs.** `helm-gateway serve` runs the worker in-process. It is
  leader-elected, and replicas share the queue. `helm-gateway migrate`
  applies River's migrations after the gateway schema, and `/readyz` requires
  both to be current.
- **Expiry job.** The transaction that escalates an attempt enqueues
  `expire_escalation`, due at `approval_expires_at`. The job locks the
  attempt `FOR UPDATE`, as `Approve` does, and writes `EXPIRED`
  (`APPROVAL_TIMEOUT`) if the attempt is still `ESCALATED` past its window.
  Of an approval and the expiry, exactly one makes a transition. The
  transaction that admits an attempt, a model call included, enqueues the same
  job for the end of its permit. An attempt whose permit nobody used by then is
  `CANCELLED` (`PERMIT_EXPIRED`), which releases its reservation.
- **Reconcile job.** The dispatch claim's transaction enqueues `reconcile`,
  30 s out. The job runs `Observe`'s read-back without a caller:
  - inside a dispatch fence it snoozes to the fence, spending no attempt;
  - an unresolved read-back retries with backoff: 30 s, doubling, capped at
    30 min;
  - on the last of 12 attempts, an attempt still `UNKNOWN` becomes
    `ESCALATED_TO_HUMAN` with its reservation held;
  - it never dispatches.
- **Tenancy.** River's tables have no row security and hold only tenant,
  workspace and attempt IDs in job arguments. Each job binds its own
  transaction to the tenant it names. Row security on River's tables is
  follow-up L3.
- **Shutdown.** A graceful stop gives running jobs 15 s (River's soft stop)
  before their contexts are cancelled.
- **The last try.** On the last reconciliation try, the hand-off to
  `ESCALATED_TO_HUMAN` runs in its own transaction, whatever made the
  read-back fail (a missing adapter, lost content, a cancelled context).
- **Shared pool.** Every job kind shares one worker pool, so a flood of
  reconciliations can delay expiries. Follow-up L4.

The runtime role needs these grants on River's tables. The chart's
`002_grants.sql` extension point (#1065) must list them; the job proofs'
fixture grants exactly these:

| Table | Privileges |
|---|---|
| `river_job`, `river_leader`, `river_queue`, `river_notification` | `SELECT, INSERT, UPDATE, DELETE` |
| `river_migration` | `SELECT` |
| sequences `river_*` (the `bigserial` ids) | `USAGE` |

### Slice 3b decisions and open points

- **Every `helm.authority.*` type is a widening, except the one that says it
  narrows.** Admission escalates every `helm.authority.*` effect, whatever its
  risk row or the mandate's `approval_required`, and `Approve` requires step-up
  for it. A narrowing type must be listed as one explicitly: contract 5 lists
  `helm.authority.narrow.v1`, which is `ADMITTED` without approval (see
  [Gateway authority provisioning](gateway-provisioning-api.md)). The
  conformance table's GW-020 asserts the rule for the widening types.
- **Lift is bound to the stop.** The proto binds a lift token to the stop,
  not to the attempt. The lift attempt is approved with a decide token bound
  to it, like any other attempt.
- **A last try whose own hand-off transaction fails** (the database is
  unreachable) is discarded by River. The attempt stays `UNKNOWN`, with its
  hold, for `Observe`.

## ListAttempts

`ListAttempts` (token scope `helm.gateway.read`) lists the attempts of the
token's tenant and workspace, ordered by (`updated_at`, `attempt_id`), oldest
change first. It exists because SDK agents propose directly, so the Console
must find `ESCALATED` attempts the Control Plane never created, and because
the Control Plane syncs its projection incrementally.

- **Filters**, all optional, all narrowing: `states` (any of), `commitment_id`
  or `case_id`, `requester_principal_id`, `effect_type`, `episode_id` (the
  episode an attempt was proposed in; see "Episode attempts"), and
  `updated_after` (exclusive). A filter cannot reach another tenant's or
  workspace's attempts.
- **Paging.** `page_size` is 1 to 200 (0 means 50); a response with a
  `next_page_token` has more, and the same request with that token continues
  after the last attempt returned. A token belongs to one set of filters; one
  from another set, or a malformed one, is `invalid_argument`.
- **Cursor.** `updated_at` is the database time at which the transaction that
  last changed the attempt began. Transactions commit out of that order, so an
  attempt can first appear with an `updated_at` earlier than one already
  listed, and the last `updated_at` a reader saw is not a safe place to resume.
  The first page captures `settled_before`: a time later than the longest a gateway
  transaction may run (every one is bounded), before the moment the page was
  read. Its continuation tokens preserve that same watermark on every later
  page, even when traversal spans the safety margin. An attempt whose
  `updated_at` is before `settled_before` is final in
  the listing: none appears later with an earlier position. A reader that has
  read to the end asks again with `updated_after` set to the `settled_before`
  of its last page, never misses a change, and sees the changes after that
  instant again, so it applies an attempt idempotently. An attempt that changes
  again is listed again at its new position.
- **Content.** Each entry is the attempt `GetAttempt` returns. The arguments
  stay behind `GetAttemptContent`.
- **Status.** Served: `helm-gateway` answers `ListAttempts` under a
  `helm.gateway.read` token.

## Episode attempts

A worker runs in one bounded episode (HELM-752 K7), and its token carries the
episode as a `helm_episode` claim: `episode_id`, `work_item_id` and
`organization_version_id`. An attempt proposed with such a token records them:

- **`EffectAttempt.episode`** (`EpisodeRef`: `episode_id`, `work_item_id`,
  `organization_version_id`) is set for an attempt proposed with an episode
  token and unset for every other attempt. The gateway copies it from the
  verified claim alone. No request message carries an episode, except two: the list
  filter, which says which attempts to list, and `EndEpisode`, which says whose
  authority ends. Neither sets what an attempt records.
- **`work_item_id` is the attempt's `case_id`.** For a token with an episode
  claim the work reference is the claim's work item: a request that names a
  commitment, or a different case, is refused, and a request that names none
  takes the claim's.
- **`ListAttemptsRequest.episode_id`** keeps the attempts of one episode. Like
  every filter it only narrows.
- **Read isolation.** A token with the Control Plane's service principal and
  `helm.gateway.read` reads every attempt of its own tenant and workspace. A
  token that carries an episode claim reads only the attempts of its own
  episode that its own principal proposed, through `GetAttempt`,
  `GetAttemptContent`, `ListAttempts` and the stored response of a model call:
  any other attempt of the same tenant, another episode's, another seat's under
  the same episode id and the Control Plane's, is `not_found` for it, the same
  answer as an attempt that does not exist. `Dispatch`, `Observe` and `Cancel`
  find only those attempts too. An installed work reassignment grant permits
  only the exact retained status/result reads described below; it does not
  expand ordinary content or list reads.
- **The end of a session.** `EndEpisode` closes an episode for good, so its
  token stops working before it expires. Once it has answered, a token of that
  episode admits, dispatches and cancels nothing (`permission_denied`), from any
  client. It can still read its own attempts and stored answers. A call already
  sent runs to its end. What the session asked for and was not given yet stays
  with the approver, and the Control Plane dispatches it. The Control Plane
  calls `EndEpisode` when it tears the session down, with a
  `helm.gateway.execute` token of its own workload (`HELM_CP_IDENTITY_ACTOR`),
  the kind it dispatches with. No other service of the tenant ends a session. It
  may repeat the call, and it may end an episode that this gateway has not seen.
  Until it calls, the token works as long as it is valid. A gateway of an
  earlier version does not know of the end, so the rule holds once every process
  runs this one (schema version 32).
- **Request digest.** Ordinary Propose binds the verified episode and principal
  in its idempotency digest. Work-effect proposals use the canonical work item,
  effect type, target and argument intent as their stable key across episodes;
  access to an older attempt still needs the live reassignment grant below.
- **Certain failure.** The same work asked again returns its attempt, whether
  that attempt is open, unknown, done or refused by a person. Only after an
  attempt certainly failed (`NOT_SENT`, or absent at the read-back after the
  dispatch fence) or was refused by the gateway itself is it a new attempt,
  under the key `work:{digest}:{n}` where `n` counts such attempts, with full
  admission again. A retained read skips them. A `Propose` with a caller's own key is
  unchanged: that key keeps naming its attempt.
- **Status.** Served: `helm-gateway` records the episode (schema version 8:
  `episode_id` and `organization_version_id` on the attempt row, with the work
  item as `case_id`), holds episode tokens to it, and honors the `episode_id`
  filter. The worker's MCP endpoint ([gateway-mcp.md](gateway-mcp.md)) and the
  model endpoints both propose under it.

## Kernel retained work reassignment

The Kernel accepts `helm.authority.work_reassignment.grant.v1` as a closed
`helm.work-reassignment.v1` manifest through the ordinary effect admission
path. A registered service principal proposes it. A distinct human approves
its exact bytes with WebAuthn step-up. At dispatch, the Kernel checks the
current organization plan and revision, active principals and Stops, the
expected work generation, and complete native `work:` attempt membership under
a work-item lock. The new recipient has the same worker or executor listener
profile as every listed source. A zero-member manifest installs no retained
read membership; it still requires a complete native drain that finds zero.

The grant and its listed members live in tenant-isolated PostgreSQL rows.
A successor token's closed `helm_reassignment` claim names the grant ID,
generation, manifest digest, application digest and exact recipient. The
Kernel resolves that reference against its current row on every retained
status or replay read. Only a listed original attempt can be returned, and a
replay must have the same canonical effect intent. It creates no attempt,
permit, approval, hold, dispatch or observation. `GetAttempt` and the MCP
attempt tool can return the original attempt's current status and result;
`GetAttempt` also retains its original requester, episode, approval and permit
references. `GetAttemptContent`, list,
execute, observe and the original attempt's authority remain isolated.

The recipient's new effect intent follows normal current admission. The work
generation fences an old source from submitting or replaying work effects.
`helm.authority.work_reassignment.revoke.v1` narrows one current generation
without approval and makes even an unexpired successor token unusable. Plan
revision, principal status, grant expiry and live Stop are checked again at
retained read. An active service principal can call
`AuthorityAdminService.GetCurrentWorkReassignment` with its read scope and
exact organization/work item to read the native high-water generation, grant,
recipient and revocation attempt. The tenant and workspace come from its
token. The work row stays after revocation, so a later grant must CAS from
that generation. A no-grant response is only a point-in-time absence; CP
must separately settle or cancel any in-flight proposal before clearing a
prepared transition. The manifest's `reassignment_id` is the native grant ID
and CP's prepared reassignment ID; it is distinct from the grant and revoke
attempt IDs. A recovery grant after explicit revocation must include
`predecessor_reassignment_id` equal to that current revoked grant ID. The
Kernel refuses an omitted or different predecessor under the native work
generation lock. Control Plane preparation, durable assignment and token
issuance are separate producer obligations; this Kernel path alone does not
establish a completed cross-seat transition.

## Step-up proof

An approval of an effect that needs step-up (risk class high or irreversible,
and every `helm.authority.*` widening) carries the approver's own
`ApproveRequest.owner_assertion`, which the gateway verifies itself against the
passkey it holds for the approver (helm-tracker#334; see "Humans and passkeys"
in [gateway-provisioning-api.md](gateway-provisioning-api.md)), or
`ApproveRequest.step_up_proof`. The proof is the Control Plane issuer's
attestation that it verified the approver's WebAuthn assertion, whose challenge
is the approval digest: the gateway verifies the issuer's signature, as it does
for every token, and the binding below, so a compromised issuer can mint a
proof, as it can mint a decide token. With
`HELM_GATEWAY_OWNER_ASSERTION_REQUIRED` on, a proof no longer satisfies the
step-up of a `helm.authority.*` widening (a provision plan, a lift, a
reassignment grant), and of every high-risk or irreversible effect: only an owner
assertion does (`OWNER_ASSERTION_REQUIRED`), verified, and by a passkey that a
person stands behind. A verified owner assertion satisfies step-up
wherever a proof does, and a proof sent beside it is then not used.

The proof is a compact token verified like any other gateway token (one
audience, the issuer's keys, the configured actor, the certificate binding when
required), with these rules:

| Claim | Rule |
|---|---|
| `scope` | `helm.gateway.stepup`, and only that. |
| `sub`, `tenant_id` | the decide token's own: the same approver, the same tenant. |
| `authorization_details` | exactly one entry `{"type": "helm_step_up", "attempt_id": "<attempt_id>", "approval_digest": "<lower-case hex>", "method": "webauthn", "user_verified": true}`, naming the attempt approved and the digest the approver was shown, and stating that the issuer saw the authenticator's user-verification flag set. |
| `iat`, `exp` | fresh: `exp` is at most 300 seconds after `iat`, and the call is between them (within the usual clock skew). |
| `jti` | single-use: recorded in `authority_token_replay` in the approval's own transaction, like the decide token's. |

`Approve` without a proof for an effect that needs one, with an invalid one, or
with one bound to another attempt or digest, is `permission_denied`
(`STEP_UP_REQUIRED`), the attempt stays `ESCALATED`, and no token is used up.
The approval record keeps the proof exactly as received, with its `jti` and
method, so that it can be verified again against the issuer's keys. A `Reject`
needs no proof. Status: served. The server verifies the proof before the
approval's transaction and treats one that does not verify, or is longer than
8192 bytes, as none; admission uses its `jti` up in that transaction, after the
decide token's, when the effect needs step-up, keeps the proof on the approval
record, and ignores a proof for an effect that needs none.

## Signed decision receipts

Every decision admission writes through `recordDecision` is signed
(CTL-059, helm-tracker#276): `ADMITTED`, `DENIED` and `ESCALATED`, including
the re-admission of an approved escalation, for every effect type the gateway
admits (GitHub effects, authority plans, lifts, work effects through the MCP
tools, and the model gateway's admissions). The receipt commits in the
decision's own transaction; if it cannot be built, signed, verified or
appended, the decision rolls back with it. The outcome of every admitted
effect is signed the same way, in the transaction that records it (see
"Outcome receipts" below).

**Ledger fence.** The database refuses a decision or an outcome without its
receipt. Migration 15 adds a deferred constraint trigger on
`authority_effect_attempts`.
Whenever a row is inserted in, or changes state into, `ADMITTED`, `DENIED` or
`ESCALATED`, a receipt for exactly that (tenant, attempt, version) must exist
at commit (`decision_receipt_missing`, SQLSTATE 23514 otherwise). This
matters during `helm upgrade`. The migrate hook runs before the new Pods start,
while Pods of the previous binary still serve open connections, and those
Pods write decisions without receipts. After the migration, those decisions
fail at commit instead of entering the ledger unreceipted. Expect such
requests to fail until the old Pods are replaced.

Migration 16 lets `authority_receipts` hold the outcome states and adds the
outcome fence, a second deferred constraint trigger. An attempt row that
enters `OBSERVED`, `RECONCILED` or `SETTLED`, or is written again at a new
version in one of them, commits only with the receipt of that (tenant,
attempt, version, state) (`outcome_receipt_missing`, SQLSTATE 23514
otherwise). During an upgrade, an older gateway's outcome fails at commit. Its
attempt keeps its state (`DISPATCHING`, `DISPATCHED` or `UNKNOWN`) for the
reconciliation job its claim enqueued, and a model call keeps its hold. An
outcome whose receipt cannot be signed rolls back the same way. Migration 16
locks `authority_effect_attempts` before it alters `authority_receipts`: an
older gateway's decision writes its attempt row before its receipt, so the
other order could deadlock against it during the upgrade. It also pins both
fence functions' `search_path` to the schema that holds `authority_receipts`,
read from `pg_class` (with `pg_temp` last),
so a look-alike `authority_receipts` on a writer's search path, or a
temporary table, satisfies neither fence. The fence
checks that the receipt exists when the state or version changes. It does not
stop an in-place rewrite of the outcome columns at the same version, which the
runtime role's `UPDATE` grant allows; the signed receipt keeps what was
settled.

**Envelope.** A receipt is a `contracts.Receipt` signed with classical
Ed25519 under the `receipt.v5` preimage, the kernel's one receipt envelope.
receipt.v5 is an interim for the gateway: its own facts are signed only
through `output_hash`, the SHA-256 of a closed binding document. The gateway
is one of the producers Mindburn-Labs/helm-tracker#53 moves to the DSSE v6
envelope; receipt.v5 stays verify-only after that. No hybrid or post-quantum
signature is produced or claimed.

| Receipt field | Value |
|---|---|
| `receipt_id` | a fresh UUIDv7 |
| `decision_id` | `<attempt_id>:<version>`, the attempt row's version after the decision or outcome write |
| `effect_id` | the attempt id |
| `status` | the stored state: `ADMITTED`, `DENIED` or `ESCALATED`; for an outcome, `OBSERVED`, `RECONCILED` or `SETTLED` |
| `verdict` | `ALLOW`, `DENY` or `ESCALATE`; empty on an outcome |
| `reason_code` | the stored reason code |
| `args_hash` | lowercase hex of the attempt's argument digest: SHA-256 of the exact argument bytes it stored. This is not the hash of JCS-canonical arguments that `contracts.Receipt` describes for other producers. |
| `output_hash` | lowercase hex SHA-256 of the binding document's exact bytes |
| `policy_hash` | lowercase hex SHA-256 of the JCS bytes of `{"schema":"helm.gateway.authority-snapshot.v1","versions":[...]}`, the versions of the authority rows the decision locked; for an outcome, the versions its permit was issued under |
| `session_id` | the chain id, `helm-gateway:<byte length>:<tenant_id>:<byte length>:<workspace_id>` |
| `lamport_clock` | the receipt's sequence number in its chain, from 1 |
| `prev_hash` | the predecessor's `contracts.ReceiptChainHash`, empty at genesis |
| `timestamp` | database time of the decision or outcome transaction. It is outside the receipt.v5 preimage, but the next receipt's `prev_hash` hashes the whole envelope and so covers it. The same time is signed as the binding's `decided_at` (a decision) or `settled_at` (an outcome). Order is the signed sequence. |

The binding document, `helm.gateway.receipt-binding.v1`
([schema](../../protocols/json-schemas/gateway/receipt-binding.v1.schema.json)),
is closed and carries `binding_version`. It names the stored attempt row as
the decision's `UPDATE ... RETURNING` gave it back, not as the caller meant it:
tenant, workspace, attempt and version, the state moved from and to, effect
type, requester and actor, mandate, risk class, the request, target and
argument digests, the quote (amounts as decimal strings), the approval digest
and expiry, the approver of a re-admission and the workload that carried the
approval, the issuer and `jti` of a step-up proof the approval used up, the
permit issued, the locked authority versions with their `policy_hash`, the
episode, and the decision time. Its exact RFC 8785 bytes are stored beside the
receipt.

**Outcome receipts.** The outcome of every admitted effect is signed too, on
the same chain, in the transaction that records it. It is the external proof
that the commitment the effect served was closed, whether the effect
completed or failed. These are the outcome states and the writes that reach
them (`recordOutcome`):

| State | Outcome | Written by |
|---|---|---|
| `OBSERVED` | `SUCCEEDED` or `FAILED` | A read-back that establishes the outcome of a dispatched attempt: Dispatch's own read-back, Observe, the reconcile job and the MCP tools. An adapter's `NOT_SENT` answer (`FAILED`, observation source `gateway.dispatch`). A model call's confirmed, estimated or refused settlement, and its late usage re-settling an estimated call at a new version. |
| `RECONCILED` | `SUCCEEDED` or `FAILED` | The same writes, for an attempt that was `UNKNOWN`: an indefinite answer, a dispatch past its fence, or a cut model call. |
| `SETTLED` | the stored outcome | A model call whose provider reported its usage, after `OBSERVED` or `RECONCILED` in the same transaction. Both versions are receipted. |

These transitions are not receipted:

- `REJECTED` and `EXPIRED`: the escalation was never admitted.
- `CANCELLED`: a refused claim or a cancellation, so nothing was sent. The
  attempt says why in its `reason_code`, its reservation is released, and the
  receipt of its admission stays.
- `DISPATCHING`, `DISPATCHED` and `UNKNOWN`: no outcome is known yet.
- `ESCALATED_TO_HUMAN`: reconciliation gave up, and the reservation stays held.

A cut model call is the exception to "no outcome, no money moved": the call
becomes `UNKNOWN`, but its hold has already moved to `estimated`, so the
budget is spent as an estimate. That spend is receipted only when a provider
confirmation reconciles the call (`RECONCILED`, then `SETTLED`), and never if
none arrives.

There are no start or heartbeat receipts. `COMPENSATED` is in the schema, but
nothing writes it.

An outcome receipt differs from a decision receipt in four fields:

- `status` is the outcome state;
- `verdict` is empty;
- `policy_hash` hashes the authority versions the permit was issued under, so
  it equals the admitting decision receipt's;
- `timestamp` is the database time of the outcome transaction.

`args_hash` stays the exact-argument digest. `output_hash` is the SHA-256 of
the outcome's own closed document, `helm.gateway.outcome-binding.v1`
([schema](../../protocols/json-schemas/gateway/outcome-binding.v1.schema.json)),
stored as exact RFC 8785 bytes beside the receipt. Decision receipts keep
`helm.gateway.receipt-binding.v1` unchanged. The outcome document binds:

- the attempt core that ties it to the decision: tenant, workspace, attempt,
  version, the states it moved from and to, the effect type, the request,
  target and argument digests, the `permit_id` the effect was dispatched
  under and its authority versions with their `policy_hash`;
- the `outcome`, its `outcome_basis` and `reason_code`, and `settled_by`:
  `readback`, `not_sent` or `model_call`;
- the stored `observation` the outcome rests on: its id, source, trust class,
  outcome (always the receipt's), evidence digest (for a model call, the
  digest of the delivered response bytes), typed result kind and content
  address, and observation time. The source of a completed model call names
  the model that the provider's response says it came from, as in
  `gateway.model?model=<name>` or
  `gateway.model/openrouter/<slug>/<provider>?model=<name>`, in URL query
  encoding. It is the provider's own statement, which HELM signs but cannot
  check. Without `?model=` the response named no model, named one longer than
  256 bytes, or came before the gateway recorded it, or the price was confirmed
  later without the response;
- the settlement as the ledger holds it after the write: `reservation` (the
  exposure kind the held reservation moved to: `confirmed`, `released` or
  `estimated`), `readback_absent` (a read-back found the object absent after
  the fence), every exposure with its kind and amount, and for a model call
  its money row (`currency_code`, the currency its amounts are micro-units
  of; `held_micros`, `estimated_micros`, `confirmed_micros` and
  `billable_micros` as decimal strings) and `usage_digest`, the SHA-256 of
  the RFC 8785 form of the usage the row stores. Numbers in that form are
  IEEE 754 doubles in ECMAScript notation, so the usage a provider sent and
  its JSONB rendering (`1e-7` and `0.0000001`) have one digest. A late usage report that
  re-settles an estimated call therefore signs the new amounts and usage,
  not only a new version;
- `settled_at`.

The builder refuses a (from, to) pair no outcome write makes, an observation
that records another outcome, and settlement facts that do not fit how the
outcome was established.

**Chain.** One chain per (tenant, workspace), the read boundary of
`helm.gateway.read`. `authority_receipt_chains` holds each chain's head;
`authority_receipts` (migration 15, forced row security) holds the exact
envelope bytes, the binding bytes, the chain digest and the attempt version.
Appending locks the chain row `FOR UPDATE`. That is the last row lock the
transaction takes on a pre-existing row, after every authority, counter and
attempt lock, so there is no lock-order cycle. It then inserts the receipt
and moves the head by compare-and-set.

The decisions and outcomes of one workspace therefore serialize on the chain
row until each commits. Their throughput is bounded by one such transaction at
a time,
including the sealing cost: build, sign, verify the stored bytes and hash them
(`BenchmarkSealDecisionReceipt`, a few hundred microseconds on a development
machine). The table refuses a second
receipt at a sequence number, a second successor of one receipt, a second
genesis and a second receipt for one attempt version. The runtime role holds
only `SELECT` and `INSERT` on `authority_receipts`
(`deploy/helm-chart/files/gateway-db/002_grants.sql`).

**Key.** `helm-gateway serve` refuses to start without two settings:

- `HELM_GATEWAY_RECEIPT_SIGNING_KEY_FILE`: a file holding a 32-byte Ed25519
  seed in hex or standard base64. A passphrase, any other length and an
  all-zero seed are refused.
- The `key_id` every receipt carries, set one of two ways:
  - `HELM_GATEWAY_RECEIPT_KEY_ID`, used verbatim;
  - `HELM_GATEWAY_RECEIPT_KEY_ID_PREFIX`, to which serve appends `:` and the
    first 16 hex characters of SHA-256 of the public key, so a new seed always
    gets a new key id. This is the chart's default:
    `helm-gateway:<namespace>:<gateway name>`. Admission refuses a signer whose receipt is not classical Ed25519
over receipt.v5 that verifies offline under the key it publishes. The chart
mounts the seed into the gateway Pod only (R8) from
`gateway.receipts.existingSecret`, or with `gateway.receipts.autoSeed=true`
from a Secret it generates once, reads back with `lookup` on every upgrade
and keeps on uninstall. The release chart's `autoSeed` is false, so an
install that sets neither fails to render; the development chart published
from `main` to charts-dev sets it true. `helm-gateway receipt-key`, run where
the key is mounted, prints the public half and nothing else:

```text
$ kubectl exec deploy/<release>-helm-ai-kernel-gateway -- helm-gateway receipt-key
helm-gateway:<namespace>:<release>-helm-ai-kernel-gateway:<fingerprint>=<public key hex>
```

**On the wire.** `EffectAttempt.receipts` (field 30) lists the attempt's
decision and outcome receipts, oldest first, as `ReceiptRef {chain_id, seq, receipt_hash, kid}`:
`receipt_hash` is the receipt's chain hash, the `prev_hash` of the next
receipt in its chain, and `kid` its `key_id`. The read model carries the
same references. `GetAttemptReceipts` and `ExportReceiptChain` serve the
receipt bytes (see "Reading and verifying receipts offline").

**Verifying offline from the database.** An operator with database access can
also export the envelopes of a chain segment in sequence order as one JSON
array and run the kernel's verifier against the gateway's key alone (the RPC
route, with bindings, is in "Reading and verifying receipts offline"):

```bash
psql "$HELM_GATEWAY_DATABASE_URL" -At -c "SELECT set_config('app.current_tenant', 'tenant-a', false);
  SELECT '[' || string_agg(convert_from(envelope, 'UTF8'), ',' ORDER BY seq) || ']'
  FROM authority_receipts WHERE chain_id = 'helm-gateway:8:tenant-a:4:ws-a'" | tail -n 1 > receipts.json
receipt_verify --receipt receipts.json --key "<key_id>=<public key hex>" --json
```

Exit 0 means every signature verifies under that key and every `prev_hash`
matches its predecessor. The check fails on a rewritten field, a reordered
receipt, or a key other than the gateway's. A missing receipt fails it only
when a later receipt follows it: the gap shows as a `prev_hash` that matches
nothing.

The chain alone cannot reveal truncation. The database owner can delete the
newest receipts and rewind the head, and the runtime role moves the head on
every append. Exporting chain segments and anchoring the head outside the
database is the follow-up that makes truncation visible.

An attempt's receipts are not adjacent in its workspace's chain, so verify
them one by one or as a contiguous segment. `receipt_verify` checks what a
receipt binds when its binding bytes are supplied (the `binding` check).

## Reading and verifying receipts offline

Three pieces let a reader check the gateway's decision and outcome receipts
without a gateway or a database in the trust path (helm-tracker#276, CTL-060).

**The key.** `helm-gateway serve` publishes the public half of its receipt key
at `GET /api/v1/receipt-keyring` on its API listener. The document has the
Kernel's keyring shape (`core/pkg/receiptkeyring`, CTL-050) under the
gateway's own label, `gateway-receipt-keyring.v1`, so it cannot be mistaken
for the Kernel's `kernel-evaluate-receipt-keyring.v1`:

```json
{"keyring_version":"gateway-receipt-keyring.v1","keys":[{"key_id":"<key_id>","profile":"classical","ed25519_public_key_hex":"<public key hex>"}]}
```

The route is public and read-only like the Kernel's: no token, `GET` only,
`Cache-Control: no-store`, and the Kernel's public rate class (120 requests a
second, bursts of 240, per process; `429` with `Retry-After` beyond it). It is
not served on the worker or executor listeners. `serve` refuses to start with
a receipt signer it cannot publish. Fetch it over the TLS listener, or record
`helm-gateway receipt-key` out of band: a key read over plain HTTP can be
substituted in transit.

**The reads.** Both RPCs take a `helm.gateway.read` token and have no side
effects.

- `GetAttemptReceipts(attempt_id)` returns the attempt's receipts, oldest
  first, as `SignedReceipt {ref, receipt_id, format, receipt, binding}`:
  `receipt` is the exact receipt.v5 envelope the gateway stored and `binding`
  the exact `helm.gateway.receipt-binding.v1` bytes whose SHA-256 is its
  `output_hash`. It reads what `GetAttempt` reads: an attempt of the token's
  tenant and workspace, and for an episode token only one of its own episode.
  Continuation and reassignment grants do not extend to receipts.
- `ExportReceiptChain(workspace_id, from_seq, to_seq)` returns receipts
  `from_seq` to `to_seq` of the chain of the token's tenant and workspace, at
  most 256 per call, with `chain_id`, `head_seq` and their references, and
  `bundle`: the segment as the JSON document `receipt_verify` reads. The
  bundle holds the stored envelopes in chain order under `receipts`,
  `gateway_bindings` mapping each `receipt_id` to the base64 of its binding
  bytes, and `key_id` when every receipt names one key. It carries no key.
  `workspace_id` must be the token's workspace (`permission_denied`
  otherwise), and an episode token is refused (the chain holds every
  episode's decisions). A `to_seq` past the head reads up to the head;
  `head_seq` and the references returned say which range the bundle holds,
  and it holds all of it or the call fails. A `from_seq` past the head is
  `not_found`. Page with consecutive ranges until `head_seq`.

**The check.** Save the bundle unchanged and verify it against the published
key, requiring a binding for every gateway receipt:

```bash
curl -s https://<gateway>/api/v1/receipt-keyring \
  | jq -r '.keys[] | "\(.key_id)=\(.ed25519_public_key_hex)"'
curl -s https://<gateway>/helm.gateway.v1.EffectGatewayService/ExportReceiptChain \
  -H "Authorization: Bearer $HELM_GATEWAY_READ_TOKEN" -H 'Content-Type: application/json' \
  -d '{"workspaceId":"<workspace>","fromSeq":"1","toSeq":"256"}' | jq -r .bundle > export.json
receipt_verify --receipt export.json --key "<key_id>=<public key hex>" --require-bindings --json
```

Exit 0 means every signature verifies under that key and every `prev_hash`
matches its predecessor. Bindings are checked only when supplied. For each
receipt whose binding the bundle carries, the `binding` check requires:

- a receipt.v5 signature;
- the binding's SHA-256 equal to the receipt's `output_hash`;
- the binding to be the closed document its `binding_version` names, in its
  own JCS form: `helm.gateway.receipt-binding.v1` for a decision,
  `helm.gateway.outcome-binding.v1` for an outcome; any other version fails;
- its chain id (length-framed from its tenant and workspace), sequence,
  attempt and version, state, reason code, policy hash and argument digest to
  equal the receipt's `session_id`, `lamport_clock`, `decision_id`,
  `effect_id`, `status`, `reason_code`, `policy_hash` and `args_hash`;
- for a decision, its `verdict` to equal the receipt's and its `decided_at`
  the receipt's `timestamp`; for an outcome, a state of `OBSERVED`,
  `RECONCILED` or `SETTLED`, an empty receipt `verdict`, a permit, and its
  `settled_at` equal to the receipt's `timestamp`. The timestamp is outside
  the receipt.v5 preimage; this comparison is what binds it.

A tampered binding, a binding for a receipt the bundle does not hold, a
binding version the verifier does not know, or a gap in the range fails
verification (exit 1). A receipt with no binding is not checked, and without
`--require-bindings` exit 0 does not say otherwise: the JSON verdict counts
`gateway_receipts` (receipts whose `session_id` names a gateway chain) and
`bindings_checked`. With `--require-bindings`, a gateway receipt without a
binding fails verification, so exit 0 covers every gateway receipt's own facts.
For one receipt from `GetAttemptReceipts`, save `receipt` and `binding` to two
files and run
`receipt_verify --receipt receipt.json --binding <receipt_id>=binding.json --key "<key_id>=<public key hex>" --require-bindings`.
The WASM verifier (`core/cmd/receipt_verify_wasm`) reads the same bundle and
reports the same counts; it has no `--require-bindings` option, so a caller
compares `bindings_checked` with `gateway_receipts`.

A passing export shows its range is contiguous and signed. It does not show
that nothing follows `to_seq`: `head_seq` is what the ledger held when it was
read, and the chain alone cannot reveal truncation (see "Signed decision
receipts"). `core/pkg/receiptverify/testdata/frozen-gateway-chain.json`, a
chain of three decisions and one outcome signed with a fixed key, keeps
verifying; it pins receipt.v5 gateway receipts and both binding versions for
the move to the next envelope (helm-tracker#53).

## Resource disclosure policy

The operator can classify gateway resources using the JSON file at
`HELM_GATEWAY_INFORMATION_FLOW_POLICY_FILE`. Each rule names a source and the
destinations permitted to receive information from it. Use `target` for one
canonical resource or `target_prefix` for the resource and its slash-delimited
descendants.

```json
[{
  "source": {"target": "sandbox/docker/private-report"},
  "allowed_destinations": [{"target": "private/review"}]
}]
```

The gateway records the restriction in Postgres when it claims an effect on
the classified target, before starting provider I/O. This covers streamed
responses and can restrict a worker even if the operation later fails.
Returning a retained result also restricts its recipient. Subsequent requests
by the principal or for the same work must
satisfy every applicable restriction as well as their mandate. The allowed
destinations grant no authority of their own. A free-text draft can therefore
pass before the read and receive `INFORMATION_FLOW_DENIED` afterward, even
when the body is unrelated to the file. The decision uses the destination and
the recorded disclosure history. It requires no text comparison or model.
Rules already recorded survive a gateway restart. An empty destination list
blocks all subsequent effect destinations for the affected principal or work.

Choose destinations whose adapters bind the target to the actual recipient.
An allowed external service must enforce its own readers and forwarding rules.
The deployment must route the worker's effects through the gateway and keep
provider credentials out of the worker. Correctly classifying input resources
and isolating agent memory across identities are responsibilities of the
operator. Data learned outside these mediated paths has no gateway read record.
### Policy generation and rollout

Postgres owns the active writer protocol, generation and digest of the parsed
disclosure rules. Migration 19 starts at generation 1 with an empty rule list.
Migration 23 raises the writer protocol from 1 to 2 and migration 28 from 2 to 3,
while preserving the operator's generation and rule digest. A policy rollback
requires a protocol-3 writer.
Each replica pins its generation through `HELM_GATEWAY_POLICY_GENERATION`
(default 1) and computes its digest from the rules it loaded. Every permit
insert and consumption holds a shared lock on the active generation until
commit. The database refuses older writers that omit this binding. An active
replica cancels an outstanding permit from an earlier generation on claim, or
when its timer runs, releases its reservation and requires a fresh proposal. The
attempt is `CANCELLED` with `AUTHORITY_CHANGED`, and the same work can be
proposed again under a new idempotency key; what waited for a person asks them
again. `helm-gateway migrate` queues the timer for every attempt that an upgrade
leaves behind and prints how many there are.

The owner-passkey setting is part of the binding too. The first gateway that
starts with `HELM_GATEWAY_OWNER_ASSERTION_REQUIRED` on records it for the whole
database ([One setting for the whole
database](gateway-provisioning-api.md#one-setting-for-the-whole-database)).

1. For the first upgrade, remove pre-fence replicas from every listener, drain
   active provider calls and result streams, then stop those processes. Retire
   their database credential and close their existing sessions before admitting
   classified work. A pre-fence replica can read retained results without
   recording their disclosure. The database permit fence covers writes and
   claims. Previously disclosed content cannot be recalled.
2. Run `helm-gateway migrate` as the schema owner. To install a policy, set
   `HELM_GATEWAY_INFORMATION_FLOW_POLICY_FILE` to the intended rules file on
   the owner's command and the serving replicas. An unset file selects the
   empty policy. Stage replicas with the next generation and the new rules.
3. As the schema owner, run `helm-gateway activate-policy --expect-generation N`
   against the gateway database, replacing `N` with the current generation.
   The command advances the generation by one, under the same row lock used by
   claims. A concurrent installer using the old value fails. The runtime role
   has read-only access to the generation. Verify readiness on each replica.
   A replica with a different protocol, epoch, or policy digest fails readiness,
   admission, claim, and the guarded content-read paths.
4. To roll back a policy, activate the previous rules using the current
   generation as the precondition. Roll out replicas with the newly returned
   generation. This leaves old instances and unconsumed permits fenced even
   when the original rules are restored. An already committed claim may finish
   its provider call, so drain active effects and streams before activation
   when the cutover also requires provider I/O to have stopped.

### Owner-authorized computed output

A private worker keeps its existing destination restrictions after reading a
classified result. An independently triggered service principal,
`svc:release-scheduler`, can ask the same gateway to compute a single approved
fact. Only the gateway reads the immutable source for this computation. Keep
the scheduler credential, trigger and private source mount outside worker
reach. Set the schedule and public metadata before exposing the source to the
worker. A private worker able to suppress or time the trigger would control
an observable part of the output.

1. Mount an operator-controlled read-only `HELM_GATEWAY_PROJECTION_DIRECTORY`.
   A canonical JSON descriptor lives at `plans/<descriptor SHA-256>.json`.
   The source lives at `datasets/<stable dataset ID>/<source SHA-256>.tsv`.
   The descriptor fixes the tenant, workspace, authenticated actor, organization,
   catalog, task, computation, threshold, work reference, quote, effect,
   recipient, output field and every other public argument. The descriptor
   uses the `helm.projection.v1` schema. Keep it inside the trusted
   boundary since it includes a commitment to the private input.
2. The tenant owner signs the ordinary provision plan once. Its active leaf is
   named `projection-v1:<descriptor SHA-256>`, belongs to the scheduler, and has
   the exact CEL condition `input.projection == '<descriptor SHA-256>'`. At each
   `Propose` the gateway verifies the owner's kept signature over that plan again
   and reads the leaf from the signed bytes: a mandate, a node or an approver that
   only the database names computes nothing. The owner is the human of the
   passkey that the tenant was founded with; in a tenant without one, where the
   operator confirmed the passkey, no computation can be authorized. Parent
   mandates can narrow the destination, amount and approval requirements. A
   narrower replacement plan makes the computation ineligible until the owner
   signs a new provision.
3. The scheduler calls ordinary `Propose` with that leaf name as the idempotency
   key, the signed effect and target, and the two bytes `{}` as arguments. The
   gateway reserves the dataset and snapshot in Postgres, verifies the source
   hash, computes the fact, and fills the adapter's declared text field.
   GitHub draft creation declares `body`. Adapters that have not declared a
   field refuse this operation. The ordinary admission, disclosure, cost,
   approval and dispatch checks then apply to the exact rendered argument bytes.
4. The scheduler dispatches the returned attempt. The ledger binds its exact
   descriptor to the signed provision and the effect attempt. The receipt binds
   the argument digest. After an interrupted acknowledgement, recover the
   original attempt using `Get` and its normal reconciliation path. Retain the
   descriptor and input if the caller needs to retry `Propose`.

The first committed question consumes the dataset's disclosure allowance
across work items and recipients, even when ordinary admission then denies
the effect. A second question about identical snapshot bytes under another
name also fails. The operator assigns one persistent dataset ID to related
snapshots. This version cannot identify related private inputs that have both
different IDs and different bytes. Ordinary free-text work after a classified
read remains subject to its cumulative restrictions.

The threshold catalog and its order of disclosure are proved in Lean. In the
fixed-schedule model, equal eligible answers produce the same ordered public
trace, including its recipient, occurrence and time bin. Operating-system
timing, withdrawal of the trigger, production provider behavior, and unbounded
harm lie outside that theorem.

## Sandbox effects (P17)

`helm-gateway` offers `sandbox.create`, `sandbox.exec` and `sandbox.terminate`
for configured sandbox providers. Configuring Docker also enables
`sandbox.aggregate_tsv` for a fixed tabular transformation and
`sandbox.read_tsv` for reading its output.
One adapter (`core/pkg/gateway/adapters/sandbox`) serves Docker, E2B, Daytona,
OpenSandbox and Claude Managed Agents. With no provider configured the gateway
has no sandbox effect type, and the catalog does not list one.

| Effect type | Target | Risk | Result schema (artifact) |
| --- | --- | --- | --- |
| `sandbox.create` | `sandbox/{provider}` | medium | `helm.sandbox.create.result.v1` |
| `sandbox.aggregate_tsv` | `sandbox/docker/{sandbox_id}` | medium | `helm.sandbox.aggregate_tsv.result.v1` |
| `sandbox.read_tsv` | `sandbox/docker/{sandbox_id}` | low | `helm.sandbox.read_tsv.result.v1` |
| `sandbox.exec` | `sandbox/{provider}/{sandbox_id}` | high | `helm.sandbox.exec.result.v1` |
| `sandbox.terminate` | `sandbox/{provider}/{sandbox_id}` | low | `helm.sandbox.terminate.result.v1` |

The provider and the sandbox come only from the target. The arguments are
closed schemas (`helm.sandbox.create.v1`, `helm.sandbox.aggregate_tsv.v1`, `helm.sandbox.read_tsv.v1`, `helm.sandbox.exec.v1`,
`helm.sandbox.terminate.v1`, served by `ListEffectTypes`): a create carries the
runtime and resource limits; an exec carries a command as an argument vector, a
working directory and a timeout, and **no environment and no secret**.

The aggregation takes a `source_tsv` string with an `item<TAB>units` header.
Its fixed program counts rows and totals signed units for each item in a
tenant-owned sandbox running the pinned Alpine image. It creates a fresh
directory and writes `source.tsv` and `totals.tsv`. Observation compares the
actual file bytes with the admitted input and computed totals. A successful
result contains both SHA-256 digests and has trust class `sandbox_reported`.
A mandate can grant this effect separately from command execution.

The typed read requires a disclosure rule matching its sandbox target. Its
only argument is `{"schema":"helm.sandbox.read_tsv.v1"}`. It returns up to
16 KiB of validated UTF-8 totals in `content_tsv` and their SHA-256 digest
in `content_sha256`. The caller cannot select a path or supply a command.

A create's limits and egress policy are applied by the provider or the create
is refused; none is silently dropped. Docker applies memory, CPU and process
limits and runs every container with no network (`egress_disabled: false` and a
`disk_mb` limit are refused: the default bridge would link the containers of
different tenants, and no disk limit is applied). OpenSandbox sends them all in
its create request. E2B and Daytona send the template or language, the timeout
and the labels only, so their creates are refused (`NOT_SENT`,
`PRECONDITION_FAILED`, at admission and at dispatch) until their create call
carries the limits and the egress policy; their exec and terminate effects work
on a sandbox that already exists. Claude Managed Agents sends the egress policy
and the limits to the worker with every exec, and the worker must apply them.

**Configuration.** `HELM_GATEWAY_SANDBOX_CONFIG_FILE` names a JSON file
(`adapters/sandbox.Config`) that lists the enabled providers and, for each
provider that takes a key, the path of its key file. The key is never in that
file: custody (`custody.SandboxKeys`) reads the key file on each operation and
hands the key to the provider client for that operation only (R8). Docker takes
no key. An unknown field, a field that belongs to another provider and a
provider listed twice stop the gateway.

```json
{"providers": [
  {"provider": "e2b", "key_file": "/var/run/secrets/helm-sandbox/e2b", "template_id": "base"},
  {"provider": "docker", "docker_socket": "/var/run/helm-docker.sock"}
]}
```

**Tenants.** A sandbox the gateway creates carries a label with a digest of the
creating tenant and one with the attempt. `sandbox.aggregate_tsv`, `sandbox.read_tsv`, `sandbox.exec` and
`sandbox.terminate` act only on a sandbox that carries the caller's tenant
label; any other sandbox is refused (`NOT_SENT`, `PRECONDITION_FAILED`) as one
that does not exist.

**Dispatch and Observe.** `NOT_SENT` only when the effect certainly did not
happen: a refusal before any write, or a provider 4xx other than 408. A
transport failure, a 5xx, a timeout, an answer too large
(`PROVIDER_RESPONSE_TOO_LARGE`) or of the wrong shape
(`ERR_CONNECTOR_CONTRACT_DRIFT`) after a write is `INDEFINITE`, and Observe
reconciles by reading back:

- create looks up the sandbox by its attempt label (and creates none if one
  exists); the read-back finds it by that label;
- a provider's list answer that is not a list (`null`, `{}`, a missing `items`)
  is `ERR_CONNECTOR_CONTRACT_DRIFT`, never an empty list, so a sandbox that
  exists is not read as absent;
- terminate reads the sandbox from the provider: gone or terminated is
  `SUCCEEDED`, still running is `UNKNOWN`;
- exec runs under a fixed wrapper that records the command's start, output and
  exit status in the sandbox, and does not start twice for one attempt; the
  read-back reads that record. It is the sandbox's own account (trust class
  `sandbox_reported`), and the result carries the exit status, the output sizes
  and the first 8 KiB of each stream. A sandbox that is gone before the
  read-back, or a record that is missing, leaves the exec `UNKNOWN` (a command
  can delete the file that records it, so a missing record never proves it did
  not run). The command runs in a subshell, so a builtin such as `eval`, `exec`
  or `exit` cannot end the wrapper. A wrapper that ends with status 125 to 127
  is `NOT_SENT` only when the record, read back, shows no start; the status
  alone is never trusted, since a provider may derive it from stderr the
  command wrote. `timed_out` in a result means the command had not finished
  past its timeout and may still be running: the gateway does not kill it.

**Providers.** Docker creates a labelled container from an image pinned by
digest, with no environment or mounts, no network, all capabilities dropped and
a read-only root. Its entrypoint is `sleep`, so the image's own ENTRYPOINT and
CMD never run (a medium-risk create cannot execute image code and bypass the
high-risk exec), and the exec timeout stops the docker CLI, not the process in
the container. Docker's "no such container" on an exec is believed only after
`docker inspect` agrees, since the command's stderr is relayed. Claude Managed
Agents runs commands only on the customer's worker (`claudemanaged.RemoteRunner`,
the HELM worker exec protocol v1), never on the gateway's host:

- sandbox ids are random (a counter repeated across replicas);
- every `POST /v1/exec` and `POST /v1/terminate` carries the creating tenant's
  digest (`tenant`); the worker binds a sandbox id to the first tenant it sees
  and refuses (4xx) another, and echoes the tenant, and an answer that does not
  is contract drift;
- an exec carries the sandbox's egress policy and limits (`spec`), and the
  worker answers `spec_applied: true` once it applies them; an answer that does
  not is contract drift. The gateway cannot see the worker apply them;
- terminate calls the worker (`POST /v1/terminate`, answer `terminated: true`)
  before the gateway's record changes. The create and terminate read-backs read
  the gateway's own record, so their trust class is `gateway_record`, not
  `provider_readback`. The record is in the gateway process's memory: a restart
  forgets the sandboxes (the gateway can no longer reach them) but does not
  end them on the worker.

Every provider URL must be an absolute `https` URL without credentials, query
or fragment, and `tls_required: false` is refused: both stop the gateway at
start, since the provider key is sent on every call, including the reads before
a create. The E2B, Daytona and OpenSandbox wire shapes are proven against fake
provider servers only: no provider account exists, so no live qualification has
run. The control is CTL-062 in `controls.yaml`.
## TON Acton effects (P18)

`helm-gateway` performs TON Acton operations as effects of type
`ton.acton.<command>` when the operator sets `HELM_GATEWAY_TON_ACTON_BIN` and
`HELM_GATEWAY_TON_ACTON_WORKSPACE`; with neither set the gateway has no TON
effect type. The adapter is `core/pkg/gateway/adapters/tonacton`, which wraps
the connector in `core/pkg/connectors/ton/acton`.

What ships, local and testnet only:

- local operations: project new and init, doctor, env, version, build, check,
  format, test, wrapper generation, compile, disasm, doc;
- testnet reads and forks: library info and fetch, `script.fork_testnet` and
  `script.fork_mainnet` (a fork of state; nothing is broadcast);
- testnet spends, only when `HELM_GATEWAY_TON_TESTNET_RPC_URL` and the wallets
  file are both set: library publish and top-up, source verification.

What is refused: every mainnet operation (publish, top-up, script, verify) is
refused at admission and again in the adapter, because it spends real TON.
`script.testnet` is refused too (`ERR_TON_TENANT_CODE_WITH_KEY_REFUSED`): it
would run tenant-written code in a process that holds a signing key. Operations
that run Acton over tenant files fail closed unless the operator sets
`HELM_GATEWAY_TON_ACTON_ISOLATION_CMD`, a command prefix that runs Acton under
another uid or container with no access to the gateway's credential files.

The testnet wallet secret is read by custody for one operation and never
appears in the arguments, the run record or the result. Dispatch is `NOT_SENT`
before the process starts and `INDEFINITE` after; an exclusive attempt marker
keeps a run without a record `UNKNOWN`, and Observe reconciles by reading back.
The control is CTL-061 in `controls.yaml`, with what it does and does not
confine.

The approval of a library publish covers the path of the file and not its
content: a file that changes in the workspace after the approval is published as
it is then.

## On-chain agent wallet

`adapters/evmwallet` pays from a wallet contract that belongs to the owner, on a
test network (BNB Smart Chain Testnet, 97, or a local chain, 31337). The money is
in the contract. The gateway has one account for each tenant and chain, which the
owner names as the wallet's agent: it holds a little coin for fees and nothing
else.

| Effect type | Arguments | What it does |
| --- | --- | --- |
| `evm.agent_wallet.pay` | `chain_id`, `wallet`, `to`, `amount_micros`, `invoice`, `fee_limit_gwei` | `pay` on the contract |
| `evm.agent_wallet.stop` | `chain_id`, `wallet`, `fee_limit_gwei` | `stop`: ends the session |

The target of a payment is `eip155:{chain}:{wallet}:{to}`, so a mandate names its
recipients. `amount_micros` is counted as `usd_micros`, whatever quote the caller
sends, and a payment that no sum limit counts is refused.

Two checks stand one behind the other. The gateway holds the mandate, its limits,
the approval and the stop. The contract holds the owner's session: recipients, a
total, an end time, a sum from which the owner has to approve the invoice on the
chain, and each invoice once. Whoever steals the gateway's secret still meets the
contract. When the gateway is down nobody pays, and the owner ends the session
(`stop`) or takes the money out (`withdraw`) from their own wallet app or a block
explorer. That key is the owner's account on the chain. It is no way to sign in to
HELM and HELM never has it.

- **Prepare** reads the contract's code from every node. It has to be the known one
  over a listed token, and to count that token by the token's own `decimals()`.
  Then it asks a node to run the call. The contract's refusal comes back
  before anything is signed.
- **Dispatch** signs one transaction for an attempt and writes it to
  `authority_chain_sends` before it is sent. A second dispatch of the attempt never
  signs again. The contract refuses the transaction after the permit's end, which is
  never later than the mandate's, so one that lands late moves nothing. An answer that does not come is `INDEFINITE`.
- **Observe** asks every configured node for the finalized chain and takes an
  outcome only when all show the same: the receipt of the written transaction, one
  transfer of the exact amount and the wallet's record of the invoice. It is absent
  only when a final block is past the deadline or the nonce was used by another
  transaction. Everything else stays unknown and keeps its reservation.

`GET /v1/agent-wallet` on the main listener, with a read token, answers what an
owner's wallet app needs: the chain, the tenant's account, the listed tokens and
the contract's code with the digest of its source. The control is CTL-075, with
what it does not stop.

An x402 payment is this effect with the amount the seller asks for. The wallet
signs no free-form payment message, so an x402 seller that takes only a signed
authorization cannot be paid from it.

## Public pages

`adapters/page` publishes and closes a site's page and says which site answers a
host name. Its target is `page/{site}`, and `{site}` is the organization's id.

| Effect | Arguments | What it writes |
|---|---|---|
| `page.release.publish` | `release`, `expected_release` | `site/{site}/live.json` |
| `page.site.close` | `expected_release` | the same record, naming no release |
| `domain.host.attach` | `host`, `name`, optional `release` | `hosts/{host}.json` |
| `domain.host.detach` | `host` | the same record, naming no site |

No site gets a name that starts with `preview-` under our own domain: the page
edge shows an owner a page there that is not published yet, by a signed link and
without a host record. A `release` in a host record is no such preview: whoever
knows the host sees it.

The arguments also name the act, as `schema`: `helm.{effect}.v1`, for example
`helm.page.site.close.v1`. The approval digest covers the arguments and not the
effect type, so this is what makes an approver sign the act itself.

There are two buckets. The control plane uploads releases to one, and the gateway
only reads it. The records are in the other, which only the gateway may write:
its credential needs read on the first and read and write on the second, and it
never deletes or lists. The edge believes a record only by the gateway's
signature: DSSE over the payload types `helm.live.v1` (`site`,
`release`, `attempt`) and `helm.host.v1` (`host`, `site`, `name`, `release`,
`attempt`). A release is named by the SHA-256 of its manifest, which is canonical
JSON (RFC 8785), and the manifest names every file by digest.

- *Each effect is one conditional write* (`If-Match`, or `If-None-Match: *` for
  the first), so of two publishers one wins. The request is never sent twice: a
  repeat of a write whose answer was lost would fail its own condition and look
  like a write that never happened.
- *The replaced record is kept first*, under `site/{site}/history/{attempt}.json`
  or `hosts/history/{host}/{attempt}.json`. `Observe` finds an overtaken effect
  there. An operator puts an earlier page back in two steps: copy the current
  `live.json` to `history/{its attempt}.json`, then the earlier record over
  `live.json`. Without the first step a publish that is still being read back
  would be recorded as one that never happened.
- *Prepare refuses* a site whose organization the gateway did not set up for
  this tenant, a page that changed meanwhile, a release without
  `release/{digest}/verdict.json` = `{"release": digest, "verdict": "pass"}`, a
  missing or changed file, and a page that breaks its format. It refuses a site
  that another tenant holds without saying what that site shows. Dispatch checks
  all of it again: an approval can wait, and a gateway that does not read pages
  may have admitted the act.
- *A name has one holder across all tenants*, in `authority_page_names`. It stays
  held when its object is deleted from the bucket. A detached host is free for
  others once `Observe` has read that it is detached and no later attempt of its
  holder has asked for it; if one has, one more detach frees it.
- *A host outside the pages' domain* needs a TXT record `_helm.{host}` with
  `helm-site={site}`.
- *Our own limits:* 30 publishes of a site in an hour, counting those on their
  way or with an unknown outcome, 25 MiB a file, 100 MiB a
  release.

Publishing holds every page to the page format: UTF-8, at most 2 MiB, no script,
frame or form of its own, no link into nowhere, no animation that changes a link,
and pictures and styles only from its own release, because the edge lets a page
load nothing else. It reads the tags and builds no tree, so the work grows with
the page and not faster.

- At most 10,000 tags may stand open, tags that a `<style>`, `<title>` or the like
  holds as text included, and a `<select>` holds none of these. The edge's reader
  serves neither.
- In an `<svg>` or a `<math>` a browser reads by other rules: a `<style>` there
  holds tags, and a slash closes a tag. The check follows them, and refuses what
  two readers would take in two ways: an end that closes nothing in its drawing,
  HTML in a `<foreignObject>` that is not closed in order, a tag in a CDATA
  section.

A page HELM made (`kind: made`) also follows `helm.page.v1`: every tag closed in
the order it was opened, no tag where a browser would move it (a list in a
paragraph, a paragraph in a table), at most 500 tags inside one another, language
and direction on `<html>`, `--h-*` values on `:root` in the first 2 KB, a `<style>`
in each section, a unique `data-h` name for each text, picture and section,
`data-h-from="offer.{id}.price"` or `.name` for a fact from the record, `data-h-do`
with `buy:{offer}`, `book`, `ask`, `give` or `file` on a link or button, and the
meta tag `digitalSourceType` that says AI made it. A page with `data-h-missing`
still waits for the owner and is refused.

Settings, all of them or none: `HELM_GATEWAY_PAGES_ENDPOINT`, `_BUCKET` (the
releases), `_RECORDS_BUCKET` (never the same one), `_DOMAIN`, `_CREDENTIAL_FILE` (`<access key id>:<secret>`), `_SIGNING_KEY_FILE`
(a 32-byte Ed25519 seed) and `_PUBLIC_KEYS`, the same value as the edge's
`PAGE_KEYS`. To replace the signing key, add the new public key to both lists and
change the seed. Then sign every live record anew: publish the same release again
(`release` equal to `expected_release`) and attach each host again. Drop the old
key after that. Attaching a customer's own domain reads its TXT record again: if
it is gone, ask the customer to put it back first, or the host goes dark with the
old key.

What this does not stop:

- Whoever can write the releases, the control plane first of all, can delete the
  files of a live page. It can write `verdict.json`, which is not signed: a
  release that nobody screened then goes live once a mandate allows its publish,
  or a person approves it where the mandate asks for one. And it can change offer
  names and prices on a live page, which the edge fills in from
  `site/{site}/offers.json` in the same bucket.
- Whoever holds the gateway's own credential can delete a record or put an
  earlier signed one back. With a former holder's record back in place, the
  present holder of a host can neither attach nor detach it until an operator
  deletes that object.
- The buckets' rights are set at the provider. The gateway does not check that
  nobody else can write the records.
- A lost write can still land, and not only here. When the answer to a write is
  lost and nothing is found after the dispatch fence (three minutes by default),
  the gateway records the act as failed and frees its budget. The provider can
  still carry out such a write later: look there before you ask for the act again.
  R2 does not say when that is excluded.
- `release` in a host record is signed, but the edge does not read it yet: the
  host shows the live release.
- Not checked: `url()` and `@import` in a style, words drawn inside a picture,
  and a price typed into the text.

## Conformance table

[`protocols/conformance/gateway/v1`](../../protocols/conformance/gateway/v1/README.md)
turns this note's rules into machine-readable scenarios. The real
`helm-gateway` must pass them, and so must every fake gateway, such as the
Control Plane's. Each scenario has:

- fixtures: principals, mandates as data, and the fake adapter's behaviour;
- steps: RPCs with abstract token claims;
- the attempt state or Connect error each step must produce.

`core/pkg/gateway/conformance` runs the table against the real gateway on
PostgreSQL. `TestPostgresGatewayConformanceTable` is a Postgres proof, so the
table cannot drift from the gateway. Fakes pin the table by commit and by the
SHA-256 of its `conformance-pack.json`.

New scenarios are additive. A change to an expectation changes a rule, so
it changes the section of this note that the scenario cites, in the same pull
request.

## Generated code

- **Go only.** `make codegen-go` generates `helm.gateway.v1` with
  `protoc-gen-go` and `protoc-gen-connect-go` (v1.21.0, pinned in CI). The
  `package_suffix` option is empty, so the Connect stubs sit in `gatewayv1`
  beside the messages. The other packages keep `protoc-gen-go-grpc`. `sdk/go`
  gains `connectrpc.com/connect`.
- **No Python, TypeScript, Java or Rust binding.** §11.3 generates the TS and
  Python clients in their own slice, and Java and Rust are being retired
  (HELM-756). A `grpc-js` TypeScript binding published now would freeze a
  client shape that slice has not chosen. The `Makefile` names the split:
  `CONNECT_PROTO_FILES` and `GRPC_PROTO_FILES`.
- **The server imports the bindings.** `core` requires `sdk/go` at a pinned
  version and `connectrpc.com/connect`. `core/cmd/helm-gateway` is a deadcode
  root (`scripts/ci/deadcode-roots.txt`).

## What slice 1 does not do

- No server, handler registration or route. The route registry tests (#1009)
  therefore see nothing new.
- No reason-code registration. Pending codes are registered by the slices that
  emit them.
- No `controls.yaml` entry. The contract makes no enforcement claim (R1).
- No River jobs, no expiry of escalations, no settlement code.

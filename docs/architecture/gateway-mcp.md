# Gateway MCP endpoint (HELM-751 K3)

`helm-gateway` serves its effect types to episode workers as MCP tools, so a
worker has one network exit for both halves of its work: its model calls
(`/v1/*`, see the model gateway) and its effects (`/mcp`). The endpoint is the
package `core/pkg/gateway/mcpserver`. It holds no credential and no authority
store of its own. A tool call is an effect proposal, admitted, dispatched and
observed by the same admission service as every other effect, under the
identity of the worker's token.

## Where it is served

- **Listeners.** The internal worker listener (`--worker-listen`, port 8444)
  and the separate executor listener (`--executor-listen`, port 8445) serve
  `/mcp` beside `/v1/*`. Neither serves the privileged effect API; the main
  listener serves no MCP. Each listener accepts only its own token profile.
- **Worker token.** Audience `HELM_GATEWAY_WORKER_AUDIENCE`,
  no client certificate, a `helm_episode` claim, and one scope. Tools are
  called with `helm.gateway.propose`. A token with `helm.gateway.read` lists
  tools and reads its episode's attempts, and is denied every effect. A token
  never carries `helm.gateway.execute`: the effect API's `Dispatch` and
  `Observe` still ask for it.
- **Executor token.** Audience `HELM_GATEWAY_EXECUTOR_AUDIENCE` must be
  `helm-gateway-executor:<env>`. `HELM_GATEWAY_EXECUTOR_MAX_TTL` is at most
  `900s`, independently of the worker's 3600-second ceiling. The signed
  `helm_executor.client` and complete `helm_episode` claims are required;
  scopes are exactly `helm.gateway.propose`, optionally with
  `helm.gateway.read`. Worker tokens, mixed audiences, read-only or execute
  scopes, and longer-lived tokens are rejected. Executor tokens are likewise
  rejected by the worker and main listeners.
- **Who.** Agent principals only. A human or service principal with an episode
  token is refused with 403 whatever mandates it holds. The kind is the
  gateway's own row for the principal, not a claim.
- **Configuration.** None of its own. Both episode listeners need the model
  routes file like the model endpoints do (`HELM_GATEWAY_MODEL_ROUTES_FILE`),
  and `serve` refuses to start when an effect type that would be a tool cannot
  be given a tool name.

## Identity comes from the token alone

| Fact | Source |
|---|---|
| Principal (the seat) | `sub`, which must be an `agent` principal of the tenant |
| Actor (the workload that carries the call) | `act.sub` |
| Tenant, workspace | `tenant_id`, `workspace_id` |
| Episode, work item, organization version | `helm_episode` (`episode_id`, `work_item_id`, `organization_version_id`) |

Nothing in a request names any of them. A `params` object, a tool's arguments
or an effect's arguments with a field for a case, a commitment or an episode is
a malformed call, and `_meta` is the client's own and read for nothing. The
work reference of every attempt is the claim's work item (`case_id`).

## Two eras on one endpoint

The endpoint is stateless and serves both eras of MCP at once, as a dual-era
server may (MCP versioning, "Backward Compatibility with Initialization-Based
Versions"). Legacy initialization returns a random opaque `Mcp-Session-Id`
used to partition call identities inside the verified episode. It grants no
authority and requires no session store. The stateless revision uses no
session. There is no GET stream (405) and nothing is resumable.

| | 2026-07-28 | 2025-03-26, 2025-06-18, 2025-11-25 |
|---|---|---|
| Opens with | any request | `initialize` (and `notifications/initialized`, answered 202) |
| Version | `MCP-Protocol-Version` header and `_meta["io.modelcontextprotocol/protocolVersion"]`, which must agree | negotiated by `initialize`; the header on later requests; none means 2025-03-26 |
| Required | `_meta` protocol version and client capabilities; `Mcp-Method`, and `Mcp-Name` on `tools/call`, which must match the body (Base64 sentinel decoded) | nothing |
| Methods | `server/discover`, `tools/list`, `tools/call` | `ping`, `tools/list`, `tools/call` |
| Results | carry `resultType: "complete"` and the server in `_meta`; `tools/list` and discovery carry `ttlMs` and `cacheScope` | plain |
| Failures | a request that breaks its era's rules is `400` with `-32602` (no or incomplete `_meta`), `-32020` (header and body disagree) or `-32022` (a version not spoken, with `data.supported` and `data.requested`); an unknown method is `404` with `-32601` | `-32601` inside a `200` |

A request that says in its body that it is stateless and does not say so in its
header is a header mismatch, not a legacy request. `initialize` is always the
older eras' and, carrying the stateless version header, is `404`.

Every answer is one JSON object; the server never opens an event stream, and
the request's JSON is refused when it is larger than 256 KiB, is a batch or a
response, repeats a key, or nests more than 64 levels. The request id is a
string of at most 128 bytes or an integer, never null.

## Tools

`tools/list` returns, in name order:

- each **effect type** that some active mandate of the caller names (every link
  of the chain active and inside its validity window now), that a mandate may
  grant, that carries an argument schema and that this gateway performs: the
  declarations of its adapters. `model.inference` is never a tool;
- **`helm_attempt_get`**, always.

A list reflects authority and grants none: a call is admitted afresh from the
locked rows, so a stale list makes a tool visible that is then denied, never
the reverse. `cacheScope` is `private`: the list depends on the credential.

**Names.** The effect type with its dots as underscores: `github.repository.get`
is `github_repository_get`, `github.pull_request.create_draft` is
`github_pull_request_create_draft`. The gateway refuses to start when a name is
not `[A-Za-z0-9_-]{1,64}`, or two effect types collapse to one name.

**Input.** `{"target": string, "arguments": object}`, both required and
nothing else. The target is what the effect acts on, in the form the
declaration gives (`github.com/{owner}/{repo}`), and is never read from the
arguments. The arguments are the effect's own closed schema, embedded without
`$schema`, `$id` and `x-helm`. The gateway validates the exact bytes against
the full schema itself before anything is admitted. `helm_attempt_get` takes
`{"attempt_id": string}`.

## A call

`tools/call` for an effect tool runs in one request, under a context that ends
only at `CallTimeout` (five minutes, never cut short by the client hanging up),
so a permit that was issued is never left unclaimed:

1. **Propose** under the caller's mandates, with the effect type's fixed quote
   and zero in every other unit its chains sum, the work reference from the
   claim and the key below.
2. **Admitted:** claim the permit, dispatch through the adapter and read back,
   in the same call. The permit is claimed by the worker's own principal, which
   is what the attempt was proposed through, and the claim records it with the
   workload that carried the token.
3. **Escalated:** stop. Nothing is held or sent. After approval, only the
   Control Plane's execute-scoped resume path dispatches and observes the
   attempt, then starts a continuation episode. Worker retries cannot claim
   that permit or drive its reconciliation.
4. **Denied:** stop, with the reason.

The result is `structuredContent` with the same JSON as text for older
clients. `status` says what happened, and `isError` whether the call did not:

| `status` | `isError` | Meaning |
|---|---|---|
| `succeeded` | false | observed or reconciled as succeeded; `result` and `result_kind` hold the typed result the effect defines |
| `escalated` | false | a human must approve; `attempt_id`. The attempt stays `ESCALATED` until a human decides, and the worker stops and reports it |
| `reconciling` | false | awaiting CP resume after approval, or dispatched and not yet known (`UNKNOWN`, in flight): read it again with `helm_attempt_get` |
| `failed` | true | not sent, or observed as failed; `reason_code` says why, and `observation` names its source. `result` holds what was observed, when the effect defines a result; a call that was not sent has none |
| `denied` | true | `reason_code` and `message` say which part of authority refused |
| `rejected`, `expired`, `cancelled` | true | an approver rejected it, nobody decided in time, a stop or an expired permit cancelled it |
| `invalid` | true | the arguments break the tool's schema or the contract above; no attempt was made |
| `conflict`, `refused`, `not_found` | true | the key was used by a different request; a precondition does not hold; there is no such attempt of this episode |

A protocol failure is not a result: an unknown tool is `-32602`, and a ledger
that cannot answer is `-32603` in a `200`, with the instruction to repeat the
call, which the key makes safe.

### Replay

The gateway derives the key from the authenticated tenant/workspace, the
verified claim's work item, the effect type, canonical target and intent
digest (D8). The argument object is validated before canonicalization: key
order and whitespace do not create new intent, duplicate keys are refused.
GitHub owner/repository names are case-insensitive for identity; admission
still evaluates the originally supplied target against the mandate.

MCP request ids, legacy sessions, episode ids, seat changes and framework
changes do not split the effect. Two kinds of call hold the episode id too: a
read, and an internal write that its adapter declares per episode. Each try
makes its own; a successor whose signed grant names an earlier read gets that
one. After a lost tool response, replay returns the original attempt. A directly
admitted attempt may dispatch or observe in the same original worker episode
only. An earlier episode's attempt, an attempt proposed by another seat, or any
attempt that required approval stays on the CP reconciliation/resume path under
its original authority binding.
Neither the original episode nor organization version is rewritten.

This exact-intent replay is private to tool admission. GetAttempt,
GetAttemptContent, ListAttempts and helm_attempt_get retain episode/principal
isolation; a worker cannot recover an arbitrary earlier attempt by id.
A different work item, workspace, tenant, effect, target or intent is a new
admission. A new request id alone never requests another execution.

## Episode attempts (N1) and read isolation

An attempt proposed with an episode token records the episode, the work item
(as its `case_id`) and the organization version, from the verified claim alone
(schema migration 8; `EffectAttempt.episode`). A token with an episode claim
reads only the attempts of its own episode that its own principal proposed, in
`GetAttempt`, `GetAttemptContent`, `ListAttempts`, `helm_attempt_get` and the
stored response of a model call: any other attempt of the same tenant, another
episode's, another seat's under the same episode id and the Control Plane's,
is `not_found`, the same answer as an attempt that does not exist. The Control
Plane's service principal with `helm.gateway.read` reads every attempt of its
token's tenant and workspace, and lists by `episode_id`.

## What is not served

Server-to-client requests, sampling, elicitation and roots; `subscriptions/listen`
and list-change notifications (`listChanged` is false); the tasks extension;
multi round-trip results; pagination (a cursor is refused); resumable streams;
and `ping` in the stateless revision, which removed it.

A call carries only the fixed quote its effect type declares, and zero in every
other unit. **A money limit therefore does not count a call made through MCP
unless the effect type declares a fixed price.** The shipped GitHub and sandbox
effects declare a count of one and no money, so limit those by count. A model
call goes through the model gateway, which prices it.

A mandate that limits an effect by a distinct-value limit (which needs a value digest the tool input
cannot carry) is refused at admission with `invalid`, and such an effect is not
callable as a tool until its input can name the value.

## Declared results

The work tools of the Control Plane's composition (`helm.work.*`) are offered
once their adapter declares them. Existing GitHub result members keep their
fixed contracts. Other effect types declare `ResultSchemaID` and a closed
`ResultSchema` at gateway startup; a provider cannot choose a different output
contract in its response. Schema references cannot load network or local files.

The observation carries the canonical `interfaces.Artifact`: a versioned schema
id, `application/json`, interoperable canonical JSON bytes and their SHA-256
content digest. The result must be one complete object of at most 1 MiB. An
oversized snapshot fails explicitly; it is never silently truncated. Output
outside the declaration becomes an unknown outcome requiring reconciliation,
and cannot be recorded as a successful settled effect.

`structuredContent` exposes `result_kind: "artifact"`, the original object as
`result`, and `result_schema_id` / `result_digest`. Its `observation` includes
source, trust class, evidence digest, observed time and result reference. This
retains provenance without treating a provider claim as independent evidence.

The existing observation ledger persists the exact artifact. A restart or
replay reads those original bytes and verifies their content address, including
after that adapter has been removed; it never reconstructs a result from the
current organization state. Episode and tenant isolation apply to these reads.

## Evidence

- Protocol: `core/pkg/gateway/mcpserver` `TestLegacyHandshakeNegotiatesAndKeepsNothing`,
  `TestModernDiscoveryAndDeterministicPrivateList`, `TestModernRequestValidation`,
  `TestTransportChecksOriginMethodAuthenticationAndBounds`.
- Calls, on PostgreSQL 16 through HTTP and the real token check:
  `TestPostgresToolsListReflectsTheCallersMandates`,
  `TestPostgresAnAllowedCallIsDispatchedAndObservedInTheSameCall`,
  `TestPostgresAnEscalatedCallIsAStructuredResultAndContinuesAfterApproval`,
  `TestPostgresADeniedCallIsAToolErrorWithItsReasonCode`,
  `TestPostgresAnUnknownOutcomeIsReconcilingUntilItIsKnown`,
  `TestPostgresAReplayedCallIsTheSameAttempt`,
  `TestPostgresTheEpisodeComesFromTheClaimNotTheBody`.
- Isolation: `TestPostgresATokenOfAnotherTenantReachesNothingOfThisOne`,
  `TestPostgresAnotherEpisodesAttemptIsNotFound` and, in `admission`,
  `TestPostgresAnEpisodeReadsOnlyItsOwnAttempts`.
- The mount: `core/pkg/gateway/runtime` `TestServeMountsTheMCPEndpointOnTheWorkerListenerOnly`.
- Executor separation: `TestServeSeparatesPublicExecutorsFromInternalWorkers`
  runs real signed tokens against the served listeners with the QA audiences
  and explicit 900/3600-second TTLs. Both worker lifetimes are refused on
  every executor route; executor MCP initializes, model discovery reaches
  the ledger, and inference routes reach body validation. These local checks
  do not claim a successful provider effect or deployed QA edge acceptance.

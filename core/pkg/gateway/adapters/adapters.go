// Package adapters is the effect adapter contract of the HELM gateway (target
// architecture §9.1, HELM-753).
//
// An adapter turns one admitted effect into provider calls. It implements:
//
//   - Prepare: resolve the target and its preconditions, read-only;
//   - Dispatch: perform the effect with a credential injected for this call,
//     after comparing the permit's argument digest with the exact bytes it is
//     about to act on (audit 09-01);
//   - Observe: an independent read-back that establishes the outcome.
//
// Compensate is optional in §9.1; no adapter implements it yet, so the
// interface does not carry it.
//
// Adapters hold no long-lived secrets and read no environment. The gateway's
// connection custody (§9.6) supplies a TokenSource per call. Every provider
// response an adapter reads is bounded (09-04), and the target comes only from
// the effect's target, never from its arguments (09-02).
//
// This package and its subpackages must not import the legacy runtime
// (guardian, proxy, mcp, executor); the gateway is Zone C and must stay
// movable to its own repository.
package adapters

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"time"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/contracts"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/interfaces"
)

// Adapter performs the effect types it declares.
type Adapter interface {
	// Declarations lists one declaration per effect type the adapter
	// performs.
	Declarations() []Declaration
	// Prepare validates the effect and reads the provider state it depends
	// on. It changes nothing. A refusal is a *Refusal. Admission calls it
	// before an attempt exists, for an effect the mandate admits or escalates,
	// so effect.Invocation names the tenant, the workspace and the requester
	// only. A refused effect is stored nowhere; a key that already names an
	// attempt is not prepared again.
	Prepare(ctx context.Context, creds TokenSource, effect Effect) (*Preparation, error)
	// Dispatch performs the effect once. permitArgumentDigest is the permit's
	// argument_digest; the adapter refuses unless it is SHA-256 of
	// effect.Arguments. Dispatch never retries a write whose outcome it cannot
	// tell; it answers DispatchIndefinite and leaves the outcome to Observe.
	Dispatch(ctx context.Context, creds TokenSource, effect Effect, permitArgumentDigest []byte) DispatchResult
	// Observe reads the provider state back and compares it with the effect.
	// It changes nothing at the provider and may be called any number of times.
	Observe(ctx context.Context, creds TokenSource, effect Effect) ObserveResult
}

// Assessor is an Adapter whose effects spend something a limit counts, or must
// not happen twice. Assess reads the effect's type, target and arguments and
// nothing else, so it judges the signed bytes and every replay gets the same
// answer. A refusal is a *Refusal.
type Assessor interface {
	Assess(effect Effect) (Assessment, error)
}

// Assessment is what Assess reads from an effect.
type Assessment struct {
	// Quote is what the effect spends. Each amount replaces whatever the caller
	// quoted for its unit. A money effect quotes one unit: a mandate's approval
	// threshold adds the units of a quote together.
	Quote []Amount
	// Distinct is what the effect reaches, for limits on how many different
	// ones there may be, such as recipients. Each replaces the value the caller
	// stated for its unit.
	Distinct []Distinct
	// OnceKey names the act in the world, for example a payment and the amount
	// refunded from it so far. Of one tenant and effect type, no two attempts
	// that are open, unknown or succeeded carry the same key, whatever their
	// work items. Empty where a repeat is harmless. A release that changes how a
	// key is written frees every key held under the old form.
	OnceKey string
}

// Distinct is one value a distinct-value limit counts.
type Distinct struct {
	Unit, Value string
}

// TokenSource yields the credential for one provider call, for example a
// GitHub App installation token minted by the gateway's connection custody.
// The adapter asks for it on every operation and never stores it.
//
// In a dispatch it is also how a stop reaches an act that is under way: the
// gateway reads the stops again each time and gives nothing for an act that one
// covers. So a Dispatch that reads before it writes asks again right before each
// write, and does not write without an answer.
type TokenSource interface {
	Token(ctx context.Context) (string, error)
}

// NoCredential is the refusal for a TokenSource that gave nothing: its own
// reason if it is a *Refusal, else a rejected credential, described by detail and
// never by err, which may hold what no caller should read.
func NoCredential(err error, detail string) *Refusal {
	if why, ok := errors.AsType[*Refusal](err); ok {
		return why
	}
	return Refuse(contracts.ReasonProviderCredentialRejected, "%s", detail)
}

// Effect is the admitted effect: EffectDescriptor's three fields. Arguments
// are the exact bytes the permit's argument_digest covers.
type Effect struct {
	EffectType string
	Target     string
	Arguments  []byte
	// Invocation is gateway-owned execution context, never effect arguments.
	// Prepare receives the authenticated scope alone: no attempt, permit or
	// claim exists yet. Dispatch receives it whole, only after the single-use
	// claim commits. Observe reconstructs it from the same persisted permit; it
	// grants no new dispatch.
	Invocation *Invocation `json:"-"`
}

// Invocation binds adapter accounting and recovery to the authenticated scope
// and original committed claim. It is an in-process gateway contract, not a
// caller-constructible wire grant or a replacement for the argument digest.
type Invocation struct {
	TenantID, WorkspaceID, AttemptID, PermitID, ClaimID string
	RequesterPrincipalID                                string
	ExpiresAt                                           time.Time
	// Quote is the admitted resource quote, read under the gateway claim lock.
	Quote []Amount
}

// Idempotency is how a repeated dispatch behaves (§9.1).
type Idempotency string

const (
	IdempotentYes         Idempotency = "yes"
	IdempotentNo          Idempotency = "no"
	IdempotentConditional Idempotency = "conditional"
)

// Observability is how far Observe can establish the outcome (§9.1).
type Observability string

const (
	ObservableYes     Observability = "yes"
	ObservablePartial Observability = "partial"
	ObservableNo      Observability = "no"
)

// Mediation is whether the gateway is the only path to the effect (§9.1).
type Mediation string

const (
	MediationEnforced     Mediation = "enforced"
	MediationObservedOnly Mediation = "observed-only"
)

// Reversibility is whether the effect can be undone (§9.1). An operation
// that writes nothing has nothing to reverse.
type Reversibility string

const (
	ReversibleYes           Reversibility = "yes"
	ReversibleNo            Reversibility = "no"
	ReversibleNotApplicable Reversibility = "not applicable"
)

// RiskClass is the effect type's risk class, as the proto's RiskClass names
// it in lower case.
type RiskClass string

const (
	RiskLow          RiskClass = "low"
	RiskMedium       RiskClass = "medium"
	RiskHigh         RiskClass = "high"
	RiskIrreversible RiskClass = "irreversible"
)

// Declaration is one operation's §9.1 declaration.
type Declaration struct {
	// ProjectionTextField receives canonical text within the audience fixed by
	// Target and the other signed arguments. Empty disables computed releases.
	ProjectionTextField string `json:"-"`

	EffectType string
	RiskClass  RiskClass
	Idempotent Idempotency
	Observable Observability
	Reversible Reversibility
	Mediation  Mediation
	// ActivityTrail is whether this adapter version reconciles the provider's
	// activity feed against the log (rev 3.4 §9.1, §5.4).
	ActivityTrail bool
	// Notes qualifies the declaration in one or two sentences.
	Notes string

	// The rest is the effect type's entry in the catalog that
	// AuthorityAdminService.ListEffectTypes serves. An adapter that leaves it
	// empty is listed without a schema, and never as grantable.

	// TargetForm is the form of Effect.Target, for example
	// "github.com/{owner}/{repo}".
	TargetForm string
	// Description is one or two sentences on what the effect does.
	Description string
	// ArgumentSchema is the JSON Schema (draft 2020-12) of the effect's
	// arguments, as UTF-8 JSON. It is closed: the gateway refuses what it does
	// not allow.
	ArgumentSchema []byte
	// ResultSchemaID and ResultSchema declare a composition-owned, versioned
	// JSON result. Both must be present together. They are compiled once by
	// the gateway, never accepted from an effect's arguments or observation.
	ResultSchemaID string
	ResultSchema   []byte
	// RequiresDisclosurePolicy marks a result whose target must have an operator-defined disclosure rule before its bytes can be released.
	RequiresDisclosurePolicy bool
	// Grantable is whether a mandate may grant the effect type. It is false for
	// the gateway's own authority effects (helm.authority.*).
	Grantable bool
	// Quote is the fixed resource cost of one effect. It is declared by the
	// gateway adapter, never by an MCP caller, and is stable across replay.
	// Dynamic-price effects use their dedicated gateway route instead.
	Quote []Amount
	// Internal marks a write that changes only the composing Control Plane's
	// own rows (its work items, for example helm.work.*), never a provider or
	// the outside world. An authority plan at stage draft may grant an
	// internal write and no other (helm-tracker#334). The composition that
	// declares the effect type sets it; nothing in a request does.
	Internal bool
	// PerEpisode marks an Internal write that is one try's own statement about
	// itself, for example its report. The same words from another try of the
	// work are another statement, not a repeat of the first. The composition
	// that applies the write must bound it itself; the gateway refuses the mark
	// on any write that is not Internal.
	PerEpisode bool
}

// Writes reports whether the effect is a write: anything whose Reversible is
// not "not applicable". An operation that writes nothing has nothing to
// reverse, so a read declares ReversibleNotApplicable.
func (d Declaration) Writes() bool { return d.Reversible != ReversibleNotApplicable }

// OwnToEpisode reports whether the same call from another try (episode) of a
// work item is a call of its own: a read, which writes nothing and may be
// repeated freely, or a write declared PerEpisode. Everything else, an
// undeclared effect type included, is done once for the work, whoever asks. A
// model call writes nothing either, but its repeat is conditional: it costs.
func (d Declaration) OwnToEpisode() bool {
	return d.EffectType != "" && (d.PerEpisode || !d.Writes() && d.Idempotent == IdempotentYes)
}

// Catalog is the declarations of every effect type a gateway performs, by
// effect type: what admission holds once every adapter is composed.
type Catalog map[string]Declaration

// CatalogBinder is implemented by an adapter that judges an effect against the
// declarations of the other effect types the gateway performs: the authority
// plan adapter holds a plan's stage to what its grants are (draft grants no
// write). admission.New hands it the catalog it built from every configured
// adapter, once, before it serves anything. An adapter that was never bound
// judges every effect type as undeclared.
type CatalogBinder interface {
	BindCatalog(Catalog)
}

// Amount is one quote entry, as the proto's ResourceAmount.
type Amount struct {
	Unit   string
	Amount int64
}

// Preparation is what Prepare resolved.
type Preparation struct {
	Declaration Declaration
	// Target is the validated target, unchanged.
	Target string
	// Quote is the adapter's quote for the effect.
	Quote []Amount
	// Resolved names provider facts the preconditions read, for example
	// "default_branch".
	Resolved map[string]string
}

// DispatchStatus is how far a dispatch got.
type DispatchStatus string

const (
	// DispatchSent: the provider accepted the effect's write, or already
	// holds the object the write would create (a ref, an open pull request),
	// which the adapter never overwrites. The attempt is DISPATCHED and
	// Observe establishes the outcome: SUCCEEDED if the object is this
	// effect, FAILED with READBACK_MISMATCH if it is not.
	DispatchSent DispatchStatus = "SENT"
	// DispatchNotSent: the adapter refused, or the provider refused, before
	// any write that could take effect. The effect certainly did not happen:
	// the gateway records OBSERVED(FAILED) with Reason and releases the
	// reservation. It is never UNKNOWN.
	DispatchNotSent DispatchStatus = "NOT_SENT"
	// DispatchIndefinite: the effect may have happened. The attempt is
	// UNKNOWN; Observe reconciles it, and it is never dispatched again.
	DispatchIndefinite DispatchStatus = "INDEFINITE"
)

// DispatchResult is Dispatch's answer.
type DispatchResult struct {
	Status DispatchStatus
	// Reason is empty for DispatchSent.
	Reason contracts.ReasonCode
	Detail string
}

// Outcome is what an observation shows, as the proto's EffectOutcome.
type Outcome string

const (
	OutcomeSucceeded Outcome = "SUCCEEDED"
	OutcomeFailed    Outcome = "FAILED"
	// OutcomeUnknown: the read-back was inconclusive (EFFECT_OUTCOME_UNSPECIFIED).
	OutcomeUnknown Outcome = "UNKNOWN"
)

// ObserveResult is Observe's answer. Observation is set when the outcome is
// established (SUCCEEDED or FAILED) and nil when it is UNKNOWN.
type ObserveResult struct {
	Outcome     Outcome
	Reason      contracts.ReasonCode
	Detail      string
	Observation *Observation
	// Absent is set on a FAILED that rests only on the object the effect
	// creates not being found (no ref, no pull request). A write still in
	// flight at the provider can make it appear later, so the gateway takes
	// it as inconclusive until the attempt's dispatch fence has passed. A
	// FAILED with Absent unset found an object that contradicts the effect.
	Absent bool
}

// Observation mirrors helm.gateway.v1.Observation without result_ref, which
// the gateway assigns when it stores the result. Exactly one typed result is
// set, the one the effect type defines.
type Observation struct {
	Source     string
	TrustClass string
	// EvidenceDigest is SHA-256 over the provider bytes the read-back used.
	EvidenceDigest    []byte
	ObservedAt        time.Time
	GitHubPullRequest *GitHubPullRequestResult
	GitHubBranch      *GitHubBranchResult
	GitHubRepository  *GitHubRepositoryResult
	// Artifact carries an effect's declared JSON result using HELM's existing
	// canonical content model. Its schema and bytes are validated before any
	// outcome or result_ref is recorded.
	Artifact *interfaces.Artifact
}

// GitHubPullRequestResult mirrors helm.gateway.v1.GitHubPullRequestResult;
// the JSON names are the proto field names, and TestResultTypesMirrorTheProto
// keeps them in step.
type GitHubPullRequestResult struct {
	URL            string `json:"url"`
	Number         int64  `json:"number"`
	NodeID         string `json:"node_id"`
	HeadRef        string `json:"head_ref"`
	HeadSHA        string `json:"head_sha"`
	BaseRef        string `json:"base_ref"`
	Draft          bool   `json:"draft"`
	State          string `json:"state"`
	Merged         bool   `json:"merged,omitempty"`
	MergeCommitSHA string `json:"merge_commit_sha,omitempty"`
}

// GitHubBranchResult mirrors helm.gateway.v1.GitHubBranchResult.
type GitHubBranchResult struct {
	Ref         string `json:"ref"`
	CommitSHA   string `json:"commit_sha"`
	BaseSHA     string `json:"base_sha"`
	FilesDigest []byte `json:"files_digest"`
}

// GitHubRepositoryResult mirrors helm.gateway.v1.GitHubRepositoryResult. The
// branch fields are set only when the effect asked for a branch.
type GitHubRepositoryResult struct {
	DefaultBranch    string `json:"default_branch"`
	DefaultBranchSHA string `json:"default_branch_sha"`
	Branch           string `json:"branch"`
	BranchSHA        string `json:"branch_sha"`
	BranchExists     bool   `json:"branch_exists"`
}

// Refusal is a definite refusal with its registry reason code.
type Refusal struct {
	Reason contracts.ReasonCode
	Detail string
}

func (r *Refusal) Error() string { return fmt.Sprintf("%s: %s", r.Reason, r.Detail) }

// Refuse builds a *Refusal.
func Refuse(reason contracts.ReasonCode, format string, args ...any) *Refusal {
	return &Refusal{Reason: reason, Detail: fmt.Sprintf(format, args...)}
}

// CheckPermitDigest is the last guard of audit 09-01: it refuses unless
// permitArgumentDigest is SHA-256 of exactly the argument bytes the adapter is
// about to act on. Every adapter calls it before any provider I/O.
func CheckPermitDigest(arguments, permitArgumentDigest []byte) *Refusal {
	if len(permitArgumentDigest) != sha256.Size {
		return Refuse(contracts.ReasonPermitArgumentMismatch, "the permit carries no 32-byte argument digest")
	}
	sum := sha256.Sum256(arguments)
	if !bytes.Equal(sum[:], permitArgumentDigest) {
		return Refuse(contracts.ReasonPermitArgumentMismatch, "the arguments are not the bytes the permit admitted")
	}
	return nil
}

// Package admission is the effect gateway's admission transaction (HELM-751
// s2, ADR-0001 §1): Propose, and the reads of attempts and their content.
// dispatch.go adds the dispatch claim, Dispatch and Observe (s3).
//
// Propose is one PostgreSQL transaction at READ COMMITTED, bound to the
// token's tenant through app.current_tenant under forced row security:
//
//  1. idempotency first: the attempt is inserted with ON CONFLICT DO NOTHING
//     on (tenant, idempotency key); the same key with the same request digest
//     returns the stored attempt untouched, a different digest is a conflict;
//  2. the mandate is resolved from the token's principal, the effect type and
//     the target (HELM-750 s2b; a mandate_id in the request only selects). The
//     gateway's own authority plans (helm.authority.provision.v1 and narrow.v1)
//     have none: authority for a plan is the approval of its exact bytes;
//  3. authority rows are locked FOR SHARE in the global order: the tenant
//     control row, the principals of the chain (requester, holders,
//     delegators) by id, the mandates root to leaf, the effect-type row, the
//     limits by id;
//  4. stops are read in a statement after those locks;
//  5. counters are created on demand and locked FOR UPDATE in
//     (limit_id, bucket_start) order;
//  6. Decide runs (pure), and the transaction records ADMITTED with a
//     conditional hold and a permit, DENIED, or ESCALATED with approval digest
//     v1;
//  7. the decision's signed receipt is appended to the workspace's receipt
//     chain (receipts.go), whose row is the last row lock the transaction
//     takes on a pre-existing row.
//
// The package imports no legacy kernel runtime (guardian, proxy, mcp,
// executor); boundary_test.go holds that, so it can move to its own repo.
package admission

// quantum_posture: admission computes SHA-256 request digests and records each
// decision with a classical Ed25519 receipt.v5 signature (receipts.go); no
// hybrid or post-quantum protection is provided or claimed.

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/contracts"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters/github"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters/provision"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/effectargs"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/kernel/authority"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/kernel/authority/mandates"
)

// Code classifies an error the way the wire contract does.
type Code int

const (
	CodeInvalidArgument Code = iota + 1
	CodePermissionDenied
	CodeNotFound
	CodeAlreadyExists
	CodeFailedPrecondition
)

// Error is a refusal the caller can act on. Anything else is a transient
// failure of the gateway.
type Error struct {
	Code    Code
	Reason  contracts.ReasonCode
	Message string
}

func (e *Error) Error() string { return e.Message }

func refuse(code Code, reason contracts.ReasonCode, format string, args ...any) *Error {
	return &Error{Code: code, Reason: reason, Message: fmt.Sprintf(format, args...)}
}

var errNotFound = refuse(CodeNotFound, "", "no such attempt")

// Caller is the identity a verified token carries (R9, ADR-0005). Nothing in
// a request body sets it.
type Caller struct {
	TenantID    string
	WorkspaceID string
	PrincipalID string
	// ActorID is the token's act.sub: the workload that carries a
	// principal's call. Empty for a direct call.
	ActorID string
	// Episode is the token's helm_episode claim, verified: the bounded worker
	// run the token was minted for. Nil for every other token. It is the only
	// source of an attempt's episode: Propose records it, and a caller that has
	// one proposes under its work item and reads only its own episode's
	// attempts.
	Episode *Episode
	// Continuation is a signed successor-only grant for exact predecessor
	// attempts. It never changes the episode used for a new proposal.
	Continuation *Continuation
	// Reassignment is a reference to a live Kernel-owned retained-result grant.
	// The signed claim alone does not authorize a predecessor read or replay.
	Reassignment *Reassignment
}

// Episode is a worker token's helm_episode claim (jwks.EpisodeClaim), and what
// an attempt records of it. The work item is the attempt's case_id.
type Episode struct {
	EpisodeID  string
	WorkItemID string
	// Profile is worker or executor, derived from the verified listener token.
	// Empty is treated as worker for existing internal callers.
	Profile string
	// OrganizationVersionID is empty when the token names none.
	OrganizationVersionID string
}

// ProposeInput is a ProposeRequest.
type ProposeInput struct {
	projection        string // set only after resolving an owner-authorized computation
	IdempotencyKey    string
	MandateID         string
	CommitmentID      string
	CaseID            string
	EffectType        string
	Target            string
	Arguments         []byte
	Quote             []Amount
	Distinct          []DistinctValue
	ApprovalExpiresAt *time.Time
	// Set only by ProposeWorkEffect after validating and canonicalizing the
	// intent. It is not a caller-supplied transport field or read privilege.
	workEffect bool
	// Set only by prepareWork, from the adapter's declaration, and by
	// bindListedRead: the episode that the work effect's identity holds too, or
	// "" for an act, which is done once for the work.
	identityEpisode string
	// Set only by proposing, once the effect's adapter has read the provider.
	prepared bool
	// Set only for a lift that a service asked for: like a plan, it has no mandate.
	mandateFree bool
	// Set only by assess: the digest of the act's once-key, or nil.
	onceDigest []byte
	// Set only by assess: what the adapter read that the effect spends.
	assessed []adapters.Amount
}

// MaxTransaction is the longest a gateway database transaction may run. Every
// transaction runs under a context this long, so the driver cancels whatever
// it is waiting for and rolls it back. ListAttempts relies on it: an attempt's
// updated_at is the time its transaction began, so a listing is final for the
// times before its settled_before, which lies further back than this.
const MaxTransaction = 2 * time.Minute

// Config tunes admission. Zero values take the defaults.
type Config struct {
	// ProjectionDirectory is a read-only mount for signed descriptors and immutable snapshots.
	ProjectionDirectory string
	// PermitTTL is how long an issued permit stays claimable, unless a mandate it
	// rests on ends before. Default 10m.
	PermitTTL time.Duration
	// ApprovalWindow bounds how long an escalation stays pending; a
	// requested approval_expires_at is clamped to it. Default 24h.
	ApprovalWindow time.Duration
	// DispatchTimeout bounds one adapter Prepare, Dispatch or Observe. The
	// dispatch fence (dispatch_deadline) is the claim time plus this plus a
	// minute. Default 2m.
	DispatchTimeout time.Duration
	// BoundGitHubPublishReadback keeps synchronous pull-request dispatch and
	// automatic provider observation within the same network time budget.
	BoundGitHubPublishReadback bool
	// DispatchGrace is added to DispatchTimeout for the fence: a provider can
	// still apply a write shortly after the gateway stopped waiting for it.
	// Default 1m.
	DispatchGrace time.Duration
	// Adapters perform the effect types they declare (§9.1). An effect type
	// no adapter declares is not dispatched.
	Adapters []adapters.Adapter
	// Credentials is the connection custody the adapters take provider
	// credentials from (R8). Nil: every dispatch is NOT_SENT for want of one.
	Credentials Credentials
	// Jobs enqueues the escalation-expiry and reconciliation jobs in the
	// transaction that makes them due (TA §6.2). helm-gateway serve always
	// sets it; nil enqueues nothing, for tests of admission alone.
	Jobs Enqueuer
	// Fences are the connections kept for stops and recovery fences, so that
	// one never waits for a connection behind the acts it ends. Default: the
	// service's own.
	Fences *sql.DB
	// MaxTransaction bounds every database transaction the service runs (a
	// provider call is never inside one). Default the package's MaxTransaction,
	// 2m; a test may set a shorter one.
	MaxTransaction time.Duration
	// ReceiptSigner signs the receipt every decision is recorded with. It is
	// required: New refuses a nil signer and one that does not produce
	// classical Ed25519 receipt.v5 signatures (CheckReceiptSigner).
	ReceiptSigner ReceiptSigner
	// OwnerAssertionRequired is HELM_GATEWAY_OWNER_ASSERTION_REQUIRED
	// (helm-tracker#334). On, every approval, whatever the effect's risk
	// class, needs the approver's own verified passkey assertion: a decide
	// token or a step-up proof, which the Control Plane's issuer signs, does
	// not take its place. Off, the default until the Control Plane migrates, a
	// step-up proof satisfies step-up too, and an effect that needs no step-up
	// is approved by the decide token. A connect link needs the assertion of the
	// person who connects the account in the same way (SpendConnectConsent). An
	// assertion that is present is verified either way.
	OwnerAssertionRequired bool
	// OwnerOrigins is the operator's exact WebAuthn origin allowlist. Empty
	// accepts only https://<credential rp_id>. Never populated from a request.
	OwnerOrigins []string
	// DisclosureRules are trusted operator policy, indexed by resource.
	DisclosureRules []DisclosureRule
	// PolicyGeneration pins this replica to an operator-installed generation. Zero selects the initial generation.
	PolicyGeneration int64
}

// Service runs admission over one database. It holds no tenant data: the
// only state it keeps is compiled mandate conditions, keyed by the digest of
// their text.
type Service struct {
	db       *sql.DB
	cfg      Config
	adapters map[string]adapters.Adapter
	// catalog is every configured adapter's declarations, by effect type: what
	// a plan's stage is judged from (provision.CheckStage).
	catalog         adapters.Catalog
	fixedQuotes     map[string][]adapters.Amount
	argumentSchemas map[string]*adapters.ArgumentSchema
	resultSchemas   map[string]*adapters.ResultSchema

	policyBinding string
	// passkeysRequired: this process has checked its database account and
	// recorded the setting in the database.
	passkeysRequired atomic.Bool
	disclosureRules  []disclosureRecord
	conditions       sync.Map // [32]byte -> *authority.Snapshot

	acts, fences, reads, checks *lane
}

// New returns a Service over db, whose schema Migrate has created.
func New(db *sql.DB, cfg Config) (*Service, error) {
	if db == nil {
		return nil, errors.New("admission requires a database")
	}
	if cfg.ReceiptSigner == nil {
		return nil, errors.New("admission requires a receipt signer: every decision is recorded with a signed receipt")
	}
	if err := CheckReceiptSigner(cfg.ReceiptSigner); err != nil {
		return nil, fmt.Errorf("admission receipt signer: %w", err)
	}
	if err := CheckOwnerOrigins(cfg.OwnerOrigins); err != nil {
		return nil, err
	}
	cfg.OwnerOrigins = append([]string(nil), cfg.OwnerOrigins...)
	if cfg.PermitTTL <= 0 {
		cfg.PermitTTL = 10 * time.Minute
	}
	if cfg.ApprovalWindow <= 0 {
		cfg.ApprovalWindow = 24 * time.Hour
	}
	if cfg.DispatchTimeout <= 0 {
		cfg.DispatchTimeout = 2 * time.Minute
	}
	if cfg.DispatchGrace <= 0 {
		cfg.DispatchGrace = time.Minute
	}
	if cfg.Fences == nil {
		cfg.Fences = db
	}
	if cfg.MaxTransaction <= 0 {
		cfg.MaxTransaction = MaxTransaction
	}
	byType := map[string]adapters.Adapter{}
	catalog := adapters.Catalog{}
	fixedQuotes := map[string][]adapters.Amount{}
	argumentSchemas := map[string]*adapters.ArgumentSchema{}
	resultSchemas := map[string]*adapters.ResultSchema{}
	for _, a := range cfg.Adapters {
		for _, d := range a.Declarations() {
			if _, dup := byType[d.EffectType]; dup {
				return nil, fmt.Errorf("two adapters declare %s", d.EffectType)
			}
			if d.PerEpisode && (!d.Internal || !d.Writes()) {
				return nil, fmt.Errorf("%s is declared per episode, but it is not an internal write", d.EffectType)
			}
			byType[d.EffectType] = a
			catalog[d.EffectType] = d
			argumentSchema, err := adapters.CompileArgumentSchema(d)
			if err != nil {
				return nil, fmt.Errorf("%s argument contract: %w", d.EffectType, err)
			}
			argumentSchemas[d.EffectType] = argumentSchema
			seenUnits := map[string]bool{}
			for _, q := range d.Quote {
				if !unitPattern.MatchString(q.Unit) || q.Amount <= 0 || seenUnits[q.Unit] {
					return nil, fmt.Errorf("%s has an invalid fixed quote for %q", d.EffectType, q.Unit)
				}
				seenUnits[q.Unit] = true
			}
			fixedQuotes[d.EffectType] = append([]adapters.Amount(nil), d.Quote...)
			resultSchema, err := adapters.CompileResultSchema(d)
			if err != nil {
				return nil, fmt.Errorf("%s result contract: %w", d.EffectType, err)
			}
			if resultSchema != nil && fixedResultKind(d.EffectType) != "" {
				return nil, fmt.Errorf("%s already has a fixed result contract", d.EffectType)
			}
			resultSchemas[d.EffectType] = resultSchema
		}
	}
	// An adapter that judges effects against the others' declarations (the
	// authority plan adapter: a plan's stage) is handed them now, once every
	// adapter is known.
	for _, a := range cfg.Adapters {
		if binder, ok := a.(adapters.CatalogBinder); ok {
			binder.BindCatalog(catalog)
		}
	}
	disclosureRules, err := compileDisclosureRules(cfg.DisclosureRules)
	if err != nil {
		return nil, err
	}
	binding, err := policyBinding(cfg.PolicyGeneration, disclosureRules, cfg.OwnerAssertionRequired)
	if err != nil {
		return nil, err
	}
	s := &Service{db: db, cfg: cfg, policyBinding: binding, disclosureRules: disclosureRules, adapters: byType, catalog: catalog, fixedQuotes: fixedQuotes, argumentSchemas: argumentSchemas, resultSchemas: resultSchemas}
	s.acts, s.fences, s.reads, s.checks = newLanes(db, cfg.Fences)
	return s, nil
}

// inTenant runs fn in one READ COMMITTED transaction bound to tenantID, and
// aborts it at Config.MaxTransaction. It shares its place in the tenant's queue
// with every other one.
func (s *Service) inTenant(ctx context.Context, tenantID string, fn func(*sql.Tx) error) error {
	return s.begin(ctx, s.acts, tenantID, fn)
}

// Act runs fn as an act of the tenant for another package, as inTenant does. What
// connects an account is one.
func (s *Service) Act(ctx context.Context, tenantID string, fn func(*sql.Tx) error) error {
	return s.inTenant(ctx, tenantID, fn)
}

// fencingTenant is inTenant for a transaction that ends what acts may do, such
// as a stop. It takes its place in the queue alone. check runs before it, in a
// read of its own that waits for nobody: whoever may not end anything, or asks
// again for what is done, holds no act off.
func (s *Service) fencingTenant(ctx context.Context, tenantID string, check func(*sql.Tx) (done bool, err error), fn func(*sql.Tx) error) error {
	var done bool
	err := s.begin(ctx, s.checks, tenantID, func(tx *sql.Tx) (err error) {
		done, err = check(tx)
		return err
	})
	if err != nil || done {
		return err
	}
	return s.begin(ctx, s.fences, tenantID, fn)
}

// readingTenant is inTenant for a read of several statements that must agree:
// all of them see one snapshot. It stands in no queue.
func (s *Service) readingTenant(ctx context.Context, tenantID string, fn func(*sql.Tx) error) error {
	return s.begin(ctx, s.reads, tenantID, fn)
}

// begin is the one place a gateway transaction begins, and the context it
// begins under ends at Config.MaxTransaction: the driver watches it for the
// life of the transaction, cancels the statement in flight and rolls back,
// whichever context fn's own statements were given.
func (s *Service) begin(ctx context.Context, l *lane, tenantID string, fn func(*sql.Tx) error) error {
	ctx, cancel := context.WithTimeout(ctx, s.cfg.MaxTransaction)
	defer cancel()
	release, err := l.slots.Hold(ctx, tenantID)
	if err != nil {
		return err
	}
	defer release()
	tx, err := l.db.BeginTx(ctx, &l.opts)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `SELECT set_config('app.current_tenant', $1, true), set_config('helm_gateway.policy_binding', $2, true)`, tenantID, s.policyBinding); err != nil {
		return err
	}
	if l.enter != nil {
		if err := l.enter(ctx, tx, tenantID); err != nil {
			return err
		}
	}
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit()
}

// Propose admits one effect. It returns the attempt as created or as stored,
// and whether the idempotency key already named this request.
func (s *Service) Propose(ctx context.Context, caller Caller, in ProposeInput) (Attempt, bool, error) {
	if err := checkCaller(caller); err != nil {
		return Attempt{}, false, err
	}
	if s.cfg.ProjectionDirectory != "" && caller.PrincipalID == projectionPrincipal {
		if !strings.HasPrefix(in.IdempotencyKey, projectionPrefix) {
			return Attempt{}, false, projectionRefusal()
		}
		return s.proposeProjection(ctx, caller, in)
	}
	if in.EffectType == effectargs.AuthorityLift {
		return Attempt{}, false, refuse(CodeInvalidArgument, contracts.ReasonSchemaViolation,
			"helm.authority.lift is proposed through Lift, which writes its arguments from the ledger")
	}
	in, err := bindEpisode(caller.Episode, in)
	if err != nil {
		return Attempt{}, false, err
	}
	args, err := validateProposal(in)
	if err != nil {
		return Attempt{}, false, err
	}
	if err := s.validateArgumentSchema(in); err != nil {
		return Attempt{}, false, err
	}
	if in, err = s.assess(in); err != nil {
		return Attempt{}, false, err
	}
	if err := s.requireFixedQuote(in); err != nil {
		return Attempt{}, false, err
	}
	var attemptID string
	var existing bool
	var workAttempt Attempt
	err = s.proposing(ctx, caller, &in, func(tx *sql.Tx) error {
		if in.workEffect {
			var activeAgent bool
			if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM authority_principals
				WHERE tenant_id = $1 AND principal_id = $2 AND kind = 'agent' AND status = 'active')`,
				caller.TenantID, caller.PrincipalID).Scan(&activeAgent); err != nil {
				return err
			}
			if !activeAgent {
				return refuse(CodePermissionDenied, contracts.ReasonPrincipalInactive, "a work effect requires an active agent principal")
			}
		}
		if err := bindListedRead(ctx, tx, caller, &in); err != nil {
			return err
		}
		var err error
		attemptID, existing, err = s.proposeTx(ctx, tx, caller, in, args)
		if err != nil || !in.workEffect {
			return err
		}
		workAttempt, err = loadAttemptScoped(ctx, tx, caller, attemptID, caller.Episode.WorkItemID, workEffectDigest(caller, in))
		if err != nil {
			return err
		}
		if err := refuseReplay(caller, workAttempt); err != nil {
			return err
		}
		if existing {
			return s.discloseAttempt(ctx, tx, caller, workAttempt, workAttempt.LatestObservation != nil)
		}
		return nil
	})
	if err != nil {
		return Attempt{}, false, err
	}
	if in.workEffect {
		return workAttempt, existing, nil
	}
	attempt, err := s.Get(ctx, caller, attemptID)
	return attempt, existing, err
}

// requireFixedQuote prevents an API caller from omitting or lowering the
// adapter-owned charge. Additional units may be required by a mandate's sum
// limits; their validation remains in the admission transaction.
func (s *Service) requireFixedQuote(in ProposeInput) error {
	for _, fixed := range s.fixedQuotes[in.EffectType] {
		found := false
		for _, quoted := range in.Quote {
			if quoted.Unit != fixed.Unit {
				continue
			}
			found = true
			if quoted.Amount != fixed.Amount {
				return refuse(CodeInvalidArgument, contracts.ReasonSchemaViolation,
					"quote for %s must be the adapter's fixed %d %s", in.EffectType, fixed.Amount, fixed.Unit)
			}
		}
		if !found {
			return refuse(CodeInvalidArgument, contracts.ReasonSchemaViolation,
				"quote for %s must include the adapter's fixed %d %s", in.EffectType, fixed.Amount, fixed.Unit)
		}
	}
	return nil
}

// proposeTx is Propose's transaction body, in tx: the attempt ID, and whether
// the idempotency key already named this request.
func (s *Service) proposeTx(ctx context.Context, tx *sql.Tx, caller Caller, in ProposeInput, args map[string]any) (string, bool, error) {
	digest := requestDigest(caller, in)
	var attemptID string
	var provisioned bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM authority_tenants WHERE tenant_id = $1)`,
		caller.TenantID).Scan(&provisioned); err != nil {
		return "", false, err
	}
	if !provisioned {
		return "", false, refuse(CodePermissionDenied, contracts.ReasonTenantIsolation, "the token's tenant has no authority rows in this gateway")
	}
	if in.workEffect {
		if err := fenceWorkEffect(ctx, tx, caller); err != nil {
			return "", false, err
		}
	} else if caller.Episode != nil && in.EffectType != effectargs.ModelInference {
		if err := lockWork(ctx, tx, caller); err != nil {
			return "", false, err
		}
	}
	id, err := uuid.NewV7()
	if err != nil {
		return "", false, err
	}
	argumentDigest := sha256.Sum256(in.Arguments)
	targetDigest := sha256.Sum256([]byte(in.Target))
	quote, err := json.Marshal(nonNil(in.Quote))
	if err != nil {
		return "", false, err
	}
	distinct, err := json.Marshal(distinctJSON(in.Distinct))
	if err != nil {
		return "", false, err
	}
	// The episode is the verified claim's and nothing else's: the attempt row
	// records it with itself, and nothing ever changes it.
	var episodeID, organizationVersionID, episodeProfile string
	if e := caller.Episode; e != nil {
		episodeID, organizationVersionID = e.EpisodeID, e.OrganizationVersionID
		episodeProfile = e.Profile
		if episodeProfile == "" {
			episodeProfile = "worker"
		}
	}
	// Migration 11 fences older model gateways at INSERT. Their binaries omit
	// this column and retain its default of 1; this binary writes protocol 2.
	modelWriterProtocol := 1
	if in.EffectType == effectargs.ModelInference {
		modelWriterProtocol = 2
	}
	// An attempt that certainly failed, or that the gateway denied, answers for
	// no one: a stop ends and a budget starts again. The same work asked again is
	// a new attempt, numbered after the failed ones.
	if in.workEffect {
		var failed int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM authority_effect_attempts
			WHERE tenant_id = $1 AND request_digest = $2 AND (certainly_failed OR state = 'DENIED')`, caller.TenantID, digest).Scan(&failed); err != nil {
			return "", false, err
		}
		if failed > 0 {
			in.IdempotencyKey += ":" + strconv.Itoa(failed)
		}
	}
	// 1. Idempotency first. A duplicate never locks or changes anything.
	err = tx.QueryRowContext(ctx, `INSERT INTO authority_effect_attempts
			(tenant_id, attempt_id, workspace_id, idempotency_key, request_digest, requester_principal_id,
			 requester_actor_id, commitment_id, case_id, effect_type, target, target_digest, argument_digest, quote,
			 distinct_values, episode_id, organization_version_id, model_writer_protocol, episode_profile, state)
		VALUES ($1, $2, $3, $4, $5, $6, $7, NULLIF($8, ''), NULLIF($9, ''), $10, $11, $12, $13, $14, $15,
			NULLIF($16, ''), NULLIF($17, ''), $18, NULLIF($19, ''), 'PROPOSED')
		ON CONFLICT (tenant_id, idempotency_key) DO NOTHING
		RETURNING attempt_id`,
		caller.TenantID, id, caller.WorkspaceID, in.IdempotencyKey, digest, caller.PrincipalID, caller.ActorID,
		in.CommitmentID, in.CaseID, in.EffectType, in.Target, targetDigest[:], argumentDigest[:], quote, distinct,
		episodeID, organizationVersionID, modelWriterProtocol, episodeProfile).Scan(&attemptID)
	if errors.Is(err, sql.ErrNoRows) {
		var stored []byte
		if err := tx.QueryRowContext(ctx, `SELECT attempt_id, request_digest FROM authority_effect_attempts
			WHERE tenant_id = $1 AND idempotency_key = $2`, caller.TenantID, in.IdempotencyKey).Scan(&attemptID, &stored); err != nil {
			return "", false, err
		}
		if string(stored) != string(digest) {
			return "", false, refuse(CodeAlreadyExists, contracts.ReasonIdempotencyConflict,
				"the idempotency key was used with a different request")
		}
		if in.workEffect {
			if err := authorizeWorkReplay(ctx, tx, caller, in, attemptID, argumentDigest[:]); err != nil {
				return "", false, err
			}
		}
		return attemptID, true, nil
	}
	if err != nil {
		return "", false, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO authority_attempt_contents (tenant_id, attempt_id, arguments) VALUES ($1, $2, $3)`,
		caller.TenantID, attemptID, in.Arguments); err != nil {
		return "", false, err
	}
	if in.EffectType == effectargs.GitHubPullRequestCreateDraft || in.EffectType == effectargs.GitHubPullRequestCreate {
		if err := checkBranchAttempt(ctx, tx, caller, in); err != nil {
			return "", false, err
		}
	}
	return attemptID, false, s.admit(ctx, tx, caller, in, args, attemptID, argumentDigest[:], targetDigest[:], nil, "PROPOSED")
}

// lockedAuthority is what step 3 locked, with the versions a permit records.
type lockedAuthority struct {
	versions        []AuthorityVersion
	principalFound  bool
	principalActive bool
	principalKind   string
	approverActive  bool // the approver is an active human
	chain           []mandates.Mandate
	effectTypeFound bool
	riskClass       mandates.RiskClass
	limits          []limitRow
}

type limitRow struct {
	id, unit, measure, window string
	ofTenant                  bool
	value                     int64
	span                      int
	current                   time.Time
	buckets                   []time.Time
}

// admit runs steps 2 to 6 for an attempt in state from: one the caller just
// inserted (PROPOSED), or an ESCALATED one Approve re-admits with its
// approval (ADR-0001 §1 "Approval", §5.5).
func (s *Service) admit(ctx context.Context, tx *sql.Tx, caller Caller, in ProposeInput, args map[string]any,
	attemptID string, argumentDigest, targetDigest []byte, approval *ApprovalState, from string) error {
	var now time.Time
	if err := tx.QueryRowContext(ctx, `SELECT now()`).Scan(&now); err != nil {
		return err
	}
	now = now.UTC()

	// 2. Resolve the mandate from the principal, the effect type and the
	// target. The read is unlocked; the chain is locked below in the global
	// order. A plan effect has none.
	plan := effectargs.IsAuthorityPlan(in.EffectType)
	grant := in.EffectType == effectargs.AuthorityWorkReassignmentGrant
	revoke := in.EffectType == effectargs.AuthorityWorkReassignmentRevoke
	mandateFree := plan || grant || revoke || in.mandateFree
	var leaf uuid.UUID
	var chain []mandates.Mandate
	if !mandateFree {
		var err error
		if leaf, err = resolveMandate(ctx, tx, caller, in); err != nil {
			return err
		}
		if leaf != uuid.Nil {
			if chain, err = mandates.ChainInTx(ctx, tx, caller.TenantID, leaf, false); err != nil {
				return err
			}
		}
	}

	// 3. Authority rows, FOR SHARE, in the global order.
	var approver string
	if approval != nil {
		approver = approval.ApproverID
	}
	auth, err := lockAuthority(ctx, tx, caller, approver, in.EffectType, leaf, chain)
	if err != nil {
		return err
	}
	if caller.Episode != nil {
		if err := allowRecoveryVersion(ctx, tx, caller.TenantID, caller.WorkspaceID, caller.Episode.OrganizationVersionID); err != nil {
			return err
		}
	}
	// What an episode proposed can be approved after its session ended.
	if from == "PROPOSED" {
		if err := requireOpenEpisode(ctx, tx, caller); err != nil {
			return err
		}
	}
	// The adapter's declaration is the floor. A plan raises the class of an
	// effect; one that lists it lower does not take the owner's press away.
	auth.riskClass = mandates.HigherRisk(auth.riskClass, mandates.RiskClass(s.catalog[in.EffectType].RiskClass))
	if auth.principalFound && auth.principalKind == string(mandates.PrincipalHuman) && caller.ActorID == "" {
		return refuse(CodePermissionDenied, contracts.ReasonInsufficientPrivilege,
			"a human principal proposes through the configured workload actor, not directly")
	}
	if mandateFree {
		// The plan's class is its adapter's declaration, not a tenant row.
		if plan {
			declared, _ := provision.DeclaredRisk(in.EffectType)
			auth.riskClass = mandates.RiskClass(declared)
		} else if grant || in.mandateFree {
			auth.riskClass = mandates.RiskIrreversible
		} else {
			auth.riskClass = mandates.RiskMedium
		}
		var refusal *adapters.Refusal
		var err error
		if plan {
			refusal, err = precheckPlan(ctx, tx, caller, in, s.catalog)
		} else if grant {
			refusal, err = precheckReassignmentGrant(ctx, tx, caller, in)
		}
		if err != nil {
			return err
		} else if refusal != nil {
			// A plan the applied plan does not admit: refused at Propose, which
			// leaves no attempt for an approver to be asked about, and denied
			// when Approve re-admits an attempt it had already escalated.
			if from == "PROPOSED" {
				return refusalError(refusal)
			}
			return s.recordDecision(ctx, tx, decisionWrite{tenantID: caller.TenantID, attemptID: attemptID, from: from, state: "DENIED",
				reason: refusal.Reason, risk: string(auth.riskClass), versions: auth.versions, approval: approval})
		}
	}

	// An approval of an effect whose risk is now high, irreversible or an
	// authority change needs step-up, whatever the risk was at escalation:
	// one whose proof decide already used up passes, and otherwise it uses up
	// the proof the approval carries or is refused (STEP_UP_REQUIRED).
	if approval != nil && approval.Approved && !approval.StepUpVerified && needsStepUp(string(auth.riskClass), in.EffectType) {
		if err := s.satisfyStepUp(ctx, tx, caller.TenantID, approval); err != nil {
			return err
		}
	}

	// 4. Stops, read in a statement after the locks were granted.
	stops, err := activeStops(ctx, tx, caller.TenantID, in.EffectType, in.Target, in.Arguments, approver, auth)
	if err != nil {
		return err
	}

	disclosureDenied, err := s.disclosureDecision(ctx, tx, caller, attemptID, in.EffectType, in.Target, false)
	if err != nil {
		return err
	}

	// 5. Counters, FOR UPDATE in (limit_id, bucket_start) order.
	limits := auth.limits
	counters, err := lockCounters(ctx, tx, caller.TenantID, limits, now, in)
	if err != nil {
		return err
	}

	earlier, open, err := s.earlierTryActed(ctx, tx, caller, attemptID, in.EffectType, in.Target)
	if err != nil {
		return err
	}
	// While nobody knows whether the earlier act happened, a person could not
	// tell either: the work asks again once its outcome stands.
	if open && from == "PROPOSED" {
		return refuse(CodeFailedPrecondition, contracts.ReasonIdempotencyConflict,
			"an earlier try of this work asked for an act of this kind on this target, and its outcome is not known yet; ask again when it is")
	}

	decideInput := Input{
		EarlierTryActed:  earlier,
		DisclosureDenied: disclosureDenied,
		Projection:       in.projection,
		Now:              now, PrincipalID: caller.PrincipalID, PrincipalFound: auth.principalFound, PrincipalActive: auth.principalActive,
		EffectType: in.EffectType, EffectTypeFound: auth.effectTypeFound, RiskClass: auth.riskClass,
		Target: in.Target, Args: args, Quote: in.Quote, ActiveStops: stops, Counters: counters.states,
		Approval:    approval,
		MandateFree: mandateFree, PrincipalKind: auth.principalKind,
	}
	for _, m := range auth.chain {
		link := Link{Mandate: m}
		if m.Terms.Condition != "" {
			link.Condition = s.condition(m.Terms.Condition)
		}
		decideInput.Chain = append(decideInput.Chain, link)
	}
	decision := Decide(decideInput)

	// What no limit counts, only the owner's own approval can spend.
	if unit, found := uncounted(in.assessed, limits); found && decision.Verdict == Allow {
		return refuse(CodeFailedPrecondition, contracts.ReasonBudgetError,
			"the effect spends %q, and no sum limit of its mandate counts that unit", unit)
	}
	// The adapter reads the provider before there is an attempt to run or an
	// owner to ask (prepare.go). A model call reads no provider state: the
	// inference endpoint that proposes it has priced it already, and a second
	// transaction on every model call would buy nothing.
	if from == "PROPOSED" && !in.prepared && decision.Verdict != Deny &&
		in.EffectType != effectargs.ModelInference && s.adapters[in.EffectType] != nil {
		return errUnprepared
	}

	// 6. Record the decision.
	var mandate any
	if len(auth.chain) > 0 {
		mandate = leaf
	}
	var risk any
	if auth.effectTypeFound || mandateFree {
		risk = string(auth.riskClass)
	}
	switch decision.Verdict {
	case Allow:
		if err := hold(ctx, tx, caller.TenantID, attemptID, counters.holds, counters.caps); err != nil {
			return err
		}
		for _, d := range counters.distinct {
			if _, err := tx.ExecContext(ctx, `INSERT INTO authority_distinct_values (tenant_id, limit_id, bucket_start, value_digest, attempt_id)
				VALUES ($1, $2, $3, $4, $5) ON CONFLICT DO NOTHING`,
				caller.TenantID, d.key.limitID, d.key.start, d.digest, attemptID); err != nil {
				return err
			}
		}
		// The provider carries out an act until the permit's end, so a permit never
		// outlasts a mandate it rests on.
		expires := now.Add(s.cfg.PermitTTL)
		for _, m := range auth.chain {
			if m.Terms.ValidUntil.Before(expires) {
				expires = m.Terms.ValidUntil
			}
		}
		permitID, err := uuid.NewV7()
		if err != nil {
			return err
		}
		versions, err := json.Marshal(auth.versions)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO authority_permits (tenant_id, permit_id, attempt_id, argument_digest, authority_versions, expires_at)
			VALUES ($1, $2, $3, $4, $5, $6)`,
			caller.TenantID, permitID, attemptID, argumentDigest, versions, expires); err != nil {
			return err
		}
		// A permit nobody uses is cleared when it lapses.
		if err := s.enqueue(ctx, tx, Job{Kind: JobExpire, TenantID: caller.TenantID, WorkspaceID: caller.WorkspaceID,
			AttemptID: attemptID, RunAt: expires}); err != nil {
			return err
		}
		return s.recordDecision(ctx, tx, decisionWrite{tenantID: caller.TenantID, attemptID: attemptID, from: from, state: "ADMITTED",
			mandate: mandate, risk: risk, once: in.onceDigest, versions: auth.versions, permitID: permitID.String(), approval: approval})
	case Escalate:
		expires := now.Add(s.cfg.ApprovalWindow)
		if in.ApprovalExpiresAt != nil && in.ApprovalExpiresAt.Before(expires) {
			expires = *in.ApprovalExpiresAt
		}
		expires = expires.UTC().Truncate(time.Second)
		approvalDigest := ApprovalDigestV1(attemptID, targetDigest, argumentDigest, in.Quote, expires)
		// The escalation's timer, in the same transaction (TA §6.3). It is
		// enqueued before the decision so that the receipt chain stays the
		// last row lock the transaction takes on a pre-existing row.
		if err := s.enqueue(ctx, tx, Job{Kind: JobExpire, TenantID: caller.TenantID, WorkspaceID: caller.WorkspaceID,
			AttemptID: attemptID, RunAt: expires}); err != nil {
			return err
		}
		return s.recordDecision(ctx, tx, decisionWrite{tenantID: caller.TenantID, attemptID: attemptID, from: from, state: "ESCALATED",
			reason: decision.Reason, mandate: mandate, risk: risk, approvalDigest: approvalDigest, expires: expires,
			once: in.onceDigest, versions: auth.versions, approval: approval})
	default:
		return s.recordDecision(ctx, tx, decisionWrite{tenantID: caller.TenantID, attemptID: attemptID, from: from, state: "DENIED",
			reason: decision.Reason, mandate: mandate, risk: risk, versions: auth.versions, approval: approval})
	}
}

// decisionWrite is one decision admission records. mandate, risk,
// approvalDigest and expires are the attempt columns it sets (nil for NULL);
// once is the once-digest a new attempt claims by being admitted or escalated;
// versions, permitID and approval are what it was decided under, which its
// receipt binds.
type decisionWrite struct {
	tenantID, attemptID, from, state string
	reason                           contracts.ReasonCode
	mandate, risk                    any
	approvalDigest, expires          any
	once                             []byte
	versions                         []AuthorityVersion
	permitID                         string
	approval                         *ApprovalState
}

// recordDecision moves an attempt from state from to the decided state, bumps
// its version and appends the decision's signed receipt. A decision on a new
// attempt sets approvalDigest and expires only for ESCALATED; a re-admission
// keeps the escalation's, which the Approval record refers to. The receipt
// describes the row as the UPDATE returned it, not as the caller meant it.
func (s *Service) recordDecision(ctx context.Context, tx *sql.Tx, w decisionWrite) error {
	d := storedDecision{TenantID: w.tenantID, AttemptID: w.attemptID, FromState: w.from,
		PermitID: w.permitID, AuthorityVersions: w.versions}
	if a := w.approval; a != nil && a.Approved {
		d.ApproverPrincipalID, d.ApproverActorID = a.ApproverID, a.ApproverActorID
		// The step-up proof this approval used up, named as its
		// authority_token_replay row names it.
		if a.proofUsed && a.proof != nil {
			d.StepUpIssuer, d.StepUpJTI = a.proof.Token.Issuer, a.proof.Token.ID
		}
	}
	var mandate, risk, episode, organizationVersion sql.NullString
	var quote []byte
	var expires sql.NullTime
	err := tx.QueryRowContext(ctx, `UPDATE authority_effect_attempts
		SET state = $3, reason_code = $4, mandate_id = $5, risk_class = $6,
		    approval_digest = CASE WHEN $9 = 'PROPOSED' THEN $7 ELSE approval_digest END,
		    approval_expires_at = CASE WHEN $9 = 'PROPOSED' THEN $8 ELSE approval_expires_at END,
		    once_digest = CASE WHEN $9 = 'PROPOSED' THEN NULLIF($10, ''::bytea) ELSE once_digest END,
		    version = version + 1, updated_at = now()
		WHERE tenant_id = $1 AND attempt_id = $2 AND state = $9
		RETURNING workspace_id, version, updated_at, state, reason_code, effect_type, requester_principal_id,
			requester_actor_id, mandate_id::text, risk_class, request_digest, target_digest, argument_digest,
			approval_digest, approval_expires_at, quote, episode_id, organization_version_id`,
		w.tenantID, w.attemptID, w.state, string(w.reason), w.mandate, w.risk, w.approvalDigest, w.expires, w.from, w.once).Scan(
		&d.WorkspaceID, &d.Version, &d.DecidedAt, &d.State, &d.ReasonCode, &d.EffectType, &d.RequesterPrincipalID,
		&d.RequesterActorID, &mandate, &risk, &d.RequestDigest, &d.TargetDigest, &d.ArgumentDigest,
		&d.ApprovalDigest, &expires, &quote, &episode, &organizationVersion)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("attempt %s: decision update touched no %s row", w.attemptID, w.from)
	}
	if pqErr, ok := errors.AsType[*pq.Error](err); ok && pqErr.Code == "23505" && pqErr.Constraint == "authority_effect_attempts_once" {
		return refuse(CodeAlreadyExists, contracts.ReasonIdempotencyConflict,
			"another attempt already holds this act: it waits for a decision, is open, unknown or done; do not repeat it")
	}
	if err != nil {
		return err
	}
	d.MandateID, d.RiskClass = mandate.String, risk.String
	d.EpisodeID, d.OrganizationVersionID = episode.String, organizationVersion.String
	if expires.Valid {
		t := expires.Time.UTC()
		d.ApprovalExpiresAt = &t
	}
	if err := json.Unmarshal(quote, &d.Quote); err != nil {
		return fmt.Errorf("attempt %s quote: %w", w.attemptID, err)
	}
	_, err = appendReceipt(ctx, tx, s.cfg.ReceiptSigner, d)
	return err
}

// resolveMandate returns the leaf mandate: the selector when the principal
// holds it, otherwise the principal's first active mandate that names the
// effect type, preferring one whose targets allow the target (a plan makes
// one mandate per grant group, so a seat can hold several for one effect type),
// then by depth and id. When none allows the target the first that names the
// effect type is returned, and decide denies it as out of scope. uuid.Nil
// means none; decide then denies.
func resolveMandate(ctx context.Context, tx *sql.Tx, caller Caller, in ProposeInput) (uuid.UUID, error) {
	var id uuid.UUID
	var err error
	if in.MandateID != "" {
		err = tx.QueryRowContext(ctx, `SELECT mandate_id FROM authority_mandates
			WHERE tenant_id = $1 AND mandate_id = $2 AND holder_id = $3`,
			caller.TenantID, in.MandateID, caller.PrincipalID).Scan(&id)
	} else {
		err = tx.QueryRowContext(ctx, `SELECT mandate_id FROM authority_mandates
			WHERE tenant_id = $1 AND holder_id = $2 AND status = 'active' AND $3 = ANY (effect_types)
			ORDER BY (targets IS NULL OR $4 = ANY (targets)) DESC, depth, mandate_id LIMIT 1`,
			caller.TenantID, caller.PrincipalID, in.EffectType, in.Target).Scan(&id)
	}
	if errors.Is(err, sql.ErrNoRows) {
		return uuid.Nil, nil
	}
	return id, err
}

// lockAuthority takes FOR SHARE on the authority rows in the global order and
// records their versions.
func lockAuthority(ctx context.Context, tx *sql.Tx, caller Caller, approver, effectType string, leaf uuid.UUID,
	unlocked []mandates.Mandate) (lockedAuthority, error) {
	var a lockedAuthority
	var version int64
	if err := tx.QueryRowContext(ctx, `SELECT version FROM authority_tenants WHERE tenant_id = $1 FOR SHARE`,
		caller.TenantID).Scan(&version); err != nil {
		return a, fmt.Errorf("tenant control row: %w", err)
	}
	a.versions = append(a.versions, AuthorityVersion{Kind: "tenant", Version: version})

	// The requester, the workload that carries its call (the token's act.sub),
	// and every holder and delegator of the chain: a stop on any of them
	// suspends the chain (coordinator decision, HELM-750; TA §4.1 item 6). So
	// does one on the person whose approval it needed.
	principals := map[string]struct{}{caller.PrincipalID: {}}
	for _, id := range []string{caller.ActorID, approver} {
		if id != "" {
			principals[id] = struct{}{}
		}
	}
	for _, m := range unlocked {
		principals[m.HolderID] = struct{}{}
		principals[m.CreatedBy] = struct{}{}
	}
	ids := make([]string, 0, len(principals))
	for id := range principals {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	rows, err := tx.QueryContext(ctx, `SELECT principal_id, kind, status, version FROM authority_principals
		WHERE tenant_id = $1 AND principal_id = ANY ($2::text[]) ORDER BY principal_id FOR SHARE`,
		caller.TenantID, pq.Array(ids))
	if err != nil {
		return a, err
	}
	for rows.Next() {
		var id, kind, status string
		if err := rows.Scan(&id, &kind, &status, &version); err != nil {
			_ = rows.Close()
			return a, err
		}
		a.versions = append(a.versions, AuthorityVersion{Kind: "principal", Key: id, Version: version})
		if id == caller.PrincipalID {
			a.principalFound, a.principalKind, a.principalActive = true, kind, status == "active"
		}
		if id == approver {
			a.approverActive = kind == string(mandates.PrincipalHuman) && status == "active"
		}
	}
	if err := rows.Close(); err != nil {
		return a, err
	}
	if err := rows.Err(); err != nil {
		return a, err
	}

	if leaf != uuid.Nil {
		chain, err := mandates.ChainInTx(ctx, tx, caller.TenantID, leaf, true)
		if err != nil {
			return a, err
		}
		// Parent links and holders are immutable after activation, so the
		// locked chain is the one whose principals were locked above.
		if len(chain) != len(unlocked) {
			return a, errors.New("the mandate chain changed while it was being locked")
		}
		for i, m := range chain {
			if m.ID != unlocked[i].ID || m.HolderID != unlocked[i].HolderID || m.CreatedBy != unlocked[i].CreatedBy {
				return a, errors.New("the mandate chain changed while it was being locked")
			}
			a.versions = append(a.versions, AuthorityVersion{Kind: "mandate", Key: m.ID.String(), Version: m.Version})
		}
		if a.principalKind == string(mandates.PrincipalService) {
			if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM authority_mandates WHERE tenant_id = $1 AND parent_id = $2)`,
				caller.TenantID, leaf).Scan(&chain[len(chain)-1].Delegates); err != nil {
				return a, err
			}
		}
		a.chain = chain
	}

	var risk string
	err = tx.QueryRowContext(ctx, `SELECT risk_class, version FROM authority_effect_types
		WHERE tenant_id = $1 AND effect_type = $2 FOR SHARE`, caller.TenantID, effectType).Scan(&risk, &version)
	switch {
	case errors.Is(err, sql.ErrNoRows):
	case err != nil:
		return a, err
	default:
		a.effectTypeFound = true
		a.riskClass = mandates.RiskClass(risk)
		for _, m := range a.chain {
			a.riskClass = mandates.HigherRisk(a.riskClass, m.Terms.RiskClasses[effectType])
		}
		a.versions = append(a.versions, AuthorityVersion{Kind: "effect_type", Key: effectType, Version: version})
	}

	// Authority changes spend no resource: no limit counts them, so a Lift,
	// which carries no quote, is never refused by a sum limit (L5), and a limit
	// that changes undoes no approval of a plan or a lift.
	if strings.HasPrefix(effectType, "helm.authority.") {
		return a, nil
	}
	chainIDs := make([]string, 0, len(a.chain))
	for _, m := range a.chain {
		chainIDs = append(chainIDs, m.ID.String())
	}
	lrows, err := tx.QueryContext(ctx, `SELECT limit_id, unit, measure, window_kind, limit_value, span, mandate_id IS NULL, version FROM authority_limits
		WHERE tenant_id = $1 AND (mandate_id = ANY ($2::uuid[]) OR mandate_id IS NULL)
		ORDER BY limit_id FOR SHARE`, caller.TenantID, pq.Array(chainIDs))
	if err != nil {
		return a, err
	}
	defer func() { _ = lrows.Close() }()
	for lrows.Next() {
		var l limitRow
		if err := lrows.Scan(&l.id, &l.unit, &l.measure, &l.window, &l.value, &l.span, &l.ofTenant, &version); err != nil {
			return a, err
		}
		a.limits = append(a.limits, l)
		a.versions = append(a.versions, AuthorityVersion{Kind: "limit", Key: l.id, Version: version})
	}
	return a, lrows.Err()
}

// principalStops locks the principals FOR SHARE, in ID order, and returns the
// active stops on any of them: the dispatcher at the claim, the approver at
// Approve. A narrowing Stop updates the principal row, so a stop either
// commits before this lock or waits for the transaction.
func principalStops(ctx context.Context, tx *sql.Tx, tenantID string, ids ...string) ([]string, error) {
	var keys []string
	set := map[string]bool{}
	for _, id := range ids {
		if id != "" && !set[id] {
			set[id] = true
			keys = append(keys, id)
		}
	}
	sort.Strings(keys)
	if _, err := tx.ExecContext(ctx, `SELECT 1 FROM authority_principals WHERE tenant_id = $1 AND principal_id = ANY ($2::text[])
		ORDER BY principal_id FOR SHARE`, tenantID, pq.Array(keys)); err != nil {
		return nil, err
	}
	for i := range keys {
		keys[i] = "principal:" + keys[i]
	}
	return stopsOn(ctx, tx, tenantID, keys)
}

// activeStops returns the stops on the tenant, any locked principal, any
// mandate of the chain, or the effect type that are neither lifted nor
// expired. It must run after lockAuthority.
//
// A tenant-wide stop does not cover helm.authority.narrow.v1: the plan only
// narrows, which is what an operator needs during an incident. A stop on the
// requester, on the workload that dispatches it or on the effect type does.
//
// A lift waits only for a stop on the whole tenant, and that one for none. The
// approver's own passkey signs what a lift ends, so who asks and who carries it
// decide nothing, and if their stops counted, two of them could each keep the
// other from being lifted. A stop on the approver counts, as it does when they
// approve.
func activeStops(ctx context.Context, tx *sql.Tx, tenantID, effectType, target string, arguments []byte, approver string, a lockedAuthority) ([]string, error) {
	return stopsOn(ctx, tx, tenantID, stopScopes(tenantID, effectType, target, arguments, approver, a))
}

// stopScopes are the "kind:key" of every stop that covers the act.
func stopScopes(tenantID, effectType, target string, arguments []byte, approver string, a lockedAuthority) []string {
	if effectType == effectargs.AuthorityLift {
		var keys []string
		if approver != "" {
			keys = append(keys, "principal:"+approver)
		}
		if args, err := effectargs.ParseAuthorityLift(arguments, target); err != nil || args.ScopeKind != "tenant" {
			keys = append(keys, "tenant:"+tenantID)
		}
		return keys
	}
	keys := []string{"effect_type:" + effectType}
	if !effectargs.OnlyNarrows(effectType) {
		keys = append(keys, "tenant:"+tenantID)
	}
	for _, v := range a.versions {
		switch v.Kind {
		case "principal", "mandate":
			keys = append(keys, v.Kind+":"+v.Key)
		}
	}
	return keys
}

// stopsOn returns the active stops whose "kind:key" is one of keys.
func stopsOn(ctx context.Context, tx *sql.Tx, tenantID string, keys []string) ([]string, error) {
	rows, err := tx.QueryContext(ctx, `SELECT stop_id::text FROM authority_stops
		WHERE tenant_id = $1 AND lifted_at IS NULL AND (expires_at IS NULL OR expires_at > now())
		  AND scope_kind || ':' || scope_key = ANY ($2::text[])
		ORDER BY stop_id`, tenantID, pq.Array(keys))
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

type bucketKey struct {
	limitID string
	start   time.Time
}

type holdEntry struct {
	key    bucketKey
	amount int64
}

// counted is what step 5 found: decide's counter states, the holds and
// distinct values an ALLOW writes, and each limit's cap for its current
// bucket.
type counted struct {
	states   []CounterState
	holds    []holdEntry
	caps     map[string]int64
	distinct []distinctEntry
}

type distinctEntry struct {
	key    bucketKey
	digest []byte
}

// lockCounters creates every bucket the limits need and locks them FOR
// UPDATE in key order.
func lockCounters(ctx context.Context, tx *sql.Tx, tenantID string, limits []limitRow, now time.Time, in ProposeInput) (counted, error) {
	// lockAuthority supplies limits in ID order. Take one stable lock per
	// rolling sum before choosing its buckets or locking any counters.
	var rolling bool
	for _, l := range limits {
		if l.measure == "sum" && l.window != "none" {
			if err := lockBudgetWindow(ctx, tx, tenantID, l.id); err != nil {
				return counted{}, err
			}
			rolling = true
		}
	}
	sumTime := now
	if rolling {
		if err := tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&sumTime); err != nil {
			return counted{}, err
		}
	}
	var keys []bucketKey
	for i := range limits {
		l := &limits[i]
		bucketTime := now
		if l.measure == "sum" {
			bucketTime = sumTime
		}
		l.current = bucketStart(l.window, bucketTime, 0)
		l.buckets = l.buckets[:0]
		for back := 0; back < l.span; back++ {
			b := bucketStart(l.window, bucketTime, back)
			l.buckets = append(l.buckets, b)
			keys = append(keys, bucketKey{l.id, b})
		}
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].limitID != keys[j].limitID {
			return keys[i].limitID < keys[j].limitID
		}
		return keys[i].start.Before(keys[j].start)
	})
	type counterRow struct{ used, reserved int64 }
	locked := map[bucketKey]counterRow{}
	for _, k := range keys {
		if _, err := tx.ExecContext(ctx, `INSERT INTO authority_counters (tenant_id, limit_id, bucket_start) VALUES ($1, $2, $3)
			ON CONFLICT DO NOTHING`, tenantID, k.limitID, k.start); err != nil {
			return counted{}, err
		}
		var c counterRow
		if err := tx.QueryRowContext(ctx, `SELECT used, reserved FROM authority_counters
			WHERE tenant_id = $1 AND limit_id = $2 AND bucket_start = $3 FOR UPDATE`, tenantID, k.limitID, k.start).
			Scan(&c.used, &c.reserved); err != nil {
			return counted{}, err
		}
		locked[k] = c
	}
	quote := map[string]int64{}
	for _, q := range in.Quote {
		quote[q.Unit] = q.Amount
	}
	distinct := map[string][]byte{}
	for _, d := range in.Distinct {
		distinct[d.Unit] = d.Digest
	}
	out := counted{caps: map[string]int64{}}
	for _, l := range limits {
		var delta int64
		switch l.measure {
		case "sum":
			// Fail closed (HELM-797's prerequisite): a request that names no
			// amount for a summed unit cannot be held against it.
			amount, ok := quote[l.unit]
			if !ok {
				return counted{}, refuse(CodeInvalidArgument, contracts.ReasonSchemaViolation,
					"a sum limit counts %q, and the quote carries no amount for it", l.unit)
			}
			delta = amount
		case "count":
			delta = 1
		case "distinct":
			value, ok := distinct[l.unit]
			if !ok {
				return counted{}, refuse(CodeInvalidArgument, contracts.ReasonSchemaViolation,
					"a distinct-value limit counts %q, and the request carries no value for it", l.unit)
			}
			var seen bool
			if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM authority_distinct_values
				WHERE tenant_id = $1 AND limit_id = $2 AND bucket_start = $3 AND value_digest = $4)`,
				tenantID, l.id, l.current, value).Scan(&seen); err != nil {
				return counted{}, err
			}
			if !seen {
				delta = 1
				out.distinct = append(out.distinct, distinctEntry{bucketKey{l.id, l.current}, value})
			}
		}
		cur := locked[bucketKey{l.id, l.current}]
		used, reserved := cur.used, cur.reserved
		carry := l.measure == "sum" && l.window != "none"
		if carry || len(l.buckets) > 1 {
			var err error
			used, reserved, err = budgetWindowTotals(ctx, tx, tenantID, l.id, l.buckets, carry)
			if err != nil {
				return counted{}, err
			}
		}
		out.states = append(out.states, CounterState{LimitID: l.id, Limit: l.value, Used: used, Reserved: reserved, Delta: delta})
		if delta > 0 {
			out.holds = append(out.holds, holdEntry{bucketKey{l.id, l.current}, delta})
			// The hold runs on the current bucket; its cap leaves room for
			// the other buckets of the span, which are locked too.
			out.caps[l.id] = l.value - (used - cur.used) - (reserved - cur.reserved)
		}
	}
	return out, nil
}

// hold writes each held exposure with a conditional update. Decide has
// already allowed, so a refused update means the counter and the decision
// disagree: fail closed, and nothing commits (ADR-0001 §5.6).
func hold(ctx context.Context, tx *sql.Tx, tenantID, attemptID string, entries []holdEntry, caps map[string]int64) error {
	for _, e := range entries {
		res, err := tx.ExecContext(ctx, `UPDATE authority_counters SET reserved = reserved + $4
			WHERE tenant_id = $1 AND limit_id = $2 AND bucket_start = $3 AND used + reserved + $4 <= $5`,
			tenantID, e.key.limitID, e.key.start, e.amount, caps[e.key.limitID])
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil || n != 1 {
			return errors.New("admission: the conditional hold was refused by the counter")
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO authority_exposures (tenant_id, attempt_id, limit_id, bucket_start, kind, amount)
			VALUES ($1, $2, $3, $4, 'held', $5)`, tenantID, attemptID, e.key.limitID, e.key.start, e.amount); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO authority_postings (tenant_id, attempt_id, limit_id, bucket_start, kind, amount, cause)
			VALUES ($1, $2, $3, $4, 'held', $5, 'admit')`, tenantID, attemptID, e.key.limitID, e.key.start, e.amount); err != nil {
			return err
		}
	}
	return nil
}

// bucketStart truncates in UTC, back buckets ago. A limit without a window
// has one bucket at the epoch.
func bucketStart(window string, now time.Time, back int) time.Time {
	u := now.UTC()
	switch window {
	case "hour":
		return u.Truncate(time.Hour).Add(-time.Duration(back) * time.Hour)
	case "day":
		return time.Date(u.Year(), u.Month(), u.Day(), 0, 0, 0, 0, time.UTC).AddDate(0, 0, -back)
	case "month":
		return time.Date(u.Year(), u.Month(), 1, 0, 0, 0, 0, time.UTC).AddDate(0, -back, 0)
	}
	return time.Unix(0, 0).UTC()
}

// condition returns the compiled snapshot of a mandate condition. Activation
// (authorityrows, through mandates) refuses a condition that does not compile, so compiling
// here only fills this process's cache, once per condition text; a failure
// returns nil and decide denies.
func (s *Service) condition(text string) *authority.Snapshot {
	key := sha256.Sum256([]byte(text))
	if cached, ok := s.conditions.Load(key); ok {
		return cached.(*authority.Snapshot)
	}
	snapshot, err := mandates.CompileCondition(text)
	if err != nil {
		return nil
	}
	s.conditions.Store(key, snapshot)
	return snapshot
}

// checkBranchAttempt is the pull request create Propose precondition
// (HELM-753): branch_attempt_id names a branch create or git push
// attempt of this tenant and target in OBSERVED or RECONCILED with outcome
// SUCCEEDED, whose head
// and base equal the pull request's, and whose read-back commit is head_sha.
// Otherwise no attempt is created.
func checkBranchAttempt(ctx context.Context, tx *sql.Tx, caller Caller, in ProposeInput) error {
	tenantID := caller.TenantID
	var pr effectargs.PullRequestCreateDraft
	if err := json.Unmarshal(in.Arguments, &pr); err != nil {
		return err
	}
	failed := func(why string) error {
		return refuse(CodeFailedPrecondition, contracts.ReasonPreconditionFailed, "branch_attempt_id: %s", why)
	}
	// One refusal for "no such attempt", "another workspace's", "not a branch
	// of this repository" and "not observed to succeed", so the check is no
	// oracle for attempts the caller cannot read. The reason goes to the log.
	unusable := func(why string) error {
		slog.InfoContext(ctx, "draft pull request precondition refused", "branch_attempt_id", *pr.BranchAttemptID, "reason", why)
		return failed("no observed branch attempt of this repository in this workspace")
	}
	var effectType, target, state string
	var outcome sql.NullString
	err := tx.QueryRowContext(ctx, `SELECT effect_type, target, state, outcome FROM authority_effect_attempts
		WHERE tenant_id = $1 AND attempt_id = $2 AND workspace_id = $3 FOR SHARE`,
		tenantID, *pr.BranchAttemptID, caller.WorkspaceID).Scan(&effectType, &target, &state, &outcome)
	if errors.Is(err, sql.ErrNoRows) {
		return unusable("no such attempt in this tenant and workspace")
	}
	if err != nil {
		return err
	}
	if (effectType != effectargs.GitHubBranchCreateFromChanges && effectType != effectargs.GitHubGitPush) || target != in.Target {
		return unusable("the attempt is not a branch of this repository")
	}
	// OBSERVED(SUCCEEDED) or RECONCILED(SUCCEEDED) (HELM-753, #1058).
	if !(state == "OBSERVED" || state == "RECONCILED") || outcome.String != "SUCCEEDED" {
		return unusable("the branch attempt has not been observed to succeed")
	}
	var raw []byte
	err = tx.QueryRowContext(ctx, `SELECT arguments FROM authority_attempt_contents WHERE tenant_id = $1 AND attempt_id = $2`,
		tenantID, *pr.BranchAttemptID).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return failed("the branch attempt's content is not retained")
	}
	if err != nil {
		return err
	}
	var commit sql.NullString
	err = tx.QueryRowContext(ctx, `SELECT result ->> 'commit_sha' FROM authority_observations
		WHERE tenant_id = $1 AND attempt_id = $2 AND result_kind = 'github_branch' AND outcome = 'SUCCEEDED'
		ORDER BY observation_id DESC LIMIT 1`, tenantID, *pr.BranchAttemptID).Scan(&commit)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	// Head, base and head_sha against the branch attempt: the adapter's pure
	// form of this precondition (HELM-753).
	err = github.CheckBranchAttempt(github.BranchAttemptView{
		AttemptID: *pr.BranchAttemptID, TenantID: tenantID, EffectType: effectType, Target: target,
		State: state, Outcome: outcome.String, Arguments: raw, CommitSHA: commit.String,
	}, github.PullRequestProposal{TenantID: tenantID, Target: in.Target, EffectType: in.EffectType, Arguments: in.Arguments})
	var refusal *adapters.Refusal
	if errors.As(err, &refusal) {
		return refuse(CodeFailedPrecondition, contracts.ReasonPreconditionFailed, "%s", refusal.Detail)
	}
	return err
}

// checkCaller refuses an identity the token layer should never produce.
func checkCaller(c Caller) error {
	if strings.TrimSpace(c.TenantID) == "" || strings.TrimSpace(c.WorkspaceID) == "" || strings.TrimSpace(c.PrincipalID) == "" {
		return refuse(CodePermissionDenied, contracts.ReasonInsufficientPrivilege, "the token names no tenant, workspace or principal")
	}
	if e := c.Episode; e != nil && !validEpisode(e) {
		return refuse(CodePermissionDenied, contracts.ReasonInsufficientPrivilege, "the token's episode claim is not well formed")
	}
	if !validContinuationCaller(c) {
		return refuse(CodePermissionDenied, contracts.ReasonInsufficientPrivilege, "the continuation is not bound to this successor")
	}
	if !validReassignmentCaller(c) {
		return refuse(CodePermissionDenied, contracts.ReasonInsufficientPrivilege, "the reassignment is not bound to this successor")
	}
	return nil
}

// storedDistinct is a distinct value as the attempt row keeps it.
type storedDistinct struct {
	Unit   string `json:"unit"`
	Digest []byte `json:"digest"`
}

func distinctJSON(values []DistinctValue) []storedDistinct {
	out := make([]storedDistinct, 0, len(values))
	for _, v := range values {
		out = append(out, storedDistinct{Unit: v.Unit, Digest: v.Digest})
	}
	return out
}

func nonNil(q []Amount) []Amount {
	if q == nil {
		return []Amount{}
	}
	return q
}

// precheckPlan runs provision.Precheck for an authority plan effect against the
// organization's applied plan, then provision.CheckStage against the
// declarations of the effect types this gateway performs. The read is not
// locked: Propose only spares an approver a plan that cannot apply, and Apply
// checks both again on the locked row.
func precheckPlan(ctx context.Context, tx *sql.Tx, caller Caller, in ProposeInput, catalog adapters.Catalog) (*adapters.Refusal, error) {
	parsed, err := effectargs.ParsePlan(in.EffectType, in.Arguments)
	if err != nil {
		return nil, err
	}
	applied, err := provision.LoadApplied(ctx, tx, caller.TenantID, parsed.OrgRef, false)
	if err != nil {
		return nil, err
	}
	if r := provision.Precheck(&provision.Compiled{Plan: parsed}, applied, caller.PrincipalID); r != nil {
		return r, nil
	}
	if applied != nil && applied.Digest == parsed.Digest {
		return nil, nil // the applied plan again changes nothing
	}
	return provision.CheckStage(parsed, catalog), nil
}

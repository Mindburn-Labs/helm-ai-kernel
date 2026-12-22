package admission

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/contracts"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/effectargs"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/interfaces"
)

// Attempt is the stored effect attempt.
type Attempt struct {
	ID                   string
	WorkspaceID          string
	IdempotencyKey       string
	RequestDigest        []byte
	RequesterPrincipalID string
	RequesterActorID     string
	MandateID            string
	CommitmentID         string
	CaseID               string
	EffectType           string
	Target               string
	TargetDigest         []byte
	ArgumentDigest       []byte
	RiskClass            string
	Quote                []Amount
	State                string
	ReasonCode           string
	Outcome              string
	OutcomeBasis         string
	ApprovalDigest       []byte
	ApprovalExpiresAt    *time.Time
	// OwnerChallenge is OwnerChallengeV1 of a pending approval for the
	// principal that read the attempt: the WebAuthn challenge its passkey
	// signs to approve. Nil when no approval is pending.
	OwnerChallenge    []byte
	Approval          *Approval
	Permit            *Permit
	Exposures         []Exposure
	LatestObservation *Observation
	// ModelCall is the money side of a claimed model.inference attempt.
	ModelCall *ModelCall
	// Episode is the worker run the attempt was proposed in, recorded from the
	// proposing token's verified helm_episode claim; nil for any other attempt.
	// Its WorkItemID is the attempt's CaseID.
	Episode *Episode
	// Receipts are the signed receipts of the attempt's decisions and
	// outcomes, oldest first: one for each ADMITTED, DENIED or ESCALATED
	// version it reached, then one for each OBSERVED, RECONCILED or SETTLED
	// version.
	Receipts  []ReceiptRef
	Version   int64
	CreatedAt time.Time
	UpdatedAt time.Time
}

// Approval is the recorded decision on an escalated attempt.
type Approval struct {
	ApproverPrincipalID string
	ApproverActorID     string
	// Decision is APPROVED or REJECTED.
	Decision       string
	ApprovalDigest []byte
	DecidedAt      time.Time
	Reason         string
	// OwnerCredentialID names the passkey of the owner assertion the approval
	// verified; nil when it carried none.
	OwnerCredentialID []byte
}

// Permit is an attempt's single-use permit.
type Permit struct {
	ID                string
	ArgumentDigest    []byte
	AuthorityVersions []AuthorityVersion
	ExpiresAt         time.Time
	ConsumedAt        *time.Time
	ClaimID           string
	VoidReasonCode    string
}

// AuthorityVersion is one authority row's version at admission. Kind is
// tenant, principal, mandate, effect_type or limit; Key is empty for the
// tenant.
type AuthorityVersion struct {
	Kind    string `json:"kind"`
	Key     string `json:"key,omitempty"`
	Version int64  `json:"version"`
}

// Exposure is the attempt's current load on one counter bucket. BucketStart
// is nil for a limit without a window.
type Exposure struct {
	LimitID     string
	BucketStart *time.Time
	Kind        string
	Amount      int64
}

// Observation is the attempt's latest read of its outcome. At most one
// typed result is set, the one its effect type defines.
type Observation struct {
	Source         string
	TrustClass     string
	Outcome        string
	EvidenceDigest []byte
	ObservedAt     time.Time
	ResultRef      string

	GitHubPullRequest *adapters.GitHubPullRequestResult
	GitHubBranch      *adapters.GitHubBranchResult
	GitHubRepository  *adapters.GitHubRepositoryResult
	Artifact          *interfaces.Artifact
}

// Get returns an attempt of the caller's tenant and workspace. Any other
// attempt, including one of another tenant or workspace, is not found. A caller
// with an episode claim is held to its own episode's attempts, the ones its own
// principal proposed: any other attempt is as not found to it as one that does
// not exist.
func (s *Service) Get(ctx context.Context, caller Caller, attemptID string) (Attempt, error) {
	if err := checkCaller(caller); err != nil {
		return Attempt{}, err
	}
	if err := checkAttemptID(attemptID); err != nil {
		return Attempt{}, err
	}
	var a Attempt
	err := s.inTenant(ctx, caller.TenantID, func(tx *sql.Tx) error {
		var err error
		a, err = loadAttempt(ctx, tx, caller, attemptID)
		if err != nil {
			return err
		}
		return s.discloseAttempt(ctx, tx, caller, a, a.LatestObservation != nil)
	})
	if err != nil {
		return Attempt{}, err
	}
	return a, nil
}

// GetContent returns the argument bytes of an attempt the caller may read.
func (s *Service) GetContent(ctx context.Context, caller Caller, attemptID string) ([]byte, error) {
	if err := checkCaller(caller); err != nil {
		return nil, err
	}
	if err := checkAttemptID(attemptID); err != nil {
		return nil, err
	}
	var content []byte
	a := Attempt{ID: attemptID}
	err := s.inTenant(ctx, caller.TenantID, func(tx *sql.Tx) error {
		err := tx.QueryRowContext(ctx, `SELECT c.arguments, a.effect_type, a.target FROM authority_attempt_contents c
			JOIN authority_effect_attempts a ON a.tenant_id = c.tenant_id AND a.attempt_id = c.attempt_id
			WHERE c.tenant_id = $1 AND c.attempt_id = $2 AND a.workspace_id = $3
				AND ($4 = '' OR (a.episode_id = $4 AND a.requester_principal_id = $5))`,
			caller.TenantID, attemptID, caller.WorkspaceID, episodeScope(caller), caller.PrincipalID).Scan(&content, &a.EffectType, &a.Target)
		if errors.Is(err, sql.ErrNoRows) {
			return errNotFound
		}
		if err != nil {
			return err
		}
		return s.discloseAttempt(ctx, tx, caller, a, true)
	})
	if err != nil {
		return nil, err
	}
	return content, nil
}

func checkAttemptID(id string) error {
	if _, err := uuid.Parse(id); err != nil || strings.ToLower(id) != id || len(id) != 36 {
		return refuse(CodeInvalidArgument, contracts.ReasonSchemaViolation, "attempt_id must be a lowercase UUID")
	}
	return nil
}

// loadAttempt reads the attempt, its permit, exposures and latest
// observation in the caller's transaction.
func loadAttempt(ctx context.Context, tx *sql.Tx, caller Caller, attemptID string) (Attempt, error) {
	return loadAttemptScoped(ctx, tx, caller, attemptID, "", nil)
}

// The work scope is private to work-effect replay and the explicit
// continuation read methods. Those callers check a signed predecessor grant
// and original row binding before returning anything; Get/GetContent do not.
func loadAttemptScoped(ctx context.Context, tx *sql.Tx, caller Caller, attemptID, workID string, workDigest []byte) (Attempt, error) {
	scope := `AND ($4 = '' OR (episode_id = $4 AND requester_principal_id = $5))`
	args := []any{caller.TenantID, attemptID, caller.WorkspaceID, episodeScope(caller), caller.PrincipalID}
	if workID != "" {
		scope = `AND episode_id IS NOT NULL AND case_id = $4`
		args = []any{caller.TenantID, attemptID, caller.WorkspaceID, workID}
		if workDigest != nil {
			scope += ` AND request_digest = $5`
			args = append(args, workDigest)
		}
	}
	var a Attempt
	var mandate, commitment, caseID, risk, outcome, basis, episodeID, organizationVersionID sql.NullString
	var quote []byte
	var expires sql.NullTime
	err := tx.QueryRowContext(ctx, `SELECT attempt_id, workspace_id, idempotency_key, request_digest, requester_principal_id,
			requester_actor_id, mandate_id::text, commitment_id, case_id, effect_type, target, target_digest, argument_digest,
			risk_class, quote, state, reason_code, outcome, outcome_basis, approval_digest, approval_expires_at, version,
			created_at, updated_at, episode_id, organization_version_id
		FROM authority_effect_attempts WHERE tenant_id = $1 AND attempt_id = $2 AND workspace_id = $3
			`+scope, args...).Scan(&a.ID, &a.WorkspaceID, &a.IdempotencyKey, &a.RequestDigest,
		&a.RequesterPrincipalID, &a.RequesterActorID, &mandate, &commitment, &caseID, &a.EffectType, &a.Target,
		&a.TargetDigest, &a.ArgumentDigest, &risk, &quote, &a.State, &a.ReasonCode, &outcome, &basis, &a.ApprovalDigest,
		&expires, &a.Version, &a.CreatedAt, &a.UpdatedAt, &episodeID, &organizationVersionID)
	if errors.Is(err, sql.ErrNoRows) {
		return Attempt{}, errNotFound
	}
	if err != nil {
		return Attempt{}, err
	}
	a.MandateID, a.CommitmentID, a.CaseID = mandate.String, commitment.String, caseID.String
	if episodeID.Valid {
		a.Episode = &Episode{EpisodeID: episodeID.String, WorkItemID: caseID.String, OrganizationVersionID: organizationVersionID.String}
	}
	a.RiskClass, a.Outcome, a.OutcomeBasis = risk.String, outcome.String, basis.String
	a.CreatedAt, a.UpdatedAt = a.CreatedAt.UTC(), a.UpdatedAt.UTC()
	if expires.Valid {
		t := expires.Time.UTC()
		a.ApprovalExpiresAt = &t
	}
	if err := json.Unmarshal(quote, &a.Quote); err != nil {
		return Attempt{}, err
	}
	if a.State == "ESCALATED" && len(a.ApprovalDigest) > 0 {
		a.OwnerChallenge = OwnerChallengeV1(caller.TenantID, caller.PrincipalID, a.ID, a.ApprovalDigest)
	}

	var approval Approval
	err = tx.QueryRowContext(ctx, `SELECT approver_principal_id, approver_actor_id, decision, approval_digest, decided_at, reason,
			owner_credential_id
		FROM authority_approvals WHERE tenant_id = $1 AND attempt_id = $2`, caller.TenantID, attemptID).
		Scan(&approval.ApproverPrincipalID, &approval.ApproverActorID, &approval.Decision, &approval.ApprovalDigest,
			&approval.DecidedAt, &approval.Reason, &approval.OwnerCredentialID)
	switch {
	case errors.Is(err, sql.ErrNoRows):
	case err != nil:
		return Attempt{}, err
	default:
		approval.DecidedAt = approval.DecidedAt.UTC()
		a.Approval = &approval
	}

	var p Permit
	var versions []byte
	var consumed sql.NullTime
	var claim, void sql.NullString
	err = tx.QueryRowContext(ctx, `SELECT permit_id, argument_digest, authority_versions, expires_at, consumed_at, claim_id::text, void_reason_code
		FROM authority_permits WHERE tenant_id = $1 AND attempt_id = $2`, caller.TenantID, attemptID).
		Scan(&p.ID, &p.ArgumentDigest, &versions, &p.ExpiresAt, &consumed, &claim, &void)
	switch {
	case errors.Is(err, sql.ErrNoRows):
	case err != nil:
		return Attempt{}, err
	default:
		if err := json.Unmarshal(versions, &p.AuthorityVersions); err != nil {
			return Attempt{}, err
		}
		p.ExpiresAt = p.ExpiresAt.UTC()
		if consumed.Valid {
			t := consumed.Time.UTC()
			p.ConsumedAt = &t
		}
		p.ClaimID, p.VoidReasonCode = claim.String, void.String
		a.Permit = &p
	}

	rows, err := tx.QueryContext(ctx, `SELECT limit_id::text, bucket_start, kind, amount FROM authority_exposures
		WHERE tenant_id = $1 AND attempt_id = $2 ORDER BY limit_id, bucket_start`, caller.TenantID, attemptID)
	if err != nil {
		return Attempt{}, err
	}
	for rows.Next() {
		var x Exposure
		var start time.Time
		if err := rows.Scan(&x.LimitID, &start, &x.Kind, &x.Amount); err != nil {
			_ = rows.Close()
			return Attempt{}, err
		}
		if !start.Equal(time.Unix(0, 0)) {
			start = start.UTC()
			x.BucketStart = &start
		}
		a.Exposures = append(a.Exposures, x)
	}
	if err := rows.Close(); err != nil {
		return Attempt{}, err
	}

	var o Observation
	var observedOutcome sql.NullString
	var kind string
	var result []byte
	err = tx.QueryRowContext(ctx, `SELECT source, trust_class, outcome, evidence_digest, observed_at, result_ref, result_kind, result
		FROM authority_observations WHERE tenant_id = $1 AND attempt_id = $2
		AND ($3 = '' OR outcome = $3) ORDER BY observation_id DESC LIMIT 1`,
		caller.TenantID, attemptID, a.Outcome).Scan(&o.Source, &o.TrustClass, &observedOutcome, &o.EvidenceDigest, &o.ObservedAt, &o.ResultRef,
		&kind, &result)
	switch {
	case errors.Is(err, sql.ErrNoRows):
	case err != nil:
		return Attempt{}, err
	default:
		o.Outcome = observedOutcome.String
		o.ObservedAt = o.ObservedAt.UTC()
		if err := o.decodeResult(kind, result); err != nil {
			return Attempt{}, err
		}
		a.LatestObservation = &o
	}
	if a.EffectType == effectargs.ModelInference {
		if a.ModelCall, err = loadModelCall(ctx, tx, caller.TenantID, attemptID); err != nil {
			return Attempt{}, err
		}
	}
	if a.Receipts, err = loadReceiptRefs(ctx, tx, caller.TenantID, attemptID); err != nil {
		return Attempt{}, err
	}
	return a, nil
}

// decodeResult fills the typed result a stored observation carries.
func (o *Observation) decodeResult(kind string, raw []byte) error {
	var target any
	switch kind {
	case "":
		return nil
	case "github_pull_request":
		o.GitHubPullRequest = &adapters.GitHubPullRequestResult{}
		target = o.GitHubPullRequest
	case "github_branch":
		o.GitHubBranch = &adapters.GitHubBranchResult{}
		target = o.GitHubBranch
	case "github_repository":
		o.GitHubRepository = &adapters.GitHubRepositoryResult{}
		target = o.GitHubRepository
	case "artifact":
		o.Artifact = &interfaces.Artifact{}
		target = o.Artifact
	default:
		return fmt.Errorf("observation result kind %q is not one this gateway reads", kind)
	}
	if err := json.Unmarshal(raw, target); err != nil {
		return err
	}
	if o.Artifact != nil {
		if err := adapters.ValidateResultArtifact(o.Artifact); err != nil {
			return err
		}
		if o.Artifact.Digest != o.ResultRef {
			return errors.New("stored artifact content does not match the observation result_ref")
		}
	}
	return nil
}

package admission

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"time"
	"unicode/utf8"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/contracts"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters/provision"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/effectargs"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/kernel/authority/mandates"
)

// Token is what a verified decide or stop token contributes to the call it
// authorizes. Those scopes are single-use (proposed ADR-0005 §10): the jti is
// recorded in the operation's own transaction.
type Token struct {
	Issuer    string
	ID        string
	Scope     string
	ExpiresAt time.Time
}

// MaxStepUpProofBytes bounds the compact proof an approval record keeps.
const MaxStepUpProofBytes = 8192

// StepUp is a verified step-up proof (§10.1): a compact token whose signature,
// audience, scope, approver, tenant, freshness and user verification the
// server checked, and whose binding to the attempt and the approval digest it
// approved. The Control Plane's issuer signs it after it verified the
// approver's WebAuthn assertion. Token carries the proof's own iss, jti and
// exp; Method is what the issuer attests; Raw is the compact token exactly as
// received. Admission uses the jti up in the approval's transaction, like the
// decide token's, and the approval record keeps Raw with it, so the proof can
// be verified again against the issuer's keys.
type StepUp struct {
	Token  Token
	Method string
	Raw    string
}

// DecideInput is an ApproveRequest or a RejectRequest.
type DecideInput struct {
	AttemptID      string
	ApprovalDigest []byte
	Reason         string
	// StepUp is the approver's verified step-up proof; nil when there is none
	// or it did not verify. Approve uses it up when the effect needs
	// step-up, and ignores it otherwise. Reject ignores it.
	StepUp *StepUp
	// OwnerAssertion is the approver's own WebAuthn assertion, as received
	// (helm-tracker#334); nil when there is none. Approve verifies one that is
	// present in its transaction, whatever the effect, against the passkey the
	// approver enrolled, and refuses the approval when it does not verify. A
	// verified assertion satisfies step-up, and the approval record keeps it.
	// Reject ignores it.
	OwnerAssertion *OwnerAssertion
}

// The scopes that reach Cancel, and the scope of a step-up proof.
const (
	scopePropose = "helm.gateway.propose"
	scopeStop    = "helm.gateway.stop"
	scopeStepUp  = "helm.gateway.stepup"
)

// An owner assertion is recorded once in authority_token_replay under this
// issuer and scope, keyed by the digest of what its credential signed.
const (
	ownerAssertionIssuer = "helm.gateway.owner-assertion"
	scopeOwnerAssertion  = "helm.gateway.owner-assertion"
)

// stepUpMethodWebAuthn is the one method a proof attests: the issuer verified
// the approver's WebAuthn assertion over the approval digest.
const stepUpMethodWebAuthn = "webauthn"

// maxReasonBytes bounds an approver's reason.
const maxReasonBytes = 2000

// Approve records a distinct human's approval of an ESCALATED attempt and
// re-runs admission with it in the same transaction (ADR-0001 §1 "Approval",
// §5.5): stops, the mandate chain and counters are read again, and the
// attempt becomes ADMITTED or DENIED. A refused precondition (self-approval,
// a digest that differs, a missing step-up, an expired escalation) is an
// error, and the attempt stays ESCALATED. An attempt no longer ESCALATED is
// returned unchanged with existing true.
func (s *Service) Approve(ctx context.Context, caller Caller, token Token, in DecideInput) (Attempt, bool, error) {
	return s.decide(ctx, caller, token, in, true)
}

// Reject records a distinct human's rejection of an ESCALATED attempt, which
// becomes REJECTED (APPROVAL_REJECTED). Nothing was reserved, so nothing is
// released.
func (s *Service) Reject(ctx context.Context, caller Caller, token Token, in DecideInput) (Attempt, bool, error) {
	return s.decide(ctx, caller, token, in, false)
}

func (s *Service) decide(ctx context.Context, caller Caller, token Token, in DecideInput, approve bool) (Attempt, bool, error) {
	if err := checkCaller(caller); err != nil {
		return Attempt{}, false, err
	}
	if err := checkAttemptID(in.AttemptID); err != nil {
		return Attempt{}, false, err
	}
	bad := func(format string, args ...any) error {
		return refuse(CodeInvalidArgument, contracts.ReasonSchemaViolation, format, args...)
	}
	if len(in.ApprovalDigest) != 32 {
		return Attempt{}, false, bad("approval_digest must be 32 bytes")
	}
	if len(in.Reason) > maxReasonBytes || !utf8.ValidString(in.Reason) {
		return Attempt{}, false, bad("reason must be at most %d bytes of UTF-8", maxReasonBytes)
	}
	if !approve && in.Reason == "" {
		return Attempt{}, false, bad("a rejection needs a reason")
	}
	var existing bool
	err := s.inTenant(ctx, caller.TenantID, func(tx *sql.Tx) error {
		if err := consumeToken(ctx, tx, caller.TenantID, token); err != nil {
			return err
		}
		a, err := lockAttempt(ctx, tx, caller, in.AttemptID)
		if err != nil {
			return err
		}
		if a.state != "ESCALATED" {
			existing = true
			return nil
		}
		if caller.PrincipalID == a.requester {
			return refuse(CodePermissionDenied, contracts.ReasonApproverNotDistinct,
				"the approver is the requester; a distinct human must decide")
		}
		// A stopped approver, or a stopped workload carrying the decision,
		// cannot approve; the attempt stays ESCALATED for another approver. The
		// workload may be what a lift starts again. It locks the approver, who is
		// then read as they stay until the commit.
		if approve {
			carrier := caller.ActorID
			if a.effectType == effectargs.AuthorityLift {
				carrier = ""
			}
			if err := requireNoStop(ctx, tx, caller.TenantID, "the approver or the workload carrying the decision", caller.PrincipalID, carrier); err != nil {
				return err
			}
		}
		if err := requireActiveHuman(ctx, tx, caller, "an approver"); err != nil {
			return err
		}
		if !bytes.Equal(in.ApprovalDigest, a.approvalDigest) {
			return refuse(CodeFailedPrecondition, "", "approval_digest is not the attempt's approval digest")
		}
		if !a.now.Before(a.approvalExpiresAt) {
			return errEscalationExpired
		}
		if !approve {
			if err := insertApproval(ctx, tx, caller, a.id, "REJECTED", in, nil, nil); err != nil {
				return err
			}
			return transition(ctx, tx, caller.TenantID, a.id, "ESCALATED", "REJECTED", contracts.ReasonApprovalRejected)
		}
		// An owner assertion that is present is verified now, whatever the
		// effect: against the approver's enrolled passkey, over the challenge
		// of this approver, attempt and digest, once, with a counter that never
		// goes backwards. One that does not verify refuses the approval.
		state := &ApprovalState{ApproverID: caller.PrincipalID, ApproverActorID: caller.ActorID, Approved: true, proof: in.StepUp}
		if in.OwnerAssertion != nil {
			challenge := OwnerChallengeV1(caller.TenantID, caller.PrincipalID, a.id, a.approvalDigest)
			verified, err := s.verifyOwnerAssertion(ctx, tx, caller, challenge, a.approvalExpiresAt, *in.OwnerAssertion)
			if err != nil {
				return err
			}
			state.OwnerAssertionVerified, state.owner = true, verified
		}
		if !state.OwnerAssertionVerified {
			only, err := onlyAPasskeyApproves(ctx, tx, a)
			if err != nil {
				return err
			}
			if only {
				return errOwnerAssertionRequired
			}
		}
		// An effect that needs step-up on the risk stored at escalation is
		// approved only with the owner's verified assertion or a proof, used up
		// here, after the decide token. The risk is judged again in readmit, on
		// the one it recomputes, so a class raised since the escalation needs
		// it too (and takes the proof from the approval state there).
		if s.approvalNeedsProof(a.risk, a.effectType) {
			if err := s.satisfyStepUp(ctx, tx, caller.TenantID, state); err != nil {
				return err
			}
		}
		if err := s.readmit(ctx, tx, a, state); err != nil {
			return err
		}
		// now() is when this transaction began. The window is judged once more
		// when every lock is its own.
		var over bool
		if err := tx.QueryRowContext(ctx, `SELECT clock_timestamp() >= $1`, a.approvalExpiresAt).Scan(&over); err != nil {
			return err
		}
		if over {
			return errEscalationExpired
		}
		// The record keeps the proof it used up and the assertion it
		// verified, once readmit has settled whether the effect needed one.
		var used *StepUp
		if state.proofUsed {
			used = in.StepUp
		}
		return insertApproval(ctx, tx, caller, a.id, "APPROVED", in, used, state.owner)
	})
	if err != nil {
		return Attempt{}, false, err
	}
	attempt, err := s.Get(ctx, caller, in.AttemptID)
	return attempt, existing, err
}

// needsStepUp: §10.1 step-up covers high and irreversible effects and
// authority widening (helm.authority.*, except a plan that only narrows and is
// never approved). A medium effect a mandate escalates is approved without it.
func needsStepUp(risk, effectType string) bool {
	return risk == string(mandates.RiskHigh) || risk == string(mandates.RiskIrreversible) ||
		effectargs.WidensAuthority(effectType) || effectType == effectargs.GitHubPullRequestMerge
}

// onlyAPasskeyApproves reports an approval that takes the approver's own passkey
// whatever Config.OwnerAssertionRequired. The Control Plane's issuer can mint
// every other proof, and with it nobody may end a stop, or enrol a passkey that
// could, in a tenant where a person has one. The claim asks again: a person may
// have got one since the approval.
func onlyAPasskeyApproves(ctx context.Context, tx *sql.Tx, a lockedAttempt) (bool, error) {
	if a.effectType == effectargs.AuthorityLift {
		return true, nil
	}
	if a.effectType != effectargs.AuthorityProvision {
		return false, nil
	}
	var content []byte
	var enrolled bool
	err := tx.QueryRowContext(ctx, `SELECT arguments, EXISTS (SELECT 1 FROM authority_principal_credentials WHERE tenant_id = $1)
		FROM authority_attempt_contents WHERE tenant_id = $1 AND attempt_id = $2`, a.tenantID, a.id).Scan(&content, &enrolled)
	if errors.Is(err, sql.ErrNoRows) || err == nil && !enrolled {
		return false, nil // readmit refuses an attempt without its content
	}
	if err != nil {
		return false, err
	}
	plan, err := effectargs.ParsePlan(a.effectType, content)
	if err != nil {
		return false, nil // and one whose plan does not parse
	}
	return slices.ContainsFunc(plan.Principals, func(p effectargs.PlanPrincipal) bool { return len(p.Credentials) > 0 }), nil
}

// approvalNeedsProof: with Config.OwnerAssertionRequired every approval needs
// the approver's passkey, whatever the risk. A mandate that sends an effect to a
// human means that human, not whoever mints the decide token.
func (s *Service) approvalNeedsProof(risk, effectType string) bool {
	return s.cfg.OwnerAssertionRequired || needsStepUp(risk, effectType)
}

var errEscalationExpired = refuse(CodeFailedPrecondition, contracts.ReasonApprovalTimeout, "the escalation expired")

var errStepUp = refuse(CodePermissionDenied, contracts.ReasonStepUpRequired,
	"approving a high-risk, irreversible or authority-widening effect needs a valid step-up proof")

var errOwnerAssertionRequired = refuse(CodePermissionDenied, contracts.ReasonOwnerAssertionRequired,
	"an approval needs the approver's own passkey assertion (owner_assertion), verified by the gateway; "+
		"a decide token and a step-up proof that the Control Plane's issuer signs are not accepted in its place")

// satisfyStepUp settles the step-up of an approval whose effect needs one
// (§10.1, helm-tracker#334): the approver's verified owner assertion satisfies
// it, and a step-up proof the request also carries is then not used.
// Otherwise the proof is used up, except when
// Config.OwnerAssertionRequired is on: the Control Plane's issuer signs the
// proof, so it is not the owner's act, and only the assertion is accepted
// (OWNER_ASSERTION_REQUIRED).
func (s *Service) satisfyStepUp(ctx context.Context, tx *sql.Tx, tenantID string, state *ApprovalState) error {
	if state.StepUpVerified {
		return nil
	}
	if state.OwnerAssertionVerified {
		state.StepUpVerified = true
		return nil
	}
	if s.cfg.OwnerAssertionRequired {
		return errOwnerAssertionRequired
	}
	if err := spendStepUp(ctx, tx, tenantID, state.proof); err != nil {
		return err
	}
	state.StepUpVerified, state.proofUsed = true, true
	return nil
}

// verifiedAssertion is an owner assertion the approval verified, with the
// challenge it signed and the counter it carried, for the approval record.
type verifiedAssertion struct {
	assertion OwnerAssertion
	challenge []byte
	signCount uint32
}

// verifyOwnerAssertion verifies, in the transaction of the act it is for, that
// person's own enrolled passkey signed challenge: VerifyAssertion against the
// credential's row, locked FOR UPDATE, whose counter is then stored. Every act
// that takes an owner's assertion verifies it here.
//
// The assertion is accepted once: authority_token_replay keeps it until
// expires, so challenge names an act that ends by then. It is recorded before
// the credential is locked, because an approval has already locked the expired
// rows of that table (its decide token): the same order for all, no deadlock.
//
// Any failure is OWNER_ASSERTION_REQUIRED, and the transaction rolls back with
// nothing used.
func (s *Service) verifyOwnerAssertion(ctx context.Context, tx *sql.Tx, person Caller, challenge []byte, expires time.Time, as OwnerAssertion) (*verifiedAssertion, error) {
	if err := CheckAssertionShape(as); err != nil {
		return nil, refuseAssertion("%v", err)
	}
	once := Token{Issuer: ownerAssertionIssuer, ID: hex.EncodeToString(signedPayloadDigest(as)), Scope: scopeOwnerAssertion, ExpiresAt: expires}
	if err := consumeToken(ctx, tx, person.TenantID, once); err != nil {
		if _, ok := errors.AsType[*Error](err); ok {
			return nil, refuseAssertion("this assertion was already presented, or its time is over")
		}
		return nil, err
	}
	cred, count, err := provision.LoadCredential(ctx, tx, person.TenantID, as.CredentialID, true)
	if errors.Is(err, provision.ErrNoCredential) {
		return nil, refuseAssertion("the tenant has no passkey with this credential id")
	}
	if err != nil {
		return nil, err
	}
	if cred.PrincipalID != person.PrincipalID {
		return nil, refuseAssertion("the passkey is another person's")
	}
	if err := s.requireRooted(ctx, tx, person.TenantID, as.CredentialID); err != nil {
		return nil, err
	}
	next, err := VerifyAssertion(cred.Credential, count, as, challenge, s.cfg.OwnerOrigins...)
	if err != nil {
		return nil, refuseAssertion("%v", err)
	}
	if next != count {
		if err := provision.SetSignCount(ctx, tx, person.TenantID, as.CredentialID, next); err != nil {
			return nil, err
		}
	}
	return &verifiedAssertion{assertion: as, challenge: challenge, signCount: next}, nil
}

// requireRooted refuses, with Config.OwnerAssertionRequired on, a passkey that no
// person stands behind (credentialRooted): what the Control Plane's
// issuer enrolled alone while the setting was off has no power once it is on.
func (s *Service) requireRooted(ctx context.Context, tx *sql.Tx, tenantID string, credentialID []byte) error {
	if !s.cfg.OwnerAssertionRequired {
		return nil
	}
	rooted, err := credentialRooted(ctx, tx, tenantID, credentialID)
	if err != nil {
		return err
	}
	if !rooted {
		return refuseAssertion("no person stands behind this passkey's enrolment: neither the tenant's genesis nor a plan signed with such a passkey enrolled it. " +
			"The operator can confirm it (helm-gateway confirm-passkey)")
	}
	return nil
}

func refuseAssertion(format string, args ...any) error {
	return refuse(CodePermissionDenied, contracts.ReasonOwnerAssertionRequired, "the owner assertion is not accepted: "+format, args...)
}

// usable reports whether p is a proof of this contract: a helm.gateway.stepup
// token of method webauthn, with the compact token to keep. The server checks
// the scope and the method on the verified token; this is the backstop for a
// caller that skipped it.
func (p *StepUp) usable() bool {
	return p != nil && p.Token.Scope == scopeStepUp && p.Method == stepUpMethodWebAuthn &&
		p.Raw != "" && len(p.Raw) <= MaxStepUpProofBytes
}

// spendStepUp uses a step-up proof up in the approval's own transaction,
// after the decide token. No proof, one that is not usable, and one that
// cannot be recorded (no iss, jti or exp; expired; already used) are all
// STEP_UP_REQUIRED. The transaction then rolls back, so neither the proof nor
// the decide token is used up.
func spendStepUp(ctx context.Context, tx *sql.Tx, tenantID string, proof *StepUp) error {
	if !proof.usable() {
		return errStepUp
	}
	if err := consumeToken(ctx, tx, tenantID, proof.Token); err != nil {
		var refusal *Error
		if errors.As(err, &refusal) {
			return errStepUp
		}
		return err
	}
	return nil
}

// insertApproval records an approval or a rejection. A step-up proof the
// approval used up is kept with it, exactly as received: the compact token,
// and its issuer, jti and method, which name the authority_token_replay row
// that spent it (§10.1). An owner assertion it verified is kept exactly as
// received too, with the challenge it signed and the counter it carried, so a
// later receipt binding can carry it and a verifier can check it again.
func insertApproval(ctx context.Context, tx *sql.Tx, caller Caller, attemptID, decision string, in DecideInput, proof *StepUp, owner *verifiedAssertion) error {
	var issuer, jti, method, raw any // NULL: the effect needed no step-up
	if proof != nil {
		issuer, jti, method, raw = proof.Token.Issuer, proof.Token.ID, proof.Method, proof.Raw
	}
	var credential, challenge, authData, clientData, signature, count any // NULL: no owner assertion
	if owner != nil {
		credential, challenge, authData = owner.assertion.CredentialID, owner.challenge, owner.assertion.AuthenticatorData
		clientData, signature, count = owner.assertion.ClientDataJSON, owner.assertion.Signature, int64(owner.signCount)
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO authority_approvals
			(tenant_id, attempt_id, approver_principal_id, approver_actor_id, decision, approval_digest, reason,
			 step_up_issuer, step_up_jti, step_up_method, step_up_proof,
			 owner_credential_id, owner_challenge, owner_authenticator_data, owner_client_data_json, owner_signature, owner_sign_count)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17)`,
		caller.TenantID, attemptID, caller.PrincipalID, caller.ActorID, decision, in.ApprovalDigest, in.Reason, issuer, jti, method, raw,
		credential, challenge, authData, clientData, signature, count)
	return err
}

// readmit re-runs admission for an ESCALATED attempt with its approval, on
// the request the attempt stored.
func (s *Service) readmit(ctx context.Context, tx *sql.Tx, a lockedAttempt, approval *ApprovalState) error {
	var content []byte
	err := tx.QueryRowContext(ctx, `SELECT arguments FROM authority_attempt_contents WHERE tenant_id = $1 AND attempt_id = $2`,
		a.tenantID, a.id).Scan(&content)
	if errors.Is(err, sql.ErrNoRows) {
		return refuse(CodeFailedPrecondition, contracts.ReasonPreconditionFailed, "the attempt's content is no longer retained")
	}
	if err != nil {
		return err
	}
	args, err := validateArguments(a.effectType, a.target, content)
	if err != nil {
		return refuse(CodeFailedPrecondition, contracts.ReasonSchemaViolation, "this gateway no longer reads the attempt's arguments, ask again: %v", err)
	}
	in := ProposeInput{
		MandateID: a.mandateID, EffectType: a.effectType, Target: a.target, Arguments: content,
		Quote: a.quote, Distinct: a.distinct, mandateFree: a.liftOfAService(),
	}
	requester := a.originalCaller()
	if requester.PrincipalID == projectionPrincipal {
		err := tx.QueryRowContext(ctx, `SELECT descriptor_digest FROM authority_projection_bindings
			WHERE tenant_id=$1 AND attempt_id=$2`, a.tenantID, a.id).Scan(&in.projection)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if in.projection != "" && s.cfg.ProjectionDirectory == "" {
			return projectionRefusal()
		}
	}
	return s.admit(ctx, tx, requester, in, args, a.id, a.argumentDigest, a.targetDigest, approval, "ESCALATED")
}

// Cancel withdraws an ESCALATED or ADMITTED attempt (ADR-0001 narrowing,
// ADR-0003 release). A propose token cancels only its own principal's
// attempt; a stop token (single-use) lets an active human operator cancel
// another's. ADMITTED voids the permit and releases every held exposure in
// the same transaction. An attempt already DENIED, REJECTED, EXPIRED or
// CANCELLED is returned unchanged with existing true; DISPATCHING or later
// is failed_precondition.
func (s *Service) Cancel(ctx context.Context, caller Caller, token Token, attemptID string) (Attempt, bool, error) {
	if err := checkCaller(caller); err != nil {
		return Attempt{}, false, err
	}
	if err := checkAttemptID(attemptID); err != nil {
		return Attempt{}, false, err
	}
	var existing bool
	err := s.inTenant(ctx, caller.TenantID, func(tx *sql.Tx) error {
		if token.Scope == scopeStop {
			if err := consumeToken(ctx, tx, caller.TenantID, token); err != nil {
				return err
			}
		}
		a, err := lockAttempt(ctx, tx, caller, attemptID)
		if err != nil {
			return err
		}
		switch token.Scope {
		case scopePropose:
			if caller.PrincipalID != a.requester {
				return refuse(CodePermissionDenied, contracts.ReasonInsufficientPrivilege,
					"a propose token cancels only its own principal's attempts; an operator uses a stop token")
			}
		case scopeStop:
			if err := requireActiveHuman(ctx, tx, caller, "an operator"); err != nil {
				return err
			}
		default:
			return refuse(CodePermissionDenied, contracts.ReasonInsufficientPrivilege, "the token's scope does not cover Cancel")
		}
		// What a session asked for outlives it (EndEpisode).
		if err := requireOpenEpisode(ctx, tx, caller); err != nil {
			return err
		}
		switch a.state {
		case "DENIED", "REJECTED", "EXPIRED", "CANCELLED":
			existing = true
			return nil
		case "ESCALATED":
			return transition(ctx, tx, caller.TenantID, a.id, "ESCALATED", "CANCELLED", "")
		case "ADMITTED":
			return cancelAdmitted(ctx, tx, caller.TenantID, a.id, "cancel", "")
		}
		return refuse(CodeFailedPrecondition, "", "an attempt in %s can no longer be cancelled; a dispatched call cannot be retracted", a.state)
	})
	if err != nil {
		return Attempt{}, false, err
	}
	attempt, err := s.Get(ctx, caller, attemptID)
	return attempt, existing, err
}

// cancelAdmitted voids an admitted attempt's unused permit and releases every
// exposure it holds. The caller holds the attempt's row lock.
func cancelAdmitted(ctx context.Context, tx *sql.Tx, tenantID, attemptID, cause string, reason contracts.ReasonCode) error {
	if _, err := tx.ExecContext(ctx, `UPDATE authority_permits SET voided_at = now(), void_reason_code = NULLIF($3, '')
		WHERE tenant_id = $1 AND attempt_id = $2 AND consumed_at IS NULL AND voided_at IS NULL`,
		tenantID, attemptID, string(reason)); err != nil {
		return err
	}
	if err := release(ctx, tx, tenantID, attemptID, cause); err != nil {
		return err
	}
	return transition(ctx, tx, tenantID, attemptID, "ADMITTED", "CANCELLED", reason)
}

// cancelUnsent cancels an admitted attempt that the gateway will not send,
// though nobody decided against the act: the same work may propose it again.
// An attempt that a person or its own requester cancelled stays the answer.
func cancelUnsent(ctx context.Context, tx *sql.Tx, tenantID, attemptID, cause string, reason contracts.ReasonCode) error {
	if err := cancelAdmitted(ctx, tx, tenantID, attemptID, cause, reason); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `UPDATE authority_effect_attempts SET certainly_failed = true
		WHERE tenant_id = $1 AND attempt_id = $2`, tenantID, attemptID)
	return err
}

// CancelReaching cancels the workspace's admitted attempts whose target reaches
// reports true for: an account was disconnected, so their permits are voided
// and their reservations released. Nothing was sent, so each act may be
// proposed again.
func (s *Service) CancelReaching(ctx context.Context, tenantID, workspaceID string, reaches func(target string) bool) error {
	return s.inTenant(ctx, tenantID, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT attempt_id, target FROM authority_effect_attempts
			WHERE tenant_id = $1 AND workspace_id = $2 AND state = 'ADMITTED' ORDER BY attempt_id FOR UPDATE`, tenantID, workspaceID)
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		var ids []string
		for rows.Next() {
			var id, target string
			if err := rows.Scan(&id, &target); err != nil {
				return err
			}
			if reaches(target) {
				ids = append(ids, id)
			}
		}
		if err := rows.Err(); err != nil {
			return err
		}
		for _, id := range ids {
			if err := cancelUnsent(ctx, tx, tenantID, id, "connection-revoked", contracts.ReasonPreconditionFailed); err != nil {
				return err
			}
		}
		return nil
	})
}

// transition moves the attempt from one state to another and bumps its
// version.
func transition(ctx context.Context, tx *sql.Tx, tenantID, attemptID, from, to string, reason contracts.ReasonCode) error {
	res, err := tx.ExecContext(ctx, `UPDATE authority_effect_attempts SET state = $4, reason_code = $5, version = version + 1, updated_at = now()
		WHERE tenant_id = $1 AND attempt_id = $2 AND state = $3`, tenantID, attemptID, from, to, string(reason))
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return errors.New("admission: the attempt changed state during the transition")
	}
	return nil
}

// release moves every held exposure of the attempt to released: the counter
// gives the amount back, and a reversing posting records it (ADR-0003, a
// lower-exposure transition in the transaction that makes it).
func release(ctx context.Context, tx *sql.Tx, tenantID, attemptID, cause string) error {
	return settleHeld(ctx, tx, tenantID, attemptID, "released", cause)
}

// settleHeld moves every held exposure of the attempt to kind, released or
// confirmed, in the transaction that makes the transition (ADR-0003). Each
// move is a reversing held posting and, for confirmed, a confirmed posting of
// the same amount; the counter moves the amount out of reserved, and into
// used for confirmed. A distinct value keeps its place in used even when the
// attempt's exposure is released: the value stays recorded as seen, so a later
// call that names it adds nothing, and to give its place back would admit one
// value more each time.
func settleHeld(ctx context.Context, tx *sql.Tx, tenantID, attemptID, kind, cause string) error {
	rows, err := tx.QueryContext(ctx, `SELECT e.limit_id::text, e.bucket_start, e.amount, l.measure='sum' AND l.window_kind<>'none', l.measure='distinct'
		FROM authority_exposures e JOIN authority_limits l USING (tenant_id,limit_id)
		WHERE e.tenant_id = $1 AND e.attempt_id = $2 AND e.kind = 'held'
		ORDER BY e.limit_id, e.bucket_start FOR UPDATE OF e`, tenantID, attemptID)
	if err != nil {
		return err
	}
	type held struct {
		limitID string
		start   time.Time
		amount  int64
		rolling bool
		stays   bool // the amount moves into used, not back to the limit
	}
	var exposures []held
	for rows.Next() {
		var h held
		if err := rows.Scan(&h.limitID, &h.start, &h.amount, &h.rolling, &h.stays); err != nil {
			_ = rows.Close()
			return err
		}
		h.stays = h.stays || kind == "confirmed"
		exposures = append(exposures, h)
	}
	if err := rows.Close(); err != nil {
		return err
	}
	for _, h := range exposures {
		if h.rolling {
			if err := lockBudgetWindow(ctx, tx, tenantID, h.limitID); err != nil {
				return err
			}
		}
	}
	for _, h := range exposures {
		used := int64(0)
		if h.stays {
			used = 1
		}
		if _, err := tx.ExecContext(ctx, `UPDATE authority_counters SET reserved = reserved - $4, used = used + $4 * $5
			WHERE tenant_id = $1 AND limit_id = $2 AND bucket_start = $3`, tenantID, h.limitID, h.start, h.amount, used); err != nil {
			return err
		}
		if h.amount != 0 {
			if _, err := tx.ExecContext(ctx, `INSERT INTO authority_postings (tenant_id, attempt_id, limit_id, bucket_start, kind, amount, cause)
				VALUES ($1, $2, $3, $4, 'held', $5, $6)`, tenantID, attemptID, h.limitID, h.start, -h.amount, "reverse:"+cause); err != nil {
				return err
			}
			if kind == "confirmed" {
				if _, err := tx.ExecContext(ctx, `INSERT INTO authority_postings (tenant_id, attempt_id, limit_id, bucket_start, kind, amount, cause)
					VALUES ($1, $2, $3, $4, 'confirmed', $5, $6)`, tenantID, attemptID, h.limitID, h.start, h.amount, cause); err != nil {
					return err
				}
			}
		}
		amount := h.amount
		if kind == "released" {
			amount = 0
		}
		if _, err := tx.ExecContext(ctx, `UPDATE authority_exposures SET kind = $5, amount = $6
			WHERE tenant_id = $1 AND attempt_id = $2 AND limit_id = $3 AND bucket_start = $4`,
			tenantID, attemptID, h.limitID, h.start, kind, amount); err != nil {
			return err
		}
	}
	return nil
}

// consumeToken records a single-use token's jti in the caller's transaction,
// after purging the tenant's rows whose token has expired past the skew
// allowance. A jti already recorded is refused. A refused call rolls the
// record back with everything else, so only an accepted operation uses up
// its token.
func consumeToken(ctx context.Context, tx *sql.Tx, tenantID string, token Token) error {
	if token.ID == "" || token.Issuer == "" || token.ExpiresAt.IsZero() {
		return refuse(CodePermissionDenied, contracts.ReasonInsufficientPrivilege, "a single-use token needs iss, jti and exp")
	}
	// The validator accepts a token until exp plus the skew by the gateway's
	// clock; the purge below runs on the database's. Refusing, by the database
	// clock, any token the purge could already have forgotten means a purge
	// never makes an accepted token replayable, whatever the clocks say.
	var stale bool
	if err := tx.QueryRowContext(ctx, `SELECT $1::timestamptz < now() - interval '30 seconds'`, token.ExpiresAt).Scan(&stale); err != nil {
		return err
	}
	if stale {
		return refuse(CodePermissionDenied, contracts.ReasonInsufficientPrivilege, "the token has expired")
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM authority_token_replay
		WHERE tenant_id = $1 AND expires_at < now() - interval '30 seconds'`, tenantID); err != nil {
		return err
	}
	res, err := tx.ExecContext(ctx, `INSERT INTO authority_token_replay (tenant_id, issuer, jti, scope, expires_at)
		VALUES ($1, $2, $3, $4, $5) ON CONFLICT DO NOTHING`, tenantID, token.Issuer, token.ID, token.Scope, token.ExpiresAt)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return refuseUsedToken()
	}
	// now() is when this transaction began. One that waited since then may find
	// the record of an earlier use purged by another act, so the token is
	// compared with the time once more, after its own record is written.
	if err := tx.QueryRowContext(ctx, `SELECT $1::timestamptz < clock_timestamp() - interval '30 seconds'`, token.ExpiresAt).Scan(&stale); err != nil {
		return err
	}
	if stale {
		return refuse(CodePermissionDenied, contracts.ReasonInsufficientPrivilege, "the token has expired")
	}
	return nil
}

func refuseUsedToken() error {
	return refuse(CodePermissionDenied, contracts.ReasonInsufficientPrivilege, "the token was already used; decide and stop tokens are single-use")
}

// checkUnused refuses a single-use token that is already recorded, before the
// caller takes a place that others wait behind. consumeToken decides.
func checkUnused(ctx context.Context, tx *sql.Tx, tenantID string, token Token) error {
	var used bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM authority_token_replay
		WHERE tenant_id = $1 AND issuer = $2 AND jti = $3)`, tenantID, token.Issuer, token.ID).Scan(&used); err != nil {
		return err
	}
	if used {
		return refuseUsedToken()
	}
	return nil
}

// requireActiveHuman: approvers, operators and people who connect accounts are
// active human principals of the tenant, per the gateway's own principal rows,
// never a token claim.
func requireActiveHuman(ctx context.Context, tx *sql.Tx, caller Caller, role string) error {
	var kind, status string
	err := tx.QueryRowContext(ctx, `SELECT kind, status FROM authority_principals WHERE tenant_id = $1 AND principal_id = $2`,
		caller.TenantID, caller.PrincipalID).Scan(&kind, &status)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && (kind != string(mandates.PrincipalHuman) || status != "active")) {
		return refuse(CodePermissionDenied, contracts.ReasonInsufficientPrivilege, "%s must be an active human principal of the tenant", role)
	}
	return err
}

// requireNoStop refuses the act of a person when a stop covers one of
// principals: the person, or a workload that carries the act. who names them in
// the refusal.
func requireNoStop(ctx context.Context, tx *sql.Tx, tenantID, who string, principals ...string) error {
	stops, err := principalStops(ctx, tx, tenantID, principals...)
	if err != nil {
		return err
	}
	if len(stops) > 0 {
		return refuse(CodePermissionDenied, contracts.ReasonEmergencyStopFenced, "%s is stopped", who)
	}
	return nil
}

// liftOfAService reports a lift that a service asked for: it has no mandate.
func (a lockedAttempt) liftOfAService() bool {
	return a.effectType == effectargs.AuthorityLift && a.mandateID == ""
}

// lockedAttempt is an attempt row locked FOR UPDATE, with the database time.
type lockedAttempt struct {
	tenantID, id, workspaceID       string
	requester, requesterActor       string
	state, risk, effectType, target string
	mandateID                       string
	workItemID, organizationVersion string
	approvalDigest                  []byte
	approvalExpiresAt, now          time.Time
	dispatchDeadline                sql.NullTime
	argumentDigest, targetDigest    []byte
	quote                           []Amount
	distinct                        []DistinctValue
	// fence, when set, replaces the configured dispatch fence for the claim
	// (ClaimModelCall: a model call may run for minutes).
	fence time.Duration
}

// Claim and re-admission evaluate the authenticated work of the original
// requester, including when a control-plane credential resumes the operation.
func (a lockedAttempt) originalCaller() Caller {
	c := Caller{TenantID: a.tenantID, WorkspaceID: a.workspaceID, PrincipalID: a.requester, ActorID: a.requesterActor}
	if a.workItemID != "" {
		c.Episode = &Episode{WorkItemID: a.workItemID, OrganizationVersionID: a.organizationVersion}
	}
	return c
}

func lockAttempt(ctx context.Context, tx *sql.Tx, caller Caller, attemptID string) (lockedAttempt, error) {
	a := lockedAttempt{tenantID: caller.TenantID}
	var risk, mandate sql.NullString
	var expires sql.NullTime
	var quote, distinct []byte
	err := tx.QueryRowContext(ctx, `SELECT attempt_id, workspace_id, requester_principal_id, requester_actor_id, state, risk_class,
			effect_type, target, mandate_id::text, approval_digest, approval_expires_at, argument_digest, target_digest,
			quote, distinct_values, dispatch_deadline, now(), CASE WHEN episode_id IS NOT NULL THEN case_id ELSE '' END, COALESCE(organization_version_id,'')
		FROM authority_effect_attempts WHERE tenant_id = $1 AND attempt_id = $2 AND workspace_id = $3
			AND ($4 = '' OR (episode_id = $4 AND requester_principal_id = $5)) FOR UPDATE`,
		caller.TenantID, attemptID, caller.WorkspaceID, episodeScope(caller), caller.PrincipalID).Scan(&a.id, &a.workspaceID, &a.requester, &a.requesterActor, &a.state, &risk,
		&a.effectType, &a.target, &mandate, &a.approvalDigest, &expires, &a.argumentDigest, &a.targetDigest, &quote, &distinct,
		&a.dispatchDeadline, &a.now, &a.workItemID, &a.organizationVersion)
	if errors.Is(err, sql.ErrNoRows) {
		return a, errNotFound
	}
	if err != nil {
		return a, err
	}
	a.risk, a.mandateID, a.approvalExpiresAt = risk.String, mandate.String, expires.Time
	if err := json.Unmarshal(quote, &a.quote); err != nil {
		return a, err
	}
	var stored []storedDistinct
	if err := json.Unmarshal(distinct, &stored); err != nil {
		return a, err
	}
	for _, d := range stored {
		a.distinct = append(a.distinct, DistinctValue{Unit: d.Unit, Digest: d.Digest})
	}
	return a, nil
}

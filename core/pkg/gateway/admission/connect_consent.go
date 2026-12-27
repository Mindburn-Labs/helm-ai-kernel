package admission

// quantum_posture: verifies classical WebAuthn assertions as
// owner_assertion.go does; no post-quantum claim.

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/contracts"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters/provision"
)

// MaxConnectConsent is how far ahead of the database's time an assertion for a
// connect link may expire.
const MaxConnectConsent = 10 * time.Minute

// ConnectConsent is what a connect link is asked for, with the consent of the
// person who connects the account.
type ConnectConsent struct {
	Provider, ReturnURL string
	BrowserBinding      []byte
	// Assertion is the person's own passkey over ConnectChallengeV1, as
	// received, and ExpiresAt the time it signs; nil when there is none.
	Assertion *OwnerAssertion
	ExpiresAt time.Time
}

var errConnectConsentRequired = refuse(CodePermissionDenied, contracts.ReasonOwnerAssertionRequired,
	"connecting an account needs the passkey assertion of the person who connects it (owner_assertion), verified by the gateway; "+
		"a token that the Control Plane's issuer signs is not accepted in its place")

// SpendConnectConsent uses up a person's consent to one connect link in tx, the
// transaction bound to caller's tenant that makes the link: both commit or
// neither does, so one assertion makes at most one link. tx has its place in the
// tenant's queue (Act) and has done nothing else. caller is the service that asks
// for the link.
//
// It returns the person, whose passkey signed. The rule is Approve's: an active
// human of the tenant, not stopped, and neither is what carries the consent nor
// the tenant. An assertion that is present is verified whatever the
// configuration. None is refused with Config.OwnerAssertionRequired, and
// otherwise nothing is spent, there is no person, and the service must not be
// stopped.
//
// A gateway whose policy is not the active one makes no link either: one without
// the setting, beside one that has it, would ask for no passkey.
func (s *Service) SpendConnectConsent(ctx context.Context, tx *sql.Tx, caller Caller, in ConnectConsent) (person string, err error) {
	if err := s.checkPolicy(ctx, tx); err != nil {
		return "", err
	}
	if in.Assertion == nil && s.cfg.OwnerAssertionRequired {
		return "", errConnectConsentRequired
	}
	stops, err := stopsOn(ctx, tx, caller.TenantID, []string{"tenant:" + caller.TenantID})
	if err != nil {
		return "", err
	}
	if len(stops) > 0 {
		return "", refuse(CodePermissionDenied, contracts.ReasonEmergencyStopFenced, "the tenant is stopped: no account is connected")
	}
	if in.Assertion == nil {
		return "", requireNoStop(ctx, tx, caller.TenantID, "the service that asks for the link", caller.PrincipalID, caller.ActorID)
	}
	if err := CheckAssertionShape(*in.Assertion); err != nil {
		return "", refuseAssertion("%v", err)
	}
	// Whose passkey it is never changes, so this read needs no lock.
	cred, _, err := provision.LoadCredential(ctx, tx, caller.TenantID, in.Assertion.CredentialID, false)
	if errors.Is(err, provision.ErrNoCredential) {
		return "", refuseAssertion("the tenant has no passkey with this credential id")
	}
	if err != nil {
		return "", err
	}
	human := Caller{TenantID: caller.TenantID, PrincipalID: cred.PrincipalID}
	if err := requireNoStop(ctx, tx, caller.TenantID, "the person who connects the account or the service that asks for the link",
		cred.PrincipalID, caller.PrincipalID, caller.ActorID); err != nil {
		return "", err
	}
	if err := requireActiveHuman(ctx, tx, human, "the person who connects an account"); err != nil {
		return "", err
	}
	challenge := ConnectChallengeV1(ConnectTerms{TenantID: caller.TenantID, WorkspaceID: caller.WorkspaceID, PrincipalID: cred.PrincipalID,
		Provider: in.Provider, ReturnURL: in.ReturnURL, BrowserBinding: in.BrowserBinding, ExpiresAt: in.ExpiresAt})
	if _, err := s.verifyOwnerAssertion(ctx, tx, human, challenge, in.ExpiresAt, *in.Assertion); err != nil {
		return "", err
	}
	// The assertion is kept as used until it expires. So it must expire, and
	// soon: one signed long ago, or for a time far ahead, is refused. The clock
	// is read after the record is written, not at the start of the transaction:
	// a request that waited past the time could follow the purge of an earlier
	// record of the same assertion.
	var current bool
	if err := tx.QueryRowContext(ctx, `SELECT $1::timestamptz > clock_timestamp() AND $1::timestamptz <= clock_timestamp() + $2 * interval '1 second'`,
		in.ExpiresAt, MaxConnectConsent.Seconds()).Scan(&current); err != nil {
		return "", err
	}
	if !current {
		return "", refuseAssertion("it expires in the past, or later than %s from now", MaxConnectConsent)
	}
	return cred.PrincipalID, nil
}

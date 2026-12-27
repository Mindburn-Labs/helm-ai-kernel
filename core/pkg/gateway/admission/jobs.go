package admission

import (
	"context"
	"database/sql"
	"log/slog"
	"time"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/contracts"
)

// The jobs the gateway enqueues (TA §6.1-6.3): River jobs in the same
// Postgres, enqueued in the transaction that makes them due.
const (
	// JobExpire ends an attempt whose approval window or unused permit lapsed.
	JobExpire = "expire"
	// JobReconcile drives a dispatched attempt to an outcome by read-back.
	JobReconcile = "reconcile"
)

// Job is one job to enqueue. RunAt is when it is due; zero lets the queue
// apply its own first delay.
type Job struct {
	Kind        string
	TenantID    string
	WorkspaceID string
	AttemptID   string
	RunAt       time.Time
}

// Enqueuer inserts jobs in the caller's transaction, so a job exists exactly
// when the state change that needs it commits.
type Enqueuer interface {
	EnqueueTx(ctx context.Context, tx *sql.Tx, job Job) error
}

func (s *Service) enqueue(ctx context.Context, tx *sql.Tx, job Job) error {
	if s.cfg.Jobs == nil {
		return nil
	}
	return s.cfg.Jobs.EnqueueTx(ctx, tx, job)
}

// Expire writes EXPIRED (APPROVAL_TIMEOUT) for an ESCALATED attempt whose
// approval window has passed, and cancels an ADMITTED one (PERMIT_EXPIRED)
// whose permit nobody used in time, which frees its reservation and its
// once-key. A permit of another policy than the active one, as from before an
// upgrade, is never used, so its attempt ends at once (AUTHORITY_CHANGED). It locks the attempt FOR UPDATE, as Approve and the claim do, so
// each pair makes exactly one transition: whichever locks second finds another
// state and changes nothing. It returns a non-zero time when the attempt has
// not lapsed yet by the database clock, for the job to run again then.
func (s *Service) Expire(ctx context.Context, tenantID, workspaceID, attemptID string) (notBefore time.Time, err error) {
	err = s.inTenant(ctx, tenantID, func(tx *sql.Tx) error {
		a, err := lockAttempt(ctx, tx, Caller{TenantID: tenantID, WorkspaceID: workspaceID}, attemptID)
		if err != nil {
			return err
		}
		switch a.state {
		case "ESCALATED":
			if a.now.Before(a.approvalExpiresAt) {
				notBefore = a.approvalExpiresAt
				return nil
			}
			return transition(ctx, tx, tenantID, attemptID, "ESCALATED", "EXPIRED", contracts.ReasonApprovalTimeout)
		case "ADMITTED":
			var expires time.Time
			var binding sql.NullString
			if err := tx.QueryRowContext(ctx, `SELECT expires_at, policy_binding FROM authority_permits
				WHERE tenant_id = $1 AND attempt_id = $2 AND consumed_at IS NULL AND voided_at IS NULL`, tenantID, attemptID).Scan(&expires, &binding); err != nil {
				return err
			}
			// Every claim refuses a permit of another policy. Only a gateway
			// under the active one can tell.
			if binding.String != s.policyBinding && s.checkPolicy(ctx, tx) == nil {
				return cancelUnsent(ctx, tx, tenantID, attemptID, "policy-changed", contracts.ReasonAuthorityChanged)
			}
			if a.now.Before(expires) {
				notBefore = expires
				return nil
			}
			return cancelUnsent(ctx, tx, tenantID, attemptID, "permit-expired", contracts.ReasonPermitExpired)
		}
		return nil
	})
	return notBefore, err
}

// Reconcile reads a dispatched attempt back once, as Observe does, with no
// caller: the gateway itself drives it (TA §4.3). resolved is true once the
// attempt has an outcome or needs nothing more. A DISPATCHING attempt inside
// its fence returns the fence as notBefore. With final set, an attempt still
// unresolved is handed to a human (ESCALATED_TO_HUMAN, its reservation held)
// in a transaction of its own, whatever made the read-back fail: a missing
// adapter, lost content or a cancelled context must not leave it UNKNOWN with
// no job.
func (s *Service) Reconcile(ctx context.Context, tenantID, workspaceID, attemptID string, final bool) (resolved bool, notBefore time.Time, err error) {
	_, fence, readErr := s.observeAttempt(ctx, tenantID, workspaceID, attemptID)
	switch {
	case readErr == nil && !fence.IsZero():
		return false, fence, nil
	case readErr != nil && !final:
		return false, time.Time{}, readErr
	case readErr != nil:
		slog.ErrorContext(ctx, "the last reconciliation read-back failed; handing the attempt to a human",
			"attempt_id", attemptID, "error", readErr)
	}
	handoff, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	err = s.inTenant(handoff, tenantID, func(tx *sql.Tx) error {
		a, err := lockAttempt(handoff, tx, Caller{TenantID: tenantID, WorkspaceID: workspaceID}, attemptID)
		if err != nil {
			return err
		}
		switch a.state {
		case "UNKNOWN", "DISPATCHED", "DISPATCHING":
		default:
			resolved = true
			return nil
		}
		if !final {
			return nil
		}
		if a.state != "UNKNOWN" {
			if err := transition(handoff, tx, tenantID, attemptID, a.state, "UNKNOWN", ""); err != nil {
				return err
			}
		}
		resolved = true
		return transition(handoff, tx, tenantID, attemptID, "UNKNOWN", "ESCALATED_TO_HUMAN", "")
	})
	return resolved, time.Time{}, err
}

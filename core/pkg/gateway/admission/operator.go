package admission

// What the operator does with the schema owner's connection besides migrating
// and ActivatePolicy (migration 28).
//
// quantum_posture: lists and marks classical WebAuthn credentials; nothing here
// signs or verifies, and no post-quantum claim is made.

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters/provision"
)

// UnconfirmedPasskey is an enrolled passkey that counts for nothing while
// Config.OwnerAssertionRequired is on: see credentialRooted.
type UnconfirmedPasskey struct {
	TenantID, PrincipalID, RPID string
	CredentialID                []byte
	// AttemptID is the plan that enrolled it; empty for a genesis passkey whose
	// proof does not verify.
	AttemptID  string
	EnrolledAt time.Time
}

// beginOperator begins a transaction that reads the passkeys and the permits of
// every tenant. Row security would show another role none at all, which reads
// like "none is left": such a role is refused instead.
func beginOperator(ctx context.Context, db *sql.DB) (*sql.Tx, error) {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	var allowed bool
	if err := tx.QueryRowContext(ctx, `SELECT set_config('helm_gateway.operator_reads', 'on', true) IS NOT NULL AND EXISTS (
		SELECT 1 FROM pg_policy p, unnest(p.polroles) AS r(role) WHERE p.polrelid = 'authority_principal_credentials'::regclass
			AND p.polname = 'operator_reads' AND pg_has_role(r.role, 'USAGE'))`).Scan(&allowed); err != nil {
		return nil, errors.Join(err, tx.Rollback())
	}
	if !allowed {
		return nil, errors.Join(errors.New("only the schema owner reads across tenants: use the connection helm-gateway migrate uses"), tx.Rollback())
	}
	return tx, nil
}

// UnconfirmedPasskeys lists them for every tenant, by the rule that an approval
// uses. The operator's own policies do not show the kept plans, so each passkey
// is judged with its tenant bound, as the runtime role sees it.
func UnconfirmedPasskeys(ctx context.Context, db *sql.DB) ([]UnconfirmedPasskey, error) {
	tx, err := beginOperator(ctx, db)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	enrolled, err := enrolledPasskeys(ctx, tx)
	if err != nil {
		return nil, err
	}
	var out []UnconfirmedPasskey
	for _, p := range enrolled {
		if _, err := tx.ExecContext(ctx, `SELECT set_config('app.current_tenant', $1, true)`, p.TenantID); err != nil {
			return nil, err
		}
		counts, err := credentialRooted(ctx, tx, p.TenantID, p.CredentialID)
		if err != nil {
			return nil, err
		}
		if !counts {
			out = append(out, p)
		}
	}
	return out, nil
}

// enrolledPasskeys reads every passkey of every tenant.
func enrolledPasskeys(ctx context.Context, tx *sql.Tx) ([]UnconfirmedPasskey, error) {
	rows, err := tx.QueryContext(ctx, `SELECT tenant_id, principal_id, rp_id, credential_id, COALESCE(enrolled_attempt_id::text, ''), created_at
		FROM authority_principal_credentials ORDER BY tenant_id, principal_id, created_at`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []UnconfirmedPasskey
	for rows.Next() {
		var p UnconfirmedPasskey
		if err := rows.Scan(&p.TenantID, &p.PrincipalID, &p.RPID, &p.CredentialID, &p.AttemptID, &p.EnrolledAt); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// ConfirmPasskey records that the operator knows whose passkey this is, and
// returns that person. From then on it counts, and so does every passkey
// enrolled by a plan it approved. The runtime role has no right to do this.
func ConfirmPasskey(ctx context.Context, db *sql.DB, tenantID string, credentialID []byte) (principalID string, err error) {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return "", err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `SELECT set_config('app.current_tenant', $1, true)`, tenantID); err != nil {
		return "", err
	}
	passkey, _, err := provision.LoadCredential(ctx, tx, tenantID, credentialID, false)
	if err != nil {
		return "", err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO authority_confirmed_passkeys (tenant_id, credential_id) VALUES ($1, $2)
		ON CONFLICT (tenant_id, credential_id) DO NOTHING`, tenantID, credentialID); err != nil {
		return "", err
	}
	return passkey.PrincipalID, tx.Commit()
}

// EnqueueStalePermits queues the timer of every admitted attempt whose unused
// permit was issued under another policy than the active one, and returns how
// many there are. Such a permit is never used, and a release before permits had
// timers left it with its hold for good. The timer ends the attempt as CANCELLED
// with a reason and gives the hold back (Expire).
func EnqueueStalePermits(ctx context.Context, db *sql.DB, jobs Enqueuer) (int, error) {
	tx, err := beginOperator(ctx, db)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()
	rows, err := tx.QueryContext(ctx, `SELECT a.tenant_id, a.workspace_id, a.attempt_id
		FROM authority_effect_attempts a JOIN authority_permits p ON p.tenant_id = a.tenant_id AND p.attempt_id = a.attempt_id
		WHERE a.state = 'ADMITTED' AND p.consumed_at IS NULL AND p.voided_at IS NULL
			AND p.policy_binding IS DISTINCT FROM (SELECT gateway_lock_policy_binding())
		ORDER BY a.tenant_id, a.attempt_id`)
	if err != nil {
		return 0, err
	}
	defer func() { _ = rows.Close() }()
	var stale []Job
	for rows.Next() {
		job := Job{Kind: JobExpire}
		if err := rows.Scan(&job.TenantID, &job.WorkspaceID, &job.AttemptID); err != nil {
			return 0, err
		}
		stale = append(stale, job)
	}
	if err := rows.Err(); err != nil {
		return 0, err
	}
	for _, job := range stale {
		if err := jobs.EnqueueTx(ctx, tx, job); err != nil {
			return 0, err
		}
	}
	return len(stale), tx.Commit()
}

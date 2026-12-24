package adapters

import (
	"context"
	"database/sql"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/contracts"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/effectargs"
)

// NotStopped refuses a change of authority that has been stopped since its
// dispatch claim. The scopes are the claim's: the tenant, the effect type, who
// asked for the change and the workload that carried the request, and the workload
// that dispatches it with the one that its token names. A stop of the tenant does
// not hold back a change that only narrows. It reads in tx, the transaction that
// applies the change, which took its place in the tenant's queue
// (mandates.SharePlace) first, so that a stop answers before it or after it.
func NotStopped(ctx context.Context, tx *sql.Tx, tenantID, attemptID, effectType string) error {
	narrows := effectType == effectargs.AuthorityNarrow || effectType == effectargs.AuthorityWorkReassignmentRevoke
	var stopped bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM authority_stops
		WHERE tenant_id = $1 AND lifted_at IS NULL AND (expires_at IS NULL OR expires_at > now())
		AND (scope_kind = 'tenant' AND NOT $4::boolean
			OR scope_kind = 'effect_type' AND scope_key = $3
			OR scope_kind = 'principal' AND scope_key IN (
				SELECT unnest(ARRAY[requester_principal_id, requester_actor_id]) FROM authority_effect_attempts WHERE tenant_id = $1 AND attempt_id = $2::uuid
				UNION ALL
				SELECT unnest(ARRAY[claimed_by_principal_id, claimed_by_actor_id]) FROM authority_permits WHERE tenant_id = $1 AND attempt_id = $2::uuid)))`,
		tenantID, attemptID, effectType, narrows).Scan(&stopped); err != nil {
		return err
	}
	if stopped {
		return Refuse(contracts.ReasonEmergencyStopFenced, "it was stopped before the change was applied")
	}
	return nil
}

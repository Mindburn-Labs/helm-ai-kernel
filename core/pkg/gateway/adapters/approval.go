package adapters

import (
	"context"
	"database/sql"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/contracts"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/effectargs"
)

// StillAllowed refuses a change of authority whose claim is done, but which has
// been stopped since: a stop covers the tenant, the effect type or anyone the
// attempt's records name (who asked, approved and claimed it, and the workload
// that carried each call), or the approver is no active human. A stop of the
// tenant holds back nothing that only narrows, as at the claim. It reads in tx,
// the transaction that applies the change, which has its place in the tenant's
// queue (mandates.SharePlace) and holds the approver's row, so that what it finds
// stays true until tx commits.
func StillAllowed(ctx context.Context, tx *sql.Tx, tenantID, attemptID, effectType string) error {
	var stopped, gone bool
	if err := tx.QueryRowContext(ctx, `WITH named AS (
			SELECT unnest(ARRAY[requester_principal_id, requester_actor_id]) AS id FROM authority_effect_attempts WHERE tenant_id = $1 AND attempt_id = $2::uuid
			UNION ALL
			SELECT unnest(ARRAY[approver_principal_id, approver_actor_id]) FROM authority_approvals WHERE tenant_id = $1 AND attempt_id = $2::uuid
			UNION ALL
			SELECT unnest(ARRAY[claimed_by_principal_id, claimed_by_actor_id]) FROM authority_permits WHERE tenant_id = $1 AND attempt_id = $2::uuid)
		SELECT
			EXISTS (SELECT 1 FROM authority_stops WHERE tenant_id = $1 AND lifted_at IS NULL AND (expires_at IS NULL OR expires_at > now())
				AND CASE scope_kind
					WHEN 'tenant' THEN NOT $4::boolean
					WHEN 'effect_type' THEN scope_key = $3
					WHEN 'principal' THEN scope_key IN (SELECT id FROM named WHERE id <> '')
					ELSE false END),
			NOT $4::boolean AND NOT EXISTS (SELECT 1 FROM authority_approvals a
				JOIN authority_principals p ON p.tenant_id = a.tenant_id AND p.principal_id = a.approver_principal_id
				WHERE a.tenant_id = $1 AND a.attempt_id = $2::uuid AND p.kind = 'human' AND p.status = 'active')`,
		tenantID, attemptID, effectType, effectargs.OnlyNarrows(effectType)).Scan(&stopped, &gone); err != nil {
		return err
	}
	switch {
	case stopped:
		return Refuse(contracts.ReasonEmergencyStopFenced, "it was stopped before the change was applied")
	case gone:
		return Refuse(contracts.ReasonPrincipalInactive, "the person who approved the change is not an active human principal any more")
	}
	return nil
}

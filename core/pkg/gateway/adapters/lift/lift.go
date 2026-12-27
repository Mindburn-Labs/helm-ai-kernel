// Package lift ends the stops of one scope in the gateway's own ledger: how a
// stopped organization starts again. The effect is proposed only by the
// gateway's Lift call, which writes the arguments, and always needs an approval.
package lift

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/contracts"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/effectargs"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/kernel/authority/authorityrows"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/kernel/authority/mandates"
)

// Adapter performs helm.authority.lift.
type Adapter struct{ rows *authorityrows.Store }

// New takes the store of the gateway's ledger.
func New(rows *authorityrows.Store) (*Adapter, error) {
	if rows == nil {
		return nil, errors.New("lift adapter: the ledger's store is required")
	}
	return &Adapter{rows: rows}, nil
}

// Declarations implements adapters.Adapter.
func (*Adapter) Declarations() []adapters.Declaration {
	schema, _ := effectargs.ArgumentSchema(effectargs.AuthorityLift)
	return []adapters.Declaration{{
		EffectType: effectargs.AuthorityLift, RiskClass: adapters.RiskIrreversible,
		Idempotent: adapters.IdempotentConditional, Observable: adapters.ObservableYes,
		Reversible: adapters.ReversibleNo, Mediation: adapters.MediationEnforced,
		Notes: "Ends the stops the approver saw, in one transaction, and nothing if another is active on the scope by then. " +
			"Calls that a stop cancelled stay cancelled. Proposed only through Lift.",
		TargetForm:     "stop:{stop_id}",
		Description:    "Ends every active stop of one scope, so that it starts again.",
		ArgumentSchema: schema,
	}}
}

// Prepare implements adapters.Adapter.
func (a *Adapter) Prepare(_ context.Context, _ adapters.TokenSource, effect adapters.Effect) (*adapters.Preparation, error) {
	if _, err := effectargs.ParseAuthorityLift(effect.Arguments, effect.Target); err != nil || effect.EffectType != effectargs.AuthorityLift {
		return nil, adapters.Refuse(contracts.ReasonSchemaViolation, "the lift's arguments or target are not valid")
	}
	return &adapters.Preparation{Declaration: a.Declarations()[0], Target: effect.Target}, nil
}

// Dispatch implements adapters.Adapter.
func (a *Adapter) Dispatch(ctx context.Context, _ adapters.TokenSource, effect adapters.Effect, permitDigest []byte) adapters.DispatchResult {
	notSent := func(r *adapters.Refusal) adapters.DispatchResult {
		return adapters.DispatchResult{Status: adapters.DispatchNotSent, Reason: r.Reason, Detail: r.Detail}
	}
	if r := adapters.CheckPermitDigest(effect.Arguments, permitDigest); r != nil {
		return notSent(r)
	}
	inv := effect.Invocation
	args, ids, err := parse(effect)
	if err != nil {
		return notSent(adapters.Refuse(contracts.ReasonSchemaViolation, "%v", err))
	}
	err = a.rows.InTenant(ctx, inv.TenantID, func(tx *authorityrows.Tx) error {
		// A stop has answered before this, and is seen, or waits for it.
		if err := mandates.SharePlace(ctx, tx.SQL(), inv.TenantID); err != nil {
			return err
		}
		var approver string
		if err := tx.SQL().QueryRowContext(ctx, `SELECT approver_principal_id FROM authority_approvals
			WHERE tenant_id = $1 AND attempt_id = $2 AND decision = 'APPROVED'`, inv.TenantID, inv.AttemptID).Scan(&approver); errors.Is(err, sql.ErrNoRows) {
			return adapters.Refuse(contracts.ReasonPreconditionFailed, "the attempt has no recorded approval")
		} else if err != nil {
			return err
		}
		// The stops that the claim asked for, and one can have come since: of the
		// approver, and of the tenant unless it is what this ends.
		var stopped bool
		if err := tx.SQL().QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM authority_stops
			WHERE tenant_id = $1 AND lifted_at IS NULL AND (expires_at IS NULL OR expires_at > now())
			  AND (scope_kind = 'principal' AND scope_key = $2 OR scope_kind = 'tenant' AND $3 <> 'tenant'))`,
			inv.TenantID, approver, args.ScopeKind).Scan(&stopped); err != nil {
			return err
		}
		if stopped {
			return adapters.Refuse(contracts.ReasonEmergencyStopFenced, "the tenant or the approver was stopped before the lift was applied")
		}
		scope := authorityrows.Scope{Kind: authorityrows.ScopeKind(args.ScopeKind), Key: args.ScopeKey}
		if err := tx.Lift(ctx, scope, ids, authorityrows.WideningApproval{RequesterID: inv.RequesterPrincipalID, ApproverID: approver}); err != nil {
			return err
		}
		_, err := tx.SQL().ExecContext(ctx, `UPDATE authority_stops SET lift_attempt_id = $3::uuid
			WHERE tenant_id = $1 AND stop_id = ANY ($2::uuid[]) AND lifted_at = now() AND lift_attempt_id IS NULL`, inv.TenantID, pq.Array(ids), inv.AttemptID)
		return err
	})
	var refusal *adapters.Refusal
	switch {
	case err == nil:
		return adapters.DispatchResult{Status: adapters.DispatchSent}
	case errors.As(err, &refusal):
		return notSent(refusal)
	case errors.Is(err, authorityrows.ErrInactive), errors.Is(err, authorityrows.ErrNotFound):
		return notSent(adapters.Refuse(contracts.ReasonPreconditionFailed, "%v", err))
	case errors.Is(err, authorityrows.ErrApproverNotDistinct):
		return notSent(adapters.Refuse(contracts.ReasonApproverNotDistinct, "%v", err))
	case errors.Is(err, authorityrows.ErrApproverNotEligible), errors.Is(err, authorityrows.ErrApprovalRequired):
		return notSent(adapters.Refuse(contracts.ReasonInsufficientPrivilege, "%v", err))
	}
	return adapters.DispatchResult{Status: adapters.DispatchIndefinite, Detail: "the database failed while the stops were lifted"}
}

// Observe implements adapters.Adapter: this attempt ended the stops it was
// approved for that were still active, or none.
func (a *Adapter) Observe(ctx context.Context, _ adapters.TokenSource, effect adapters.Effect) adapters.ObserveResult {
	unknown := adapters.ObserveResult{Outcome: adapters.OutcomeUnknown, Reason: contracts.ReasonPreconditionFailed, Detail: "the stops could not be read"}
	_, ids, err := parse(effect)
	if err != nil {
		return unknown
	}
	var ended []string
	err = a.rows.InTenant(ctx, effect.Invocation.TenantID, func(tx *authorityrows.Tx) error {
		// The lock waits for a dispatch that lost its connection while it committed.
		return tx.SQL().QueryRowContext(ctx, `SELECT array_agg(stop_id::text ORDER BY stop_id) FILTER (WHERE lift_attempt_id = $2::uuid)
			FROM (SELECT stop_id, lift_attempt_id FROM authority_stops WHERE tenant_id = $1 AND stop_id = ANY ($3::uuid[]) FOR SHARE) AS stops`,
			effect.Invocation.TenantID, effect.Invocation.AttemptID, pq.Array(ids)).Scan(pq.Array(&ended))
	})
	if err != nil {
		return unknown
	}
	evidence := sha256.Sum256([]byte(effect.Invocation.AttemptID + " ended " + strings.Join(ended, " ")))
	observation := &adapters.Observation{Source: "gateway.stops.readback", TrustClass: "gateway_ledger", EvidenceDigest: evidence[:], ObservedAt: time.Now().UTC()}
	if len(ended) == 0 {
		return adapters.ObserveResult{Outcome: adapters.OutcomeFailed, Reason: contracts.ReasonReadbackMismatch,
			Detail: "the attempt ended no stop", Observation: observation, Absent: true}
	}
	return adapters.ObserveResult{Outcome: adapters.OutcomeSucceeded, Observation: observation}
}

func parse(effect adapters.Effect) (*effectargs.AuthorityLiftArgs, []uuid.UUID, error) {
	if inv := effect.Invocation; effect.EffectType != effectargs.AuthorityLift || inv == nil || inv.TenantID == "" || inv.AttemptID == "" {
		return nil, nil, errors.New("this is not an admitted lift")
	}
	args, err := effectargs.ParseAuthorityLift(effect.Arguments, effect.Target)
	if err != nil {
		return nil, nil, err
	}
	ids := make([]uuid.UUID, len(args.StopIDs))
	for i, id := range args.StopIDs {
		if ids[i], err = uuid.Parse(id); err != nil {
			return nil, nil, err
		}
	}
	return args, ids, nil
}

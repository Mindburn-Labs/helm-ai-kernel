package provision_test

import (
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/lib/pq"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/contracts"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/effectargs"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/kernel/authority/mandates"
)

const (
	planWorkload = "svc:plan-workload"
	planCarrier  = "svc:plan-carrier"
)

// claimed is effect after its dispatch claim: the permit names the workload that
// dispatches the plan and the one that its token names. Only a gateway's admission
// may write a permit, so the superuser writes this one past the triggers.
func (f *provisionFixture) claimed(raw []byte) adapters.Effect {
	f.t.Helper()
	effect := f.effect(raw)
	tx, err := f.admin.BeginTx(f.ctx, nil)
	provisionMust(f.t, err)
	defer func() { _ = tx.Rollback() }()
	_, err = tx.ExecContext(f.ctx, `SET LOCAL session_replication_role = replica`)
	provisionMust(f.t, err)
	_, err = tx.ExecContext(f.ctx, `INSERT INTO `+pq.QuoteIdentifier(strings.TrimSuffix(f.appName, "_provision"))+`.authority_permits
		(tenant_id, permit_id, attempt_id, argument_digest, authority_versions, expires_at, consumed_at, claim_id, claimed_by_principal_id, claimed_by_actor_id)
		VALUES ($1, $2, $3, sha256('plan'), '[]', now() + interval '5 minutes', now(), $4, $5, $6)`,
		provisionTenant, uuid.New(), effect.Invocation.AttemptID, uuid.New(), planWorkload, planCarrier)
	provisionMust(f.t, err)
	provisionMust(f.t, tx.Commit())
	return effect
}

func (f *provisionFixture) exec(query string, args ...any) {
	f.t.Helper()
	tx, _ := f.begin()
	defer func() { _ = tx.Rollback() }()
	_, err := tx.ExecContext(f.ctx, query, args...)
	provisionMust(f.t, err)
	provisionMust(f.t, tx.Commit())
}

const insertStop = `INSERT INTO authority_stops (tenant_id, stop_id, scope_kind, scope_key, reason, issued_by) VALUES ($1, $2, $3, $4, 'incident', $5)`

// A stop that answers after a plan was claimed and before it is applied holds the
// plan back, for the same scopes as at the claim. A stop of the whole tenant does
// not hold back a plan that only narrows.
func TestPostgresAStopAfterTheClaimHoldsBackAPlan(t *testing.T) {
	for _, c := range []struct {
		name, kind, key        string
		stopsPlan, stopsNarrow bool
	}{
		{"nothing", "", "", false, false},
		{"the tenant", "tenant", provisionTenant, true, false},
		{"the requester", "principal", provisioner, true, true},
		{"the workload that dispatches it", "principal", planWorkload, true, true},
		{"the workload its token names", "principal", planCarrier, true, true},
		{"another service", "principal", "svc:other", false, false},
	} {
		for schema, held := range map[string]bool{effectargs.AuthorityProvision: c.stopsPlan, effectargs.AuthorityNarrow: c.stopsNarrow} {
			t.Run(c.name+"/"+schema, func(t *testing.T) {
				f := newProvisionFixture(t)
				effect := f.claimed(f.plan(schema, f.original.Digest, "v2", 90))
				if c.kind != "" {
					f.exec(insertStop, provisionTenant, uuid.New(), c.kind, c.key, provisionOwner)
				}
				result := f.dispatch(effect)
				if !held {
					f.wantSent(result)
					// Sent again after a stop, it still reports what was applied.
					f.exec(insertStop, provisionTenant, uuid.New(), "principal", planWorkload, provisionOwner)
					f.wantSent(f.dispatch(effect))
					return
				}
				f.wantRefused(result, contracts.ReasonEmergencyStopFenced)
				if after := f.applied(); after.Digest != f.original.Digest || after.Revision != 1 {
					t.Fatalf("the plan was applied: %+v", after)
				}
			})
		}
	}
}

// A stop that is on its way when the plan is to be applied has its turn first.
func TestPostgresAPlanWaitsForAStopOnItsWay(t *testing.T) {
	f := newProvisionFixture(t)
	effect := f.claimed(f.plan(effectargs.AuthorityProvision, f.original.Digest, "v2", 90))
	stop, pid := f.begin()
	defer func() { _ = stop.Rollback() }()
	provisionMust(t, mandates.TakePlace(f.ctx, stop, provisionTenant))
	_, err := stop.ExecContext(f.ctx, insertStop, provisionTenant, uuid.New(), "principal", planWorkload, provisionOwner)
	provisionMust(t, err)
	completed := f.async(effect)
	f.waitBlocked(pid, "pg_advisory_xact_lock_shared(", completed)
	provisionMust(t, stop.Commit())
	f.wantRefused(<-completed, contracts.ReasonEmergencyStopFenced)
}

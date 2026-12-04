package jobs

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/contracts"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/admission"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/kernel/authority/authorityrows"
)

// A full parent mandate must not prevent River from picking up and settling
// existing holds. Neither terminal transition below is driven by this caller.
func TestPostgresReconcileSettlesBothPendingAttemptsAtFullTeamBudget(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	terms := authorityrows.Terms{EffectTypes: []string{noteType}, Targets: []string{"ops"},
		ValidFrom: f.now.Add(-time.Hour), ValidUntil: f.now.Add(time.Hour)}
	const teamID = "budget-team"
	must(t, f.rows.CreatePrincipal(ctx, tenant, teamID, authorityrows.PrincipalService))
	team, err := f.rows.CreateMandate(ctx, tenant, teamID, terms,
		authorityrows.WideningApproval{RequesterID: "agent-a", ApproverID: "human-b"})
	must(t, err)
	leaf, err := f.rows.Delegate(ctx, tenant, team.ID, teamID, human.PrincipalID, terms)
	must(t, err)
	const capMicros = 100
	limit, err := f.rows.CreateLimit(ctx, tenant, authorityrows.LimitSpec{MandateID: &team.ID,
		Unit: admission.UnitUSDMicros, Measure: "sum", Window: "none", Span: 1, Value: capMicros})
	must(t, err)

	var providerReady atomic.Bool
	var sends atomic.Int32
	fake := &scripted{
		dispatch: func() adapters.DispatchResult {
			if sends.Add(1) == 1 {
				return indefinite()
			}
			return adapters.DispatchResult{Status: adapters.DispatchSent}
		},
		observe: func(int) adapters.ObserveResult {
			if !providerReady.Load() {
				// Inside the dispatch fence an absent write is inconclusive.
				return adapters.ObserveResult{Outcome: adapters.OutcomeFailed, Absent: true}
			}
			return succeeded()
		},
	}
	jobs, err := New(f.runtime, fastPolling(10))
	must(t, err)
	svc, err := admission.New(f.runtime, admission.Config{ReceiptSigner: testReceiptSigner,
		Jobs: jobs, Adapters: []adapters.Adapter{fake}, Credentials: credentials{}})
	must(t, err)
	jobs.Bind(svc)
	propose := func(key string, micros int64) admission.Attempt {
		t.Helper()
		a, _, err := svc.Propose(ctx, human, admission.ProposeInput{IdempotencyKey: key,
			MandateID: leaf.ID.String(), CaseID: "case-1", EffectType: noteType, Target: "ops",
			Arguments: []byte(`{"text":"settle existing work"}`),
			Quote:     []admission.Amount{{Unit: admission.UnitUSDMicros, Amount: micros}}})
		must(t, err)
		return a
	}
	checkBalance := func(wantUsed, wantReserved int64) {
		t.Helper()
		tx, err := f.runtime.BeginTx(ctx, nil)
		must(t, err)
		defer func() { _ = tx.Rollback() }()
		_, err = tx.ExecContext(ctx, `SELECT set_config('app.current_tenant', $1, true)`, tenant)
		must(t, err)
		var cap, used, reserved int64
		must(t, tx.QueryRowContext(ctx, `SELECT l.limit_value, c.used, c.reserved
			FROM authority_limits l JOIN authority_counters c
			  ON c.tenant_id = l.tenant_id AND c.limit_id = l.limit_id
			WHERE l.tenant_id = $1 AND l.limit_id = $2`, tenant, limit.ID).Scan(&cap, &used, &reserved))
		if cap != capMicros || used != wantUsed || reserved != wantReserved {
			t.Fatalf("team cap/used/reserved = %d/%d/%d, want %d/%d/%d", cap, used, reserved, capMicros, wantUsed, wantReserved)
		}
	}
	unknown := propose("lost-response", 40)
	dispatched := propose("sent-write", 60)
	if unknown.State != "ADMITTED" || dispatched.State != "ADMITTED" {
		t.Fatalf("initial admissions = %s and %s", unknown.State, dispatched.State)
	}
	unknown, _, err = svc.Dispatch(ctx, workload, unknown.ID)
	must(t, err)
	dispatched, _, err = svc.Dispatch(ctx, workload, dispatched.ID)
	must(t, err)
	if unknown.State != "UNKNOWN" || dispatched.State != "DISPATCHED" {
		t.Fatalf("pending attempts = %s and %s", unknown.State, dispatched.State)
	}
	denied := propose("over-full-team-cap", 1)
	if denied.State != "DENIED" || denied.ReasonCode != string(contracts.ReasonBudgetExceeded) || len(denied.Exposures) != 0 {
		t.Fatalf("new work at full budget = %+v", denied)
	}
	checkBalance(0, capMicros)
	providerReady.Store(true)
	// Start the queue only after both original dispatches committed and the
	// full-budget snapshot was checked. No caller performs a second readback.
	jobCtx, cancel := context.WithCancel(ctx)
	t.Cleanup(func() {
		cancel()
		stop, done := context.WithTimeout(ctx, 10*time.Second)
		defer done()
		if err := jobs.Stop(stop); err != nil {
			t.Errorf("stop reconciliation runner: %v", err)
		}
	})
	must(t, jobs.Start(jobCtx))

	for _, pending := range []struct{ id, want string }{{unknown.ID, "RECONCILED"}, {dispatched.ID, "OBSERVED"}} {
		a := waitFor(t, svc, pending.id, func(a admission.Attempt) bool { return a.State == pending.want })
		if a.Outcome != "SUCCEEDED" || len(a.Exposures) != 1 || a.Exposures[0].Kind != "confirmed" {
			t.Fatalf("settlement for %s = %+v", pending.id, a)
		}
	}
	checkBalance(capMicros, 0)
	if got := sends.Load(); got != 2 {
		t.Fatalf("provider dispatch count = %d, want the two original writes", got)
	}
	// River commits completion just after the settlement transaction. Require
	// one completed job per original attempt, with no implicit or duplicate job.
	deadline := time.Now().Add(10 * time.Second)
	for {
		var total, completed, ids int
		must(t, f.owner.QueryRowContext(ctx, `SELECT count(*),
			count(*) FILTER (WHERE state = 'completed' AND attempt > 0),
			count(DISTINCT args ->> 'attempt_id')
			FROM river_job WHERE kind = $1 AND args ->> 'attempt_id' IN ($2, $3)`,
			ReconcileArgs{}.Kind(), unknown.ID, dispatched.ID).Scan(&total, &completed, &ids))
		if total == 2 && completed == 2 && ids == 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("River total/completed/distinct attempts = %d/%d/%d, want 2/2/2", total, completed, ids)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

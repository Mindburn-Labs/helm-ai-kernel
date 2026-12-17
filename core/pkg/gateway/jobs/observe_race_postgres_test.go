package jobs

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/admission"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/kernel/authority/authorityrows"
)

// Exercise the actual River worker, not a direct call to Service.Reconcile.
// Both readers must reach the provider before either can settle. Force both
// commit orders and check the durable observation, budget and completed job.
func TestPostgresRiverAndManualObserveRaceSettlesOnce(t *testing.T) {
	for _, order := range []string{"river-first", "manual-first"} {
		t.Run(order, func(t *testing.T) {
			f := newFixture(t)
			ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
			defer cancel()
			terms := authorityrows.Terms{EffectTypes: []string{noteType}, Targets: []string{"ops"},
				ValidFrom: f.now.Add(-time.Hour), ValidUntil: f.now.Add(time.Hour)}
			const teamID = "observe-race-team"
			must(t, f.rows.CreatePrincipal(ctx, tenant, teamID, authorityrows.PrincipalService))
			team, err := f.rows.CreateMandate(ctx, tenant, teamID, terms,
				authorityrows.WideningApproval{RequesterID: "agent-a", ApproverID: "human-b"})
			must(t, err)
			leaf, err := f.rows.Delegate(ctx, tenant, team.ID, teamID, human.PrincipalID, terms)
			must(t, err)
			const amount = 7
			limit, err := f.rows.CreateLimit(ctx, tenant, authorityrows.LimitSpec{MandateID: &team.ID,
				Unit: admission.UnitUSDMicros, Measure: "sum", Window: "none", Span: 1, Value: 100})
			must(t, err)

			entered := make(chan int, 2)
			release := [2]chan struct{}{make(chan struct{}), make(chan struct{})}
			var releaseOnce [2]sync.Once
			unblock := func(i int) { releaseOnce[i].Do(func() { close(release[i]) }) }
			var sends atomic.Int32
			fake := &scripted{
				dispatch: func() adapters.DispatchResult {
					sends.Add(1)
					return indefinite()
				},
				observe: func(n int) adapters.ObserveResult {
					if n < 1 || n > 2 {
						return inconclusive()
					}
					entered <- n
					select {
					case <-release[n-1]:
						return succeeded()
					case <-ctx.Done():
						return inconclusive()
					}
				},
			}
			svc := f.start(fake, fastPolling(10))
			// Release both provider calls before the fixture stops River on failure.
			t.Cleanup(func() { unblock(0); unblock(1) })

			checkRows := func(wantUsed, wantReserved, wantObservations int) {
				t.Helper()
				tx, err := f.runtime.BeginTx(ctx, nil)
				must(t, err)
				defer func() { _ = tx.Rollback() }()
				_, err = tx.ExecContext(ctx, `SELECT set_config('app.current_tenant', $1, true)`, tenant)
				must(t, err)
				var used, reserved, observations int
				must(t, tx.QueryRowContext(ctx, `SELECT used, reserved FROM authority_counters
					WHERE tenant_id = $1 AND limit_id = $2`, tenant, limit.ID).Scan(&used, &reserved))
				must(t, tx.QueryRowContext(ctx, `SELECT count(*) FROM authority_observations
					WHERE tenant_id = $1`, tenant).Scan(&observations))
				if used != wantUsed || reserved != wantReserved || observations != wantObservations {
					t.Fatalf("used/reserved/observations = %d/%d/%d, want %d/%d/%d",
						used, reserved, observations, wantUsed, wantReserved, wantObservations)
				}
			}

			a, _, err := svc.Propose(ctx, human, admission.ProposeInput{IdempotencyKey: "observe-race",
				MandateID: leaf.ID.String(), CaseID: "case-1", EffectType: noteType, Target: "ops",
				Arguments: []byte(`{"text":"observe once"}`),
				Quote:     []admission.Amount{{Unit: admission.UnitUSDMicros, Amount: amount}}})
			must(t, err)
			if a.State != "ADMITTED" {
				t.Fatalf("proposal = %s %s", a.State, a.ReasonCode)
			}
			unknown, _, err := svc.Dispatch(ctx, workload, a.ID)
			must(t, err)
			if unknown.State != "UNKNOWN" || len(unknown.Exposures) != 1 || unknown.Exposures[0].Kind != "held" {
				t.Fatalf("dispatch = %+v", unknown)
			}
			checkRows(0, amount, 0)
			waitReader := func(want int) {
				t.Helper()
				select {
				case n := <-entered:
					if n != want {
						t.Fatalf("provider read %d, want %d", n, want)
					}
				case <-ctx.Done():
					t.Fatalf("provider read %d did not start: %v", want, ctx.Err())
				}
			}
			// The first read can only originate from the queued job.
			waitReader(1)
			type result struct {
				attempt  admission.Attempt
				existing bool
				err      error
			}
			manual := make(chan result, 1)
			go func() {
				got, existing, err := svc.Observe(ctx, workload, a.ID)
				manual <- result{got, existing, err}
			}()
			waitReader(2)
			checkRows(0, amount, 0)

			if order == "river-first" {
				unblock(0)
				waitFor(t, svc, a.ID, func(a admission.Attempt) bool { return a.State == "RECONCILED" })
				unblock(1)
			} else {
				unblock(1)
			}
			select {
			case got := <-manual:
				must(t, got.err)
				if got.attempt.State != "RECONCILED" || got.attempt.Outcome != "SUCCEEDED" ||
					got.existing != (order == "river-first") {
					t.Fatalf("manual observation: %+v existing=%v", got.attempt, got.existing)
				}
			case <-ctx.Done():
				t.Fatalf("manual observation did not finish: %v", ctx.Err())
			}
			unblock(0)
			deadline := time.Now().Add(10 * time.Second)
			for {
				var total, completed int
				must(t, f.owner.QueryRowContext(ctx, `SELECT count(*),
					count(*) FILTER (WHERE state = 'completed' AND attempt > 0)
					FROM river_job WHERE kind = $1 AND args ->> 'attempt_id' = $2`,
					ReconcileArgs{}.Kind(), a.ID).Scan(&total, &completed))
				if total == 1 && completed == 1 {
					break
				}
				if time.Now().After(deadline) {
					t.Fatalf("River job total/completed = %d/%d, want 1/1", total, completed)
				}
				time.Sleep(50 * time.Millisecond)
			}

			final, err := svc.Get(ctx, human, a.ID)
			must(t, err)
			if final.State != "RECONCILED" || final.Outcome != "SUCCEEDED" ||
				len(final.Exposures) != 1 || final.Exposures[0].Kind != "confirmed" {
				t.Fatalf("final attempt = %+v", final)
			}
			replay, existing, err := svc.Observe(ctx, workload, a.ID)
			must(t, err)
			if !existing || replay.Version != final.Version || replay.ID != a.ID {
				t.Fatalf("terminal replay = %+v existing=%v", replay, existing)
			}
			fake.mu.Lock()
			reads := fake.observed
			fake.mu.Unlock()
			if sends.Load() != 1 || reads != 2 {
				t.Fatalf("provider dispatches/reads = %d/%d, want 1/2", sends.Load(), reads)
			}
			checkRows(amount, 0, 1)
		})
	}
}

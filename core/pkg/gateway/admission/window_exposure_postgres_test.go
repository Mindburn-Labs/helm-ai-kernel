package admission

import (
	"context"
	"testing"
	"time"
)

// The previous window and the current window need no counter row in common.
// Use independent sessions and observe the actual PostgreSQL lock wait.
func TestPostgresRollingAdmissionSerializesWithAnotherWindowWriter(t *testing.T) {
	f := newFixture(t)
	_, limit := f.modelFixture(100)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	prior, err := f.owner.BeginTx(ctx, nil)
	must(t, err)
	defer prior.Rollback()
	var pid int
	must(t, prior.QueryRowContext(ctx, `SELECT pg_backend_pid()`).Scan(&pid))
	must(t, lockBudgetWindow(ctx, prior, tenantA, limit.ID.String()))
	_, err = prior.ExecContext(ctx, `INSERT INTO authority_counters(tenant_id,limit_id,bucket_start)
		VALUES($1,$2,date_trunc('day',now() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC' - interval '1 day')`, tenantA, limit.ID.String())
	must(t, err)
	type result struct {
		attempt Attempt
		err     error
	}
	finished := make(chan result, 1)
	go func() {
		a, _, err := f.svc.Propose(ctx, worker, modelProposal("independent-current-work", modelRoute, 50))
		finished <- result{a, err}
	}()
	for {
		select {
		case result := <-finished:
			t.Fatalf("admission passed the open prior window writer: %s (%v)", result.attempt.State, result.err)
		case <-ctx.Done():
			t.Fatal("current work did not wait on the shared window lock")
		case <-time.After(5 * time.Millisecond):
		}
		var blocked bool
		err = f.owner.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM pg_locks h JOIN pg_locks w
			USING(locktype,database,classid,objid,objsubid)
			WHERE h.pid=$1 AND h.granted AND h.locktype='advisory' AND NOT w.granted)`, pid).Scan(&blocked)
		must(t, err)
		if blocked {
			break
		}
	}
	must(t, prior.Commit())
	out := <-finished
	must(t, out.err)
	wantState(t, "admission after the prior writer committed", out.attempt, "ADMITTED", "")
}

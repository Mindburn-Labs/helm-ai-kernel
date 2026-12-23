package provision_test

import (
	"testing"
	"time"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/effectargs"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/kernel/authority/mandates"
)

// An owner who narrows is served as one who stops is: the plan waits for the
// acts under way, and an act that comes later waits behind the plan.
func TestPostgresANarrowingPlanHasItsPlaceAlone(t *testing.T) {
	f, s := budgetFixture(t)
	act, pid := f.begin()
	provisionMust(t, mandates.SharePlace(f.ctx, act, provisionTenant))
	completed := f.async(f.effect(budgetPlan(f, effectargs.AuthorityNarrow, "budget-v2", 100)))
	plan := f.waitBlocked(pid, "pg_advisory_xact_lock(", completed)

	later := make(chan error, 1)
	go func() {
		_, _, err := s.Propose(f.ctx, budgetCaller(), budgetProposal("later", 1))
		later <- err
	}()
	for waiting := 0; waiting == 0; time.Sleep(10 * time.Millisecond) {
		provisionMust(t, f.admin.QueryRowContext(f.ctx, `SELECT count(*) FROM pg_stat_activity WHERE $1 = ANY(pg_blocking_pids(pid))`, plan).Scan(&waiting))
		if len(later) > 0 {
			t.Fatal("an act passed the plan that waits before it")
		}
	}
	provisionMust(t, act.Commit())
	f.wantSent(<-completed)
	provisionMust(t, <-later)
}

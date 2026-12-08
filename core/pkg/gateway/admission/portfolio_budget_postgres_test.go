package admission

import (
	"context"
	"database/sql"
	"testing"
	"time"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/contracts"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/kernel/authority/authorityrows"
)

// The seeded counters represent historical committed usage. Admissions for
// the two current work items run through the normal gateway and runtime role.
func TestPostgresPortfolioReservesAcrossWorkAndRollingBuckets(t *testing.T) {
	f := newFixture(t)
	mandate, _ := f.modelFixture(1000)
	rolling, err := f.rows.CreateLimit(context.Background(), tenantA, authorityrows.LimitSpec{
		MandateID: &mandate.ID, Unit: UnitUSDMicros, Measure: "sum", Window: "hour", Span: 2, Value: 100,
	})
	must(t, err)
	f.ownerTx(tenantA, func(tx *sql.Tx) error {
		_, err := tx.Exec(`INSERT INTO authority_counters (tenant_id,limit_id,bucket_start,used)
			VALUES ($1,$2,date_trunc('hour',CURRENT_TIMESTAMP AT TIME ZONE 'UTC') AT TIME ZONE 'UTC' - interval '1 hour',40),
			       ($1,$2,date_trunc('hour',CURRENT_TIMESTAMP AT TIME ZONE 'UTC') AT TIME ZONE 'UTC' - interval '2 hours',100)`, tenantA, rolling.ID.String())
		return err
	})
	var outcomes [2]Attempt
	for i, work := range []string{"work-a", "work-b"} {
		in := modelProposal(work, modelRoute, 30)
		in.CaseID = work
		outcomes[i] = f.propose(worker, in)
		wantState(t, work, outcomes[i], "ADMITTED", "")
	}
	if outcomes[0].ID == outcomes[1].ID || outcomes[0].Permit == nil || outcomes[1].Permit == nil {
		t.Fatal("independent work did not receive two reserved permits")
	}
	over := modelProposal("third-work", modelRoute, 1)
	over.CaseID = "work-c"
	a := f.propose(worker, over)
	wantState(t, "budget with 40 committed and 60 reserved", a, "DENIED", contracts.ReasonBudgetExceeded)
	if a.Permit != nil || len(a.Exposures) > 0 {
		t.Fatal("over-budget work obtained authority or a reservation")
	}
	var used, reserved int64
	f.ownerTx(tenantA, func(tx *sql.Tx) error {
		return tx.QueryRow(`SELECT sum(used),sum(reserved) FROM authority_counters
			WHERE tenant_id=$1 AND limit_id=$2 AND bucket_start >= $3`, tenantA, rolling.ID.String(), time.Now().UTC().Truncate(time.Hour).Add(-time.Hour)).Scan(&used, &reserved)
	})
	if used != 40 || reserved != 60 {
		t.Fatalf("rolling portfolio used=%d reserved=%d", used, reserved)
	}
}

package admission

import (
	"context"
	"database/sql"
	"time"

	"github.com/lib/pq"
)

// A windowed sum is shared by all requests on its limit, including requests
// admitted on opposite sides of a rollover. Such requests need not have an
// active counter bucket in common. Writers take these locks in limit-ID order
// before updating any counter; hashes are derived from tenant and limit.
func lockBudgetWindow(ctx context.Context, tx *sql.Tx, tenant, limit string) error {
	_, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(
	    hashtextextended(json_build_array($1::text,$2::text)::text,754140))`, tenant, limit)
	return err
}

// budgetWindowTotals reads one MVCC snapshot. Active counters already include
// their open exposures. Beyond those buckets, only unclosed liabilities count.
// Settlement updates the original bucket; no funds are reposted on rollover.
func budgetWindowTotals(ctx context.Context, tx *sql.Tx, tenant, limit string, buckets []time.Time, carry bool) (int64, int64, error) {
	var used, reserved int64
	err := tx.QueryRowContext(ctx, `SELECT COALESCE(sum(used),0), COALESCE(sum(reserved),0) FROM (
		SELECT used,reserved FROM authority_counters
		WHERE tenant_id=$1 AND limit_id=$2 AND bucket_start=ANY($3::timestamptz[])
		UNION ALL
		SELECT CASE kind WHEN 'estimated' THEN amount ELSE 0 END,
		       CASE kind WHEN 'held' THEN amount ELSE 0 END
		FROM authority_exposures
		WHERE $4 AND tenant_id=$1 AND limit_id=$2 AND bucket_start<>ALL($3::timestamptz[])
		  AND kind IN ('held','estimated') AND amount>0
	) exposure`, tenant, limit, pq.Array(buckets), carry).Scan(&used, &reserved)
	return used, reserved, err
}

package provision

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"

	"github.com/google/uuid"
	"github.com/lib/pq"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/kernel/authority/authorityrows"
)

// A plan names its nodes freely and a narrowing plan drops them without an
// approval, so a mandate is known by more than its node in the applied plan: a
// node that comes back, under its own name or as another node of the same
// holder, is the old one made again. Its stop still stands and its spending
// still counts.

// formerStopped reports an active stop that a new mandate for the node would
// leave behind: one on before, the mandate that the node has or last had ("" for
// a new name), or on a mandate that the holder has or had for one of the effect
// types; on a mandate above one of these; or on whoever holds any of them. A second node beside the stopped one
// is no way around the stop, and neither is another holder.
func formerStopped(ctx context.Context, tx *sql.Tx, tenantID, before, holder string, effectTypes []string) (bool, error) {
	var stopped bool
	err := tx.QueryRowContext(ctx, `WITH RECURSIVE covering AS (
			SELECT mandate_id, parent_id, holder_id FROM authority_mandates
			WHERE tenant_id = $1 AND (mandate_id = NULLIF($2, '')::uuid OR holder_id = $3 AND effect_types && $4)
			UNION
			SELECT m.mandate_id, m.parent_id, m.holder_id FROM authority_mandates m JOIN covering c ON m.mandate_id = c.parent_id
			WHERE m.tenant_id = $1)
		SELECT EXISTS (SELECT 1 FROM authority_stops s JOIN covering c
			ON s.scope_kind = 'mandate' AND s.scope_key = c.mandate_id::text OR s.scope_kind = 'principal' AND s.scope_key = c.holder_id
			WHERE s.tenant_id = $1 AND s.lifted_at IS NULL AND (s.expires_at IS NULL OR s.expires_at > now()))`,
		tenantID, before, holder, pq.Array(effectTypes)).Scan(&stopped)
	return stopped, err
}

// droppedNodes maps each node that an earlier plan of the organization dropped to
// the mandate it had then.
func droppedNodes(ctx context.Context, tx *sql.Tx, tenantID, orgRef string) (map[string]string, error) {
	var raw []byte
	err := tx.QueryRowContext(ctx, `SELECT dropped_nodes FROM authority_provisions WHERE tenant_id = $1 AND org_ref = $2`,
		tenantID, orgRef).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil // its first plan
	}
	if err != nil {
		return nil, err
	}
	var out map[string]string
	err = json.Unmarshal(raw, &out)
	return out, err
}

// heldNodes returns the names of the plan's nodes that holder has.
func heldNodes(nodes []Node, holder string) []string {
	var out []string
	for _, n := range nodes {
		if n.Holder == holder {
			out = append(out, n.Name)
		}
	}
	return out
}

// formerLimits returns the limits of spec's unit, measure and window that
// earlier plans of the organization set on the node, or on a node of the same
// holder that the holder does not have in the plan being applied: held names
// the ones it has. A name that went to another holder counts as lost. replaced
// are the limits of the mandate the node has now: a database that applied its
// plans before they were recorded knows only those.
func formerLimits(ctx context.Context, tx *sql.Tx, tenantID, orgRef string, n Node, spec authorityrows.LimitSpec, held []string, replaced []authorityrows.Limit) ([]uuid.UUID, error) {
	k := limitKey(spec)
	rows, err := tx.QueryContext(ctx, `SELECT p.limit_id FROM authority_provision_limits p
		JOIN authority_limits l ON l.tenant_id = p.tenant_id AND l.limit_id = p.limit_id
		JOIN authority_mandates m ON m.tenant_id = p.tenant_id AND m.mandate_id = p.mandate_id
		WHERE p.tenant_id = $1 AND p.org_ref = $2 AND l.unit = $3 AND l.measure = $4 AND l.window_kind = $5 AND l.span = $6
		  AND (p.node = $7 OR (m.holder_id = $8 AND p.node <> ALL($9)))`,
		tenantID, orgRef, k.unit, k.measure, k.window, max(k.span, 1), n.Name, n.Holder, pq.Array(held))
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []uuid.UUID
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	for _, old := range replaced {
		if limitKey(old.Spec) == k && !slices.Contains(out, old.ID) {
			out = append(out, old.ID)
		}
	}
	return out, rows.Err()
}

// continued maps a new limit to the limits whose budget it continues.
type continued map[uuid.UUID][]uuid.UUID

// succeed gives every new limit what the limits before it have spent and what
// they still hold.
func succeed(ctx context.Context, tx *sql.Tx, tenantID string, limits continued) error {
	var former []uuid.UUID
	for _, from := range limits {
		former = append(former, from...)
	}
	if len(former) == 0 {
		return nil
	}
	// The mandates of these limits are locked or revoked, so nothing new is
	// admitted on them, but a call in flight can still settle. Wait for one that
	// is settling, in the order every settlement takes its locks: the attempt,
	// then its counters. Each statement below then reads what it committed.
	for _, lock := range []string{
		`SELECT 1 FROM authority_effect_attempts a WHERE a.tenant_id = $1 AND a.state <> 'ADMITTED' AND EXISTS (
			SELECT 1 FROM authority_exposures e WHERE e.tenant_id = a.tenant_id AND e.attempt_id = a.attempt_id
			  AND e.limit_id = ANY($2) AND e.kind IN ('held', 'estimated'))
			ORDER BY a.attempt_id FOR UPDATE`,
		`SELECT 1 FROM authority_counters WHERE tenant_id = $1 AND limit_id = ANY($2)
			ORDER BY limit_id, bucket_start FOR UPDATE`,
	} {
		if _, err := tx.ExecContext(ctx, lock, tenantID, pq.Array(former)); err != nil {
			return err
		}
	}
	for to, from := range limits {
		if err := carryOver(ctx, tx, tenantID, from, to); err != nil {
			return err
		}
	}
	return nil
}

// carryOver continues a budget on a new limit.
//
// What is spent is copied, for the buckets a window can still reach. Of several
// former limits the one that spent most counts: they may be a mandate and the
// one above it, which count the same call.
//
// A call that was sent and is not settled is held by the new limit as well, and
// settling it moves both. Until then its amount counts in every window. A
// call that was admitted and not sent is left out: its mandate is revoked, so it
// is never sent.
//
// A distinct value keeps its place whatever becomes of its call, so for those
// limits the values are copied and counted as used. The copy names the attempt
// of the plan: one that named the call would lock the call, and a claim or a
// cancel that has it waits for the plan.
func carryOver(ctx context.Context, tx *sql.Tx, tenantID string, from []uuid.UUID, to uuid.UUID) error {
	for _, statement := range []string{
		`INSERT INTO authority_counters (tenant_id, limit_id, bucket_start, used, reserved)
			SELECT c.tenant_id, l.limit_id, c.bucket_start, max(c.used - o.estimated), 0
			FROM authority_counters c
			JOIN authority_limits l ON l.tenant_id = c.tenant_id AND l.limit_id = $3
			CROSS JOIN LATERAL (
				SELECT COALESCE(sum(e.amount) FILTER (WHERE e.kind = 'estimated'), 0)::bigint AS estimated, count(*) AS n
				FROM authority_exposures e WHERE e.tenant_id = c.tenant_id AND e.limit_id = c.limit_id
				  AND e.bucket_start = c.bucket_start AND e.kind IN ('held', 'estimated')) o
			WHERE c.tenant_id = $1 AND c.limit_id = ANY($2) AND (o.n > 0 OR c.bucket_start >= CASE l.window_kind
				WHEN 'none' THEN '-infinity'::timestamptz
				ELSE now() - (l.span + 1) * ('1 ' || l.window_kind)::interval END)
			GROUP BY c.tenant_id, l.limit_id, c.bucket_start`,
		`INSERT INTO authority_exposures (tenant_id, attempt_id, limit_id, bucket_start, kind, amount)
			SELECT DISTINCT ON (e.attempt_id, e.bucket_start) e.tenant_id, e.attempt_id, l.limit_id, e.bucket_start, e.kind, e.amount
			FROM authority_exposures e
			JOIN authority_effect_attempts a ON a.tenant_id = e.tenant_id AND a.attempt_id = e.attempt_id
			JOIN authority_limits l ON l.tenant_id = e.tenant_id AND l.limit_id = $3
			WHERE e.tenant_id = $1 AND e.limit_id = ANY($2) AND e.kind IN ('held', 'estimated')
			  AND a.state <> 'ADMITTED' AND l.measure <> 'distinct'
			ORDER BY e.attempt_id, e.bucket_start, e.amount DESC`,
		`INSERT INTO authority_distinct_values (tenant_id, limit_id, bucket_start, value_digest, attempt_id)
			SELECT DISTINCT v.tenant_id, c.limit_id, v.bucket_start, v.value_digest, p.attempt_id
			FROM authority_distinct_values v
			JOIN authority_counters c ON c.tenant_id = v.tenant_id AND c.limit_id = $3 AND c.bucket_start = v.bucket_start
			JOIN authority_provision_limits p ON p.tenant_id = c.tenant_id AND p.limit_id = c.limit_id
			WHERE v.tenant_id = $1 AND v.limit_id = ANY($2)`,
	} {
		if _, err := tx.ExecContext(ctx, statement, tenantID, pq.Array(from), to); err != nil {
			return err
		}
	}
	for _, statement := range []string{
		`INSERT INTO authority_postings (tenant_id, attempt_id, limit_id, bucket_start, kind, amount, cause)
			SELECT tenant_id, attempt_id, limit_id, bucket_start, kind, amount, 'carried'
			FROM authority_exposures WHERE tenant_id = $1 AND limit_id = $2 AND amount > 0`,
		`UPDATE authority_counters c SET reserved = o.held, used = c.used + o.estimated
			FROM (SELECT bucket_start, COALESCE(sum(amount) FILTER (WHERE kind = 'held'), 0)::bigint AS held,
				COALESCE(sum(amount) FILTER (WHERE kind = 'estimated'), 0)::bigint AS estimated
				FROM authority_exposures WHERE tenant_id = $1 AND limit_id = $2 GROUP BY bucket_start) o
			WHERE c.tenant_id = $1 AND c.limit_id = $2 AND c.bucket_start = o.bucket_start`,
		`UPDATE authority_counters c SET used = v.seen
			FROM (SELECT bucket_start, count(*) AS seen FROM authority_distinct_values
				WHERE tenant_id = $1 AND limit_id = $2 GROUP BY bucket_start) v
			WHERE c.tenant_id = $1 AND c.limit_id = $2 AND c.bucket_start = v.bucket_start AND c.used < v.seen`,
	} {
		if _, err := tx.ExecContext(ctx, statement, tenantID, to); err != nil {
			return err
		}
	}
	return nil
}

package authorityrows

// HELM-750 s2a against real Postgres (listed in scripts/ci/postgres-proofs.txt):
// narrowing-only delegation over random chains, stop expiry and approved lift,
// a version bump on every narrowing, and tenant isolation under a restricted
// role. Each test migrates a fresh schema with mandates.SchemaDDL, the statements
// both migrate commands run.

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math"
	"math/rand/v2"
	"net/url"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/kernel/authority/mandates"
)

const tenantA = "tenant-a"

var (
	humans = []string{"human-a", "human-b"}
	agents = []string{"agent-a", "agent-b", "agent-c"}
	root   = WideningApproval{RequesterID: "agent-a", ApproverID: "human-a"}
)

// postgresStore migrates a fresh schema and returns a store over it, the
// owner connection, and the base URL and schema for opening other roles.
func postgresStore(t *testing.T) (*Store, *sql.DB, string, string) {
	t.Helper()
	base := os.Getenv("HELM_TEST_POSTGRES_URL")
	if base == "" {
		t.Skip("set HELM_TEST_POSTGRES_URL to run the authority rows proofs")
	}
	schema := fmt.Sprintf("helm_authority_rows_%d", time.Now().UnixNano())
	admin, err := sql.Open("postgres", base)
	if err != nil {
		t.Fatalf("open postgres: %v", err)
	}
	t.Cleanup(func() { _ = admin.Close() })
	if _, err := admin.Exec(`CREATE SCHEMA ` + schema); err != nil {
		t.Fatalf("create schema: %v", err)
	}
	t.Cleanup(func() { _, _ = admin.Exec(`DROP SCHEMA ` + schema + ` CASCADE`) })
	db, err := sql.Open("postgres", withSearchPath(t, base, schema))
	if err != nil {
		t.Fatalf("open schema: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if _, err := db.ExecContext(ctx, mandates.SchemaDDL()); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	store, err := New(db)
	if err != nil {
		t.Fatal(err)
	}
	return store, db, base, schema
}

func withSearchPath(t *testing.T, raw, schema string) string {
	t.Helper()
	parsed, err := url.Parse(raw)
	if err != nil {
		t.Fatalf("parse postgres url: %v", err)
	}
	query := parsed.Query()
	query.Set("search_path", schema)
	parsed.RawQuery = query.Encode()
	return parsed.String()
}

// seed creates a tenant with humans, agents, a service principal and every
// effect type of allEffectTypes.
func seed(t *testing.T, s *Store, tenant string) {
	t.Helper()
	ctx := context.Background()
	must(t, s.CreateTenant(ctx, tenant))
	for _, id := range humans {
		must(t, s.CreatePrincipal(ctx, tenant, id, PrincipalHuman))
	}
	for _, id := range agents {
		must(t, s.CreatePrincipal(ctx, tenant, id, PrincipalAgent))
	}
	must(t, s.CreatePrincipal(ctx, tenant, "service-a", PrincipalService))
	for i, effectType := range allEffectTypes {
		must(t, s.CreateEffectType(ctx, tenant, effectType, []RiskClass{RiskLow, RiskHigh}[i%2]))
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func wantErr(t *testing.T, what string, err, want error) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Fatalf("%s: err = %v, want %v", what, err, want)
	}
}

// inTenant runs raw SQL bound to a tenant, the way the store does.
func inTenant(t *testing.T, db *sql.DB, tenant string, fn func(*sql.Tx) error) error {
	t.Helper()
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(`SELECT set_config('app.current_tenant', $1, true)`, tenant); err != nil {
		t.Fatal(err)
	}
	if err := fn(tx); err != nil {
		_ = tx.Rollback()
		return err
	}
	return tx.Commit()
}

func scalar[T any](t *testing.T, db *sql.DB, tenant, query string, args ...any) T {
	t.Helper()
	var out T
	must(t, inTenant(t, db, tenant, func(tx *sql.Tx) error { return tx.QueryRow(query, args...).Scan(&out) }))
	return out
}

func dbNow(t *testing.T, db *sql.DB) time.Time {
	t.Helper()
	var now time.Time
	must(t, db.QueryRow(`SELECT now()`).Scan(&now))
	return now.UTC()
}

// Delegation only narrows, over random chains. A delegation succeeds exactly
// when every mandate above it is active and the child's terms are within each
// of them, including ancestors narrowed after the parent was delegated. A
// refused delegation writes nothing, and a delegation-only tree satisfies the
// narrowing invariant at rest.
func TestPostgresDelegationOnlyNarrowsOverRandomChains(t *testing.T) {
	s, db, _, _ := postgresStore(t)
	ctx := context.Background()
	seed(t, s, tenantA)
	holders := append(append([]string(nil), agents...), humans...)
	count := func() int {
		return scalar[int](t, db, tenantA, `SELECT count(*) FROM authority_mandates`)
	}

	for run := 0; run < 8; run++ {
		r := rand.New(rand.NewPCG(750, uint64(run)))
		rootTerms := randomTerms(r)
		holder, approval := holders[r.IntN(len(holders))], root
		if holder == approval.ApproverID {
			approval.ApproverID = "human-b"
		}
		m, err := s.CreateMandate(ctx, tenantA, holder, rootTerms, approval)
		must(t, err)
		tree := []Mandate{m}

		// Phase 1: delegations only.
		for step := 0; step < 30; step++ {
			parent := tree[r.IntN(len(tree))]
			if child, ok := delegateRandomly(t, s, r, parent, holders, count); ok {
				tree = append(tree, child)
			}
		}
		for _, m := range tree {
			chain, err := s.Chain(ctx, tenantA, m.ID)
			must(t, err)
			for _, ancestor := range chain {
				if err := m.Terms.Within(ancestor.Terms); err != nil {
					t.Fatalf("run %d: mandate %s at depth %d is wider than ancestor %s: %v", run, m.ID, m.Depth, ancestor.ID, err)
				}
			}
		}

		// Phase 2: delegations interleaved with narrowing and revocation.
		for step := 0; step < 30; step++ {
			target := tree[r.IntN(len(tree))]
			current, err := s.Chain(ctx, tenantA, target.ID)
			must(t, err)
			leaf := current[len(current)-1]
			switch op := r.IntN(10); {
			case op < 5:
				if child, ok := delegateRandomly(t, s, r, target, holders, count); ok {
					tree = append(tree, child)
				}
			case op < 8:
				narrower := narrowed(r, leaf.Terms)
				got, err := s.Narrow(ctx, tenantA, leaf.ID, narrower)
				if !leaf.Active {
					wantErr(t, "narrow a revoked mandate", err, ErrInactive)
					continue
				}
				must(t, err)
				if got.Version != leaf.Version+1 {
					t.Fatalf("run %d: narrow bumped version %d to %d", run, leaf.Version, got.Version)
				}
				wide, field := widened(r, got.Terms, got.Terms)
				_, err = s.Narrow(ctx, tenantA, leaf.ID, wide)
				wantErr(t, "narrow that widens "+field, err, ErrWidens)
			case op < 9:
				err := s.Revoke(ctx, tenantA, leaf.ID)
				if leaf.Active {
					must(t, err)
				} else {
					wantErr(t, "revoke twice", err, ErrInactive)
				}
			default:
				before := count()
				nonHolder := holders[0]
				if nonHolder == leaf.HolderID {
					nonHolder = holders[1]
				}
				_, err := s.Delegate(ctx, tenantA, leaf.ID, nonHolder, holders[0], leaf.Terms)
				wantErr(t, "delegate by a non-holder", err, ErrNotDelegator)
				if count() != before {
					t.Fatalf("run %d: a refused delegation wrote a mandate", run)
				}
			}
		}
	}
}

// delegateRandomly delegates from parent with terms that are either narrowed
// from the parent's current terms or widened in one term, and checks the
// outcome against the reference: active chain, and within every link.
func delegateRandomly(t *testing.T, s *Store, r *rand.Rand, parent Mandate, holders []string, count func() int) (Mandate, bool) {
	t.Helper()
	ctx := context.Background()
	chain, err := s.Chain(ctx, tenantA, parent.ID)
	must(t, err)
	leaf := chain[len(chain)-1]
	terms := narrowed(r, leaf.Terms)
	if r.IntN(3) == 0 {
		terms, _ = widened(r, leaf.Terms, terms)
	}
	normalizedTerms := mustNormalize(t, terms)
	var want error
	for _, link := range chain {
		if !link.Active {
			want = ErrInactive
			break
		}
		if err := normalizedTerms.Within(link.Terms); err != nil {
			want = ErrWidens
			break
		}
	}
	before := count()
	child, err := s.Delegate(ctx, tenantA, leaf.ID, leaf.HolderID, holders[r.IntN(len(holders))], terms)
	if want != nil {
		wantErr(t, "delegation", err, want)
		if count() != before {
			t.Fatal("a refused delegation wrote a mandate")
		}
		return Mandate{}, false
	}
	must(t, err)
	stored, err := s.Chain(ctx, tenantA, child.ID)
	must(t, err)
	got := stored[len(stored)-1]
	if got.Depth != leaf.Depth+1 || got.ParentID == nil || *got.ParentID != leaf.ID || got.CreatedBy != leaf.HolderID || got.ApprovedBy != "" {
		t.Fatalf("delegated mandate stored as %+v under %s", got, leaf.ID)
	}
	if got.Terms.Within(normalizedTerms) != nil || normalizedTerms.Within(got.Terms) != nil {
		t.Fatalf("stored terms %+v differ from requested %+v", got.Terms, normalizedTerms)
	}
	return got, true
}

// A stop is active until it expires or is lifted. Lifting widens authority:
// without an approval by a distinct, active human it is refused and changes
// nothing, and the schema itself refuses a lifted stop without its approval.
func TestPostgresStopExpiresAndLiftNeedsApproval(t *testing.T) {
	s, db, _, _ := postgresStore(t)
	ctx := context.Background()
	seed(t, s, tenantA)
	now := dbNow(t, db)
	m, err := s.CreateMandate(ctx, tenantA, "agent-a", Terms{
		EffectTypes: []string{"email.send"}, ValidFrom: now.Add(-time.Hour), ValidUntil: now.Add(24 * time.Hour),
	}, root)
	must(t, err)

	expires := now.Add(time.Hour)
	expiring, err := s.Stop(ctx, tenantA, StopSpec{Scope: Scope{Kind: ScopePrincipal, Key: "agent-a"}, Reason: "incident 17", IssuedBy: "service-a", ExpiresAt: &expires})
	must(t, err)
	standing, err := s.Stop(ctx, tenantA, StopSpec{Scope: Scope{Kind: ScopeMandate, Key: m.ID.String()}, Reason: "review", IssuedBy: "human-b"})
	must(t, err)

	active := func(at time.Time, scopes ...Scope) []uuid.UUID {
		t.Helper()
		stops, err := s.ActiveStops(ctx, tenantA, at, scopes...)
		must(t, err)
		ids := make([]uuid.UUID, 0, len(stops))
		for _, stop := range stops {
			ids = append(ids, stop.ID)
		}
		return ids
	}
	sameIDs := func(what string, got []uuid.UUID, want ...uuid.UUID) {
		t.Helper()
		if fmt.Sprint(got) != fmt.Sprint(want) {
			t.Fatalf("%s: active stops %v, want %v", what, got, want)
		}
	}
	agentScope := Scope{Kind: ScopePrincipal, Key: "agent-a"}
	sameIDs("before expiry", active(now, agentScope), expiring.ID)
	sameIDs("a microsecond before expiry", active(expires.Add(-time.Microsecond), agentScope), expiring.ID)
	sameIDs("400ns before expiry", active(expires.Add(-400*time.Nanosecond), agentScope), expiring.ID)
	sameIDs("at expiry", active(expires, agentScope))
	sameIDs("after expiry", active(now.Add(2*time.Hour), agentScope))
	sameIDs("every scope after expiry", active(now.Add(2*time.Hour)), standing.ID)
	sameIDs("unrelated scope", active(now, Scope{Kind: ScopePrincipal, Key: "agent-b"}))
	_, err = s.ActiveStops(ctx, tenantA, now, Scope{Kind: ScopeTenant, Key: "tenant-b"})
	wantErr(t, "another tenant's tenant scope", err, ErrInvalid)

	past := now.Add(-time.Minute)
	_, err = s.Stop(ctx, tenantA, StopSpec{Scope: agentScope, Reason: "late", IssuedBy: "service-a", ExpiresAt: &past})
	wantErr(t, "a stop that expired before it was issued", err, ErrInvalid)
	_, err = s.Stop(ctx, tenantA, StopSpec{Scope: Scope{Kind: ScopePrincipal, Key: "nobody"}, Reason: "x", IssuedBy: "service-a"})
	wantErr(t, "a stop on a missing principal", err, ErrNotFound)

	version := func() int64 {
		return scalar[int64](t, db, tenantA, `SELECT version FROM authority_mandates WHERE mandate_id = $1`, m.ID)
	}
	before := version()
	for _, refused := range []struct {
		approval WideningApproval
		want     error
	}{
		{WideningApproval{}, ErrApprovalRequired},
		{WideningApproval{RequesterID: "agent-a"}, ErrApprovalRequired},
		{WideningApproval{RequesterID: "human-a", ApproverID: "human-a"}, ErrApproverNotDistinct},
		{WideningApproval{RequesterID: "agent-a", ApproverID: "agent-b"}, ErrApproverNotEligible},
		{WideningApproval{RequesterID: "agent-a", ApproverID: "ghost"}, ErrApproverNotEligible},
		{WideningApproval{RequesterID: "ghost", ApproverID: "human-a"}, ErrApproverNotEligible},
	} {
		wantErr(t, fmt.Sprintf("lift with %+v", refused.approval), lift(ctx, s, tenantA, refused.approval, standing), refused.want)
	}
	sameIDs("after refused lifts", active(now), expiring.ID, standing.ID)
	if version() != before {
		t.Fatal("a refused lift changed the mandate's version")
	}

	approved := WideningApproval{RequesterID: "agent-a", ApproverID: "human-b"}
	twin, err := s.Stop(ctx, tenantA, StopSpec{Scope: standing.Scope, Reason: "the same, pressed twice", IssuedBy: "human-b"})
	must(t, err)
	before = version()
	for name, stops := range map[string][]Stop{"one of two active stops": {standing}, "the other one": {twin}, "none of the active stops": {{Scope: standing.Scope, ID: uuid.New()}}} {
		wantErr(t, "lift "+name, lift(ctx, s, tenantA, approved, stops...), ErrInactive)
	}
	wantErr(t, "lift no stop", lift(ctx, s, tenantA, approved, Stop{Scope: standing.Scope}), ErrInvalid)
	sameIDs("after lifts that name other stops", active(now), expiring.ID, standing.ID, twin.ID)
	if version() != before {
		t.Fatal("a refused lift changed the mandate's version")
	}
	// A stop on another scope is not this lift's to end, whoever names it.
	must(t, lift(ctx, s, tenantA, approved, standing, twin, expiring))
	sameIDs("after the approved lift", active(now), expiring.ID)
	if version() != before+1 {
		t.Fatalf("lift did not bump the scope's control row: %d -> %d", before, version())
	}
	var requester, approver string
	must(t, inTenant(t, db, tenantA, func(tx *sql.Tx) error {
		return tx.QueryRow(`SELECT lift_requested_by, lift_approved_by FROM authority_stops WHERE stop_id = $1`, standing.ID).Scan(&requester, &approver)
	}))
	if requester != "agent-a" || approver != "human-b" {
		t.Fatalf("lift recorded requester %q and approver %q", requester, approver)
	}
	wantErr(t, "lift twice", lift(ctx, s, tenantA, approved, standing, twin), ErrInactive)
	humanStop, err := s.Stop(ctx, tenantA, StopSpec{Scope: Scope{Kind: ScopePrincipal, Key: "human-b"}, Reason: "on leave", IssuedBy: "human-a"})
	must(t, err)
	wantErr(t, "a stopped principal approves its own lift",
		lift(ctx, s, tenantA, approved, humanStop), ErrApproverNotDistinct)
	must(t, lift(ctx, s, tenantA, WideningApproval{RequesterID: "human-b", ApproverID: "human-a"}, humanStop))
	own, err := s.CreateMandate(ctx, tenantA, "human-b", m.Terms, WideningApproval{RequesterID: "agent-a", ApproverID: "human-a"})
	must(t, err)
	mandateStop, err := s.Stop(ctx, tenantA, StopSpec{Scope: Scope{Kind: ScopeMandate, Key: own.ID.String()}, Reason: "too much", IssuedBy: "human-a"})
	must(t, err)
	wantErr(t, "the holder of a stopped mandate approves its lift",
		lift(ctx, s, tenantA, approved, mandateStop), ErrApproverNotDistinct)
	wantErr(t, "lift on a missing principal", lift(ctx, s, tenantA, approved, Stop{ID: uuid.New(), Scope: Scope{Kind: ScopePrincipal, Key: "nobody"}}), ErrNotFound)

	// The schema refuses a lift or a root mandate that carries no approval,
	// whatever code writes it.
	err = inTenant(t, db, tenantA, func(tx *sql.Tx) error {
		_, err := tx.Exec(`UPDATE authority_stops SET lifted_at = now() WHERE stop_id = $1`, expiring.ID)
		return err
	})
	wantConstraint(t, "lift without approval columns", err, "23514")
	err = inTenant(t, db, tenantA, func(tx *sql.Tx) error {
		_, err := tx.Exec(`UPDATE authority_stops SET lifted_at = now(), lift_requested_by = 'human-a', lift_approved_by = 'human-a' WHERE stop_id = $1`, expiring.ID)
		return err
	})
	wantConstraint(t, "lift approved by its requester", err, "23514")
	err = inTenant(t, db, tenantA, func(tx *sql.Tx) error {
		_, err := tx.Exec(`INSERT INTO authority_mandates (tenant_id, mandate_id, holder_id, depth, effect_types, valid_from, valid_until, created_by)
			VALUES ($1, $2, 'agent-a', 0, '{email.send}', now(), now() + interval '1 hour', 'agent-a')`, tenantA, uuid.New())
		return err
	})
	wantConstraint(t, "root mandate without an approver", err, "23514")
}

func wantConstraint(t *testing.T, what string, err error, code string) {
	t.Helper()
	var pgErr *pq.Error
	if !errors.As(err, &pgErr) || string(pgErr.Code) != code {
		t.Fatalf("%s: err = %v, want SQLSTATE %s", what, err, code)
	}
}

// Every narrowing transition bumps its scope's control row in the same
// transaction as its detail row; a refused one changes nothing; a narrowing
// waits for a transaction that holds the row FOR SHARE, as admission will;
// and version arithmetic fails instead of wrapping.
func TestPostgresEveryNarrowingBumpsItsControlRowVersion(t *testing.T) {
	s, db, _, _ := postgresStore(t)
	ctx := context.Background()
	seed(t, s, tenantA)
	now := dbNow(t, db)
	rootMandate, err := s.CreateMandate(ctx, tenantA, "agent-a", Terms{
		EffectTypes: []string{"email.send", "payment.transfer"}, PerCallLimit: amount(1000),
		ValidFrom: now.Add(-time.Hour), ValidUntil: now.Add(24 * time.Hour),
	}, root)
	must(t, err)
	child, err := s.Delegate(ctx, tenantA, rootMandate.ID, "agent-a", "agent-b", Terms{
		EffectTypes: []string{"email.send"}, PerCallLimit: amount(100),
		ValidFrom: now.Add(-time.Hour), ValidUntil: now.Add(12 * time.Hour),
	})
	must(t, err)
	grandchild, err := s.Delegate(ctx, tenantA, rootMandate.ID, "agent-a", "agent-c", Terms{
		EffectTypes: []string{"email.send"}, PerCallLimit: amount(10), ValidFrom: now, ValidUntil: now.Add(time.Hour),
	})
	must(t, err)

	type row struct{ table, where, key string }
	version := func(r row) int64 {
		return scalar[int64](t, db, tenantA, `SELECT version FROM `+r.table+` WHERE `+r.where+` = $1`, r.key)
	}
	tenantRow := row{"authority_tenants", "tenant_id", tenantA}
	principalRow := row{"authority_principals", "principal_id", "agent-b"}
	effectRow := row{"authority_effect_types", "effect_type", "payment.transfer"}
	rootRow := row{"authority_mandates", "mandate_id::text", rootMandate.ID.String()}
	childRow := row{"authority_mandates", "mandate_id::text", child.ID.String()}

	var tenantLimit, childLimit Limit
	var liftable Stop
	for _, step := range []struct {
		name string
		row  func() row
		op   func() error
		bump bool
	}{
		{"stop the tenant", func() row { return tenantRow }, func() error {
			_, err := s.Stop(ctx, tenantA, StopSpec{Scope: Scope{Kind: ScopeTenant, Key: tenantA}, Reason: "freeze", IssuedBy: "human-a"})
			return err
		}, true},
		{"stop a principal", func() row { return principalRow }, func() error {
			var err error
			liftable, err = s.Stop(ctx, tenantA, StopSpec{Scope: Scope{Kind: ScopePrincipal, Key: "agent-b"}, Reason: "loop", IssuedBy: "service-a"})
			return err
		}, true},
		{"stop an effect type", func() row { return effectRow }, func() error {
			_, err := s.Stop(ctx, tenantA, StopSpec{Scope: Scope{Kind: ScopeEffectType, Key: "payment.transfer"}, Reason: "fraud", IssuedBy: "human-a"})
			return err
		}, true},
		{"stop a mandate", func() row { return rootRow }, func() error {
			_, err := s.Stop(ctx, tenantA, StopSpec{Scope: Scope{Kind: ScopeMandate, Key: rootMandate.ID.String()}, Reason: "audit", IssuedBy: "human-a"})
			return err
		}, true},
		{"narrow a mandate", func() row { return rootRow }, func() error {
			_, err := s.Narrow(ctx, tenantA, rootMandate.ID, Terms{EffectTypes: []string{"email.send", "payment.transfer"}, PerCallLimit: amount(500),
				ValidFrom: now.Add(-time.Hour), ValidUntil: now.Add(24 * time.Hour)})
			return err
		}, true},
		{"add a tenant limit", func() row { return tenantRow }, func() error {
			var err error
			tenantLimit, err = s.CreateLimit(ctx, tenantA, LimitSpec{Unit: "usd_cents", Measure: "sum", Window: "month", Value: 100_000, Span: 1})
			return err
		}, true},
		{"add a mandate limit", func() row { return rootRow }, func() error {
			_, err := s.CreateLimit(ctx, tenantA, LimitSpec{MandateID: &rootMandate.ID, Unit: "effects", Measure: "count", Window: "day", Value: 50, Span: 1})
			return err
		}, true},
		{"add a delegated limit within the parent's", func() row { return childRow }, func() error {
			var err error
			childLimit, err = s.CreateLimit(ctx, tenantA, LimitSpec{MandateID: &child.ID, Unit: "effects", Measure: "count", Window: "day", Value: 50, Span: 1})
			return err
		}, true},
		{"lower a limit", func() row { return row{"authority_limits", "limit_id::text", childLimit.ID.String()} }, func() error {
			return s.LowerLimit(ctx, tenantA, childLimit.ID, 10)
		}, true},
		{"revoke a mandate", func() row { return childRow }, func() error { return s.Revoke(ctx, tenantA, child.ID) }, true},
		{"lift a stop (widening, approved)", func() row { return principalRow }, func() error {
			return lift(ctx, s, tenantA, WideningApproval{RequesterID: "agent-b", ApproverID: "human-a"}, liftable)
		}, true},

		// Refused transitions leave the control row alone.
		{"narrow that widens", func() row { return rootRow }, func() error {
			_, err := s.Narrow(ctx, tenantA, rootMandate.ID, Terms{EffectTypes: []string{"email.send", "payment.transfer"}, PerCallLimit: amount(501),
				ValidFrom: now.Add(-time.Hour), ValidUntil: now.Add(24 * time.Hour)})
			return expect(err, ErrWidens)
		}, false},
		{"a delegated limit above the parent's", func() row { return row{"authority_mandates", "mandate_id::text", grandchild.ID.String()} }, func() error {
			_, err := s.CreateLimit(ctx, tenantA, LimitSpec{MandateID: &grandchild.ID, Unit: "effects", Measure: "count", Window: "day", Value: 51, Span: 1})
			return expect(err, ErrWidens)
		}, false},
		{"raise a limit", func() row { return row{"authority_limits", "limit_id::text", tenantLimit.ID.String()} }, func() error {
			return expect(s.LowerLimit(ctx, tenantA, tenantLimit.ID, 100_001), ErrWidens)
		}, false},
		{"revoke twice", func() row { return childRow }, func() error { return expect(s.Revoke(ctx, tenantA, child.ID), ErrInactive) }, false},
	} {
		before := version(step.row())
		if err := step.op(); err != nil {
			t.Fatalf("%s: %v", step.name, err)
		}
		after := version(step.row())
		if step.bump && after != before+1 {
			t.Fatalf("%s: version %d -> %d, want a bump of one", step.name, before, after)
		}
		if !step.bump && after != before {
			t.Fatalf("%s: a refused transition moved the version %d -> %d", step.name, before, after)
		}
	}

	// A narrowing waits for a transaction holding its control row FOR SHARE.
	holder, err := db.Begin()
	must(t, err)
	_, err = holder.Exec(`SELECT set_config('app.current_tenant', $1, true)`, tenantA)
	must(t, err)
	_, err = holder.Exec(`SELECT version FROM authority_effect_types WHERE effect_type = 'email.send' FOR SHARE`)
	must(t, err)
	done := make(chan error, 1)
	go func() {
		_, err := s.Stop(ctx, tenantA, StopSpec{Scope: Scope{Kind: ScopeEffectType, Key: "email.send"}, Reason: "blocked", IssuedBy: "human-a"})
		done <- err
	}()
	select {
	case err := <-done:
		t.Fatalf("a stop committed while admission held its control row FOR SHARE: %v", err)
	case <-time.After(300 * time.Millisecond):
	}
	must(t, holder.Commit())
	select {
	case err := <-done:
		must(t, err)
	case <-time.After(10 * time.Second):
		t.Fatal("the stop never proceeded after the FOR SHARE holder committed")
	}

	// Version overflow is an error, and the stop is not written.
	must(t, inTenant(t, db, tenantA, func(tx *sql.Tx) error {
		_, err := tx.Exec(`UPDATE authority_principals SET version = $1 WHERE principal_id = 'agent-c'`, int64(math.MaxInt64))
		return err
	}))
	stopsBefore := scalar[int](t, db, tenantA, `SELECT count(*) FROM authority_stops`)
	_, err = s.Stop(ctx, tenantA, StopSpec{Scope: Scope{Kind: ScopePrincipal, Key: "agent-c"}, Reason: "overflow", IssuedBy: "human-a"})
	wantConstraint(t, "version overflow", err, "22003")
	if got := scalar[int](t, db, tenantA, `SELECT count(*) FROM authority_stops`); got != stopsBefore {
		t.Fatal("a stop was written although its control row could not be bumped")
	}
}

func expect(err, want error) error {
	if !errors.Is(err, want) {
		return fmt.Errorf("err = %v, want %v", err, want)
	}
	return nil
}

// ADR-0004 B-I5 for the authority rows: a NOSUPERUSER NOBYPASSRLS role reads
// and writes only the tenant its transaction is bound to, through the store
// and through raw SQL.
func TestPostgresAuthorityRowsIsolateTenantsForARestrictedRole(t *testing.T) {
	_, owner, base, schema := postgresStore(t)
	ctx := context.Background()
	role := schema + "_gateway"
	statements := []string{
		`CREATE ROLE ` + role + ` LOGIN PASSWORD 'rls-probe' NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB`,
		`GRANT USAGE ON SCHEMA ` + schema + ` TO ` + role,
		`GRANT SELECT, INSERT, UPDATE ON ` + strings.Join(Tables, ", ") + ` TO ` + role,
	}
	for _, statement := range statements {
		if _, err := owner.Exec(statement); err != nil {
			t.Fatalf("%s: %v", statement, err)
		}
	}
	t.Cleanup(func() {
		_, _ = owner.Exec(`REVOKE ALL ON ALL TABLES IN SCHEMA ` + schema + ` FROM ` + role)
		_, _ = owner.Exec(`REVOKE ALL ON SCHEMA ` + schema + ` FROM ` + role)
		_, _ = owner.Exec(`DROP ROLE IF EXISTS ` + role)
	})
	parsed, err := url.Parse(withSearchPath(t, base, schema))
	must(t, err)
	parsed.User = url.UserPassword(role, "rls-probe")
	runtime, err := sql.Open("postgres", parsed.String())
	must(t, err)
	defer runtime.Close()
	s, err := New(runtime)
	must(t, err)

	seed(t, s, tenantA)
	seed(t, s, "tenant-b")
	now := dbNow(t, runtime)
	mandateA, err := s.CreateMandate(ctx, tenantA, "agent-a", Terms{
		EffectTypes: []string{"email.send"}, ValidFrom: now.Add(-time.Hour), ValidUntil: now.Add(time.Hour),
	}, root)
	must(t, err)
	limitA, err := s.CreateLimit(ctx, tenantA, LimitSpec{MandateID: &mandateA.ID, Unit: "effects", Measure: "count", Window: "day", Value: 5, Span: 1})
	must(t, err)
	stopA, err := s.Stop(ctx, tenantA, StopSpec{Scope: Scope{Kind: ScopePrincipal, Key: "agent-a"}, Reason: "a", IssuedBy: "human-a"})
	must(t, err)
	versionA := scalar[int64](t, runtime, tenantA, `SELECT version FROM authority_mandates WHERE mandate_id = $1`, mandateA.ID)

	// Tenant B holds principals with the same ids, and still cannot reach A.
	const b = "tenant-b"
	_, err = s.Delegate(ctx, b, mandateA.ID, "agent-a", "agent-b", Terms{EffectTypes: []string{"email.send"}, ValidFrom: now, ValidUntil: now.Add(time.Minute)})
	wantErr(t, "B delegates A's mandate", err, ErrNotFound)
	_, err = s.Chain(ctx, b, mandateA.ID)
	wantErr(t, "B reads A's chain", err, ErrNotFound)
	wantErr(t, "B revokes A's mandate", s.Revoke(ctx, b, mandateA.ID), ErrNotFound)
	_, err = s.Narrow(ctx, b, mandateA.ID, Terms{EffectTypes: []string{"email.send"}, ValidFrom: now, ValidUntil: now.Add(time.Minute)})
	wantErr(t, "B narrows A's mandate", err, ErrNotFound)
	_, err = s.Stop(ctx, b, StopSpec{Scope: Scope{Kind: ScopeMandate, Key: mandateA.ID.String()}, Reason: "b", IssuedBy: "human-a"})
	wantErr(t, "B stops A's mandate", err, ErrNotFound)
	_, err = s.Stop(ctx, b, StopSpec{Scope: Scope{Kind: ScopeTenant, Key: tenantA}, Reason: "b", IssuedBy: "human-a"})
	wantErr(t, "B stops tenant A", err, ErrInvalid)
	wantErr(t, "B lifts A's stop", lift(ctx, s, b, WideningApproval{RequesterID: "agent-a", ApproverID: "human-a"}, stopA), ErrInactive)
	wantErr(t, "B lowers A's limit", s.LowerLimit(ctx, b, limitA.ID, 0), ErrNotFound)
	_, err = s.CreateLimit(ctx, b, LimitSpec{MandateID: &mandateA.ID, Unit: "effects", Measure: "count", Window: "day", Value: 1, Span: 1})
	wantErr(t, "B limits A's mandate", err, ErrNotFound)
	stopsB, err := s.ActiveStops(ctx, b, now)
	must(t, err)
	if len(stopsB) != 0 {
		t.Fatalf("tenant B sees tenant A's stops: %+v", stopsB)
	}
	must(t, inTenant(t, runtime, b, func(tx *sql.Tx) error {
		for _, table := range []string{"authority_tenants", "authority_principals", "authority_mandates", "authority_limits"} {
			res, err := tx.Exec(`UPDATE `+table+` SET version = version + 1 WHERE tenant_id = $1`, tenantA)
			if err != nil {
				return err
			}
			if n, _ := res.RowsAffected(); n != 0 {
				return fmt.Errorf("tenant B updated %d of tenant A's rows in %s", n, table)
			}
		}
		return nil
	}))
	if got := scalar[int64](t, runtime, tenantA, `SELECT version FROM authority_mandates WHERE mandate_id = $1`, mandateA.ID); got != versionA {
		t.Fatalf("tenant B's attempts moved A's mandate version %d -> %d", versionA, got)
	}

	// Raw SQL: no tenant bound sees nothing; B sees none of A; a row for A
	// written under B is refused.
	for _, table := range Tables {
		var n int
		must(t, runtime.QueryRow(`SELECT count(*) FROM `+table).Scan(&n))
		if n != 0 {
			t.Fatalf("%s: %d rows visible with no tenant bound", table, n)
		}
		if got := scalar[int](t, runtime, b, `SELECT count(*) FROM `+table+` WHERE tenant_id = $1`, tenantA); got != 0 {
			t.Fatalf("%s: tenant B sees %d of tenant A's rows", table, got)
		}
	}
	for what, statement := range map[string]string{
		"a stop for A":   `INSERT INTO authority_stops (tenant_id, stop_id, scope_kind, scope_key, reason, issued_by) VALUES ('tenant-a', gen_random_uuid(), 'tenant', 'tenant-a', 'x', 'human-a')`,
		"a tenant row":   `INSERT INTO authority_tenants (tenant_id) VALUES ('tenant-c')`,
		"moving A's row": `UPDATE authority_principals SET tenant_id = 'tenant-a' WHERE tenant_id = 'tenant-b' AND principal_id = 'agent-c'`,
	} {
		err := inTenant(t, runtime, b, func(tx *sql.Tx) error {
			_, err := tx.Exec(statement)
			return err
		})
		if err == nil || !strings.Contains(err.Error(), "row-level security") {
			t.Fatalf("tenant B wrote %s: err=%v", what, err)
		}
	}
}

// Delegation reads its chain under FOR SHARE, so a narrowing of the parent
// that has not committed yet makes it wait, and it then checks the child
// against the narrowed terms instead of the stale ones.
func TestPostgresDelegationWaitsForAConcurrentNarrowing(t *testing.T) {
	s, db, _, _ := postgresStore(t)
	ctx := context.Background()
	seed(t, s, tenantA)
	now := dbNow(t, db)
	window := Terms{EffectTypes: []string{"email.send"}, ValidFrom: now.Add(-time.Hour), ValidUntil: now.Add(time.Hour)}
	parentTerms := window
	parentTerms.PerCallLimit = amount(100)
	parent, err := s.CreateMandate(ctx, tenantA, "agent-a", parentTerms, root)
	must(t, err)

	narrowing, err := db.Begin()
	must(t, err)
	defer func() { _ = narrowing.Rollback() }()
	_, err = narrowing.Exec(`SELECT set_config('app.current_tenant', $1, true)`, tenantA)
	must(t, err)
	_, err = narrowing.Exec(`UPDATE authority_mandates SET per_call_limit = 10, version = version + 1 WHERE mandate_id = $1`, parent.ID)
	must(t, err)

	childTerms := window
	childTerms.PerCallLimit = amount(50) // within the committed 100, not within the pending 10
	done := make(chan error, 1)
	go func() {
		_, err := s.Delegate(ctx, tenantA, parent.ID, "agent-a", "agent-b", childTerms)
		done <- err
	}()
	select {
	case err := <-done:
		t.Fatalf("delegation did not wait for the pending narrowing: %v", err)
	case <-time.After(300 * time.Millisecond):
	}
	must(t, narrowing.Commit())
	select {
	case err := <-done:
		wantErr(t, "delegation after the parent narrowed", err, ErrWidens)
	case <-time.After(10 * time.Second):
		t.Fatal("delegation never proceeded after the narrowing committed")
	}
}

// Activating a root mandate widens authority. Without an approval by an
// active human who is neither the requester nor the holder it is refused and
// writes nothing, as is a scope naming an effect type with no control row.
// Registration refuses duplicates and unknown tenants.
func TestPostgresRootMandateNeedsADistinctHumanApprover(t *testing.T) {
	s, db, _, _ := postgresStore(t)
	ctx := context.Background()
	seed(t, s, tenantA)
	wantErr(t, "duplicate tenant", s.CreateTenant(ctx, tenantA), ErrExists)
	wantErr(t, "duplicate principal", s.CreatePrincipal(ctx, tenantA, "agent-a", PrincipalAgent), ErrExists)
	wantErr(t, "duplicate effect type", s.CreateEffectType(ctx, tenantA, "email.send", RiskLow), ErrExists)
	wantErr(t, "principal of an unknown tenant", s.CreatePrincipal(ctx, "tenant-z", "agent-a", PrincipalAgent), ErrNotFound)
	wantErr(t, "unknown principal kind", s.CreatePrincipal(ctx, tenantA, "robot-1", "robot"), ErrInvalid)
	wantErr(t, "unknown risk class", s.CreateEffectType(ctx, tenantA, "file.delete", "severe"), ErrInvalid)

	now := dbNow(t, db)
	terms := Terms{EffectTypes: []string{"email.send"}, ValidFrom: now, ValidUntil: now.Add(time.Hour)}
	count := func() int { return scalar[int](t, db, tenantA, `SELECT count(*) FROM authority_mandates`) }
	for _, refused := range []struct {
		name     string
		holder   string
		terms    Terms
		approval WideningApproval
		want     error
	}{
		{"no approval", "agent-a", terms, WideningApproval{}, ErrApprovalRequired},
		{"self-approved", "agent-a", terms, WideningApproval{RequesterID: "human-a", ApproverID: "human-a"}, ErrApproverNotDistinct},
		{"approved by its holder", "human-b", terms, WideningApproval{RequesterID: "agent-a", ApproverID: "human-b"}, ErrApproverNotDistinct},
		{"approved by an agent", "agent-a", terms, WideningApproval{RequesterID: "agent-b", ApproverID: "agent-c"}, ErrApproverNotEligible},
		{"approved by nobody known", "agent-a", terms, WideningApproval{RequesterID: "agent-b", ApproverID: "ghost"}, ErrApproverNotEligible},
		{"requested by nobody known", "agent-a", terms, WideningApproval{RequesterID: "ghost", ApproverID: "human-a"}, ErrApproverNotEligible},
		{"unknown holder", "ghost", terms, root, ErrNotFound},
		{"unknown effect type", "agent-a", Terms{EffectTypes: []string{"email.send", "file.delete"}, ValidFrom: now, ValidUntil: now.Add(time.Hour)}, root, ErrNotFound},
	} {
		before := count()
		_, err := s.CreateMandate(ctx, tenantA, refused.holder, refused.terms, refused.approval)
		wantErr(t, refused.name, err, refused.want)
		if count() != before {
			t.Fatalf("%s: a refused activation wrote a mandate", refused.name)
		}
	}
	m, err := s.CreateMandate(ctx, tenantA, "agent-a", terms, root)
	must(t, err)
	chain, err := s.Chain(ctx, tenantA, m.ID)
	must(t, err)
	if len(chain) != 1 || chain[0].CreatedBy != root.RequesterID || chain[0].ApprovedBy != root.ApproverID || chain[0].Depth != 0 {
		t.Fatalf("root mandate stored as %+v", chain)
	}
	err = inTenant(t, db, tenantA, func(tx *sql.Tx) error {
		_, err := tx.Exec(`UPDATE authority_mandates SET approved_by = holder_id WHERE mandate_id = $1`, m.ID)
		return err
	})
	wantConstraint(t, "a root mandate approved by its holder", err, "23514")
}

// A stop cannot be sidestepped by delegating: while the tenant, the
// delegator, or any mandate of the chain is stopped, delegation is refused.
// Lifting the stop (with approval) lets it through again.
func TestPostgresStoppedAuthorityCannotDelegate(t *testing.T) {
	s, db, _, _ := postgresStore(t)
	ctx := context.Background()
	seed(t, s, tenantA)
	now := dbNow(t, db)
	terms := Terms{EffectTypes: []string{"email.send"}, ValidFrom: now, ValidUntil: now.Add(time.Hour)}
	parent, err := s.CreateMandate(ctx, tenantA, "agent-a", terms, root)
	must(t, err)
	child, err := s.Delegate(ctx, tenantA, parent.ID, "agent-a", "agent-b", terms)
	must(t, err)
	liftApproval := WideningApproval{RequesterID: "agent-c", ApproverID: "human-a"}
	for _, stopped := range []struct {
		name      string
		scope     Scope
		blocked   Mandate // delegating from here is refused
		delegator string
		allowed   Mandate // and from here it still works
		allowedBy string
	}{
		{"delegator", Scope{Kind: ScopePrincipal, Key: "agent-a"}, parent, "agent-a", child, "agent-b"},
		{"chain mandate", Scope{Kind: ScopeMandate, Key: parent.ID.String()}, child, "agent-b", Mandate{}, ""},
		{"tenant", Scope{Kind: ScopeTenant, Key: tenantA}, child, "agent-b", Mandate{}, ""},
		{"leaf mandate", Scope{Kind: ScopeMandate, Key: child.ID.String()}, child, "agent-b", parent, "agent-a"},
	} {
		stop, err := s.Stop(ctx, tenantA, StopSpec{Scope: stopped.scope, Reason: "stop " + stopped.name, IssuedBy: "human-b"})
		must(t, err)
		_, err = s.Delegate(ctx, tenantA, stopped.blocked.ID, stopped.delegator, "agent-c", terms)
		wantErr(t, "delegate under a "+stopped.name+" stop", err, ErrStopped)
		if stopped.allowedBy != "" {
			_, err = s.Delegate(ctx, tenantA, stopped.allowed.ID, stopped.allowedBy, "agent-c", terms)
			must(t, err)
		}
		must(t, lift(ctx, s, tenantA, liftApproval, stop))
		_, err = s.Delegate(ctx, tenantA, stopped.blocked.ID, stopped.delegator, "agent-c", terms)
		must(t, err)
	}

	// A stop that is still committing makes the delegation wait on the tenant
	// or principal row it holds, and the delegation then sees it.
	for _, pending := range []struct{ name, bump, kind, key string }{
		{"tenant", `UPDATE authority_tenants SET version = version + 1`, "tenant", tenantA},
		{"delegator", `UPDATE authority_principals SET version = version + 1 WHERE principal_id = 'agent-a'`, "principal", "agent-a"},
	} {
		stopping, err := db.Begin()
		must(t, err)
		_, err = stopping.Exec(`SELECT set_config('app.current_tenant', $1, true)`, tenantA)
		must(t, err)
		_, err = stopping.Exec(pending.bump)
		must(t, err)
		stopID := uuid.New()
		_, err = stopping.Exec(`INSERT INTO authority_stops (tenant_id, stop_id, scope_kind, scope_key, reason, issued_by)
			VALUES ($1, $2, $3, $4, 'pending', 'human-b')`, tenantA, stopID, pending.kind, pending.key)
		must(t, err)
		done := make(chan error, 1)
		go func() {
			_, err := s.Delegate(ctx, tenantA, parent.ID, "agent-a", "agent-c", terms)
			done <- err
		}()
		select {
		case err := <-done:
			_ = stopping.Rollback()
			t.Fatalf("%s: delegation did not wait for the committing stop: %v", pending.name, err)
		case <-time.After(300 * time.Millisecond):
		}
		must(t, stopping.Commit())
		select {
		case err := <-done:
			wantErr(t, "delegation after a "+pending.name+" stop committed", err, ErrStopped)
		case <-time.After(10 * time.Second):
			t.Fatalf("%s: delegation never proceeded", pending.name)
		}
		must(t, lift(ctx, s, tenantA, liftApproval, Stop{ID: stopID, Scope: Scope{Kind: ScopeKind(pending.kind), Key: pending.key}}))
	}
}

// HELM-750 s2b: the targets, condition and risk classes survive the database,
// delegation cannot widen them, a condition that does not compile is refused
// at activation, and narrowing may add a condition but never replace one.
func TestPostgresMandateTermsRoundTripAndOnlyNarrow(t *testing.T) {
	s, db, _, _ := postgresStore(t)
	ctx := context.Background()
	seed(t, s, tenantA)
	now := dbNow(t, db)
	terms := Terms{
		EffectTypes: []string{"repo.push"}, ValidFrom: now, ValidUntil: now.Add(time.Hour),
		Targets:          []string{"github.com/o/b", "github.com/o/a"},
		Condition:        `input.args.head.startsWith("helm/")`,
		RiskClasses:      map[string]RiskClass{"repo.push": RiskHigh},
		ApprovalRequired: []string{"repo.push"},
	}
	bad := terms
	bad.Condition = "input.args.head.startsWith("
	_, err := s.CreateMandate(ctx, tenantA, "agent-a", bad, root)
	wantErr(t, "a condition that does not compile", err, ErrInvalid)

	parent, err := s.CreateMandate(ctx, tenantA, "agent-a", terms, root)
	must(t, err)
	chain, err := s.Chain(ctx, tenantA, parent.ID)
	must(t, err)
	stored := chain[0].Terms
	if strings.Join(stored.Targets, ",") != "github.com/o/a,github.com/o/b" || stored.Condition != terms.Condition ||
		stored.RiskClasses["repo.push"] != RiskHigh || strings.Join(stored.ApprovalRequired, ",") != "repo.push" {
		t.Fatalf("stored terms = %+v", stored)
	}

	child := Terms{EffectTypes: []string{"repo.push"}, ValidFrom: now, ValidUntil: now.Add(time.Minute),
		Targets: []string{"github.com/o/a"}, RiskClasses: map[string]RiskClass{"repo.push": RiskHigh}, ApprovalRequired: []string{"repo.push"}}
	unapproved := child
	unapproved.ApprovalRequired = nil
	_, err = s.Delegate(ctx, tenantA, parent.ID, "agent-a", "agent-b", unapproved)
	wantErr(t, "a child without the approval requirement", err, ErrWidens)
	wide := child
	wide.Targets = nil
	_, err = s.Delegate(ctx, tenantA, parent.ID, "agent-a", "agent-b", wide)
	wantErr(t, "a child without the target list", err, ErrWidens)
	lower := child
	lower.RiskClasses = map[string]RiskClass{"repo.push": RiskLow}
	_, err = s.Delegate(ctx, tenantA, parent.ID, "agent-a", "agent-b", lower)
	wantErr(t, "a child that lowers the risk class", err, ErrWidens)
	delegated, err := s.Delegate(ctx, tenantA, parent.ID, "agent-a", "agent-b", child)
	must(t, err)

	replaced := stored
	replaced.Condition = "true"
	_, err = s.Narrow(ctx, tenantA, parent.ID, replaced)
	wantErr(t, "narrowing that replaces a condition", err, ErrWidens)
	added := child
	added.Condition = `input.args.head.startsWith("helm/agent/")`
	narrowed, err := s.Narrow(ctx, tenantA, delegated.ID, added)
	must(t, err)
	if narrowed.Terms.Condition != added.Condition {
		t.Fatalf("narrowed condition = %q", narrowed.Terms.Condition)
	}
}

// A tenant's own limit is one row that follows the operator's setting, down and
// up, also when two callers set it at once.
func TestPostgresTenantLimitFollowsTheSetting(t *testing.T) {
	s, db, _, _ := postgresStore(t)
	ctx := t.Context()
	seed(t, s, tenantA)
	set := func(value int64) error {
		return s.InTenant(ctx, tenantA, func(tx *Tx) error {
			return tx.SetTenantLimit(ctx, LimitSpec{Unit: "usd_micros", Measure: "sum", Window: "month", Value: value, Span: 1})
		})
	}
	// An organization has a limit of the same kind, and it is not the operator's.
	now := time.Now()
	mandate, err := s.CreateMandate(ctx, tenantA, "agent-a", Terms{EffectTypes: []string{"email.send"}, ValidFrom: now.Add(-time.Hour), ValidUntil: now.Add(time.Hour)},
		WideningApproval{RequesterID: "agent-a", ApproverID: "human-a"})
	must(t, err)
	own, err := s.CreateLimit(ctx, tenantA, LimitSpec{MandateID: &mandate.ID, Unit: "usd_micros", Measure: "sum", Window: "month", Value: 70, Span: 1})
	must(t, err)
	tenantVersion := func() int64 { return scalar[int64](t, db, tenantA, `SELECT version FROM authority_tenants`) }
	before := tenantVersion()
	want := func(value, version int64) {
		t.Helper()
		if got := scalar[int64](t, db, tenantA, `SELECT limit_value FROM authority_limits WHERE mandate_id IS NOT NULL`); got != own.Spec.Value {
			t.Fatalf("the organization's own limit is %d, want %d", got, own.Spec.Value)
		}
		if got := tenantVersion(); got != before {
			t.Fatalf("the tenant is at version %d, want %d: its approved plans would be void", got, before)
		}
		if n := scalar[int64](t, db, tenantA, `SELECT count(*) FROM authority_limits WHERE mandate_id IS NULL`); n != 1 {
			t.Fatalf("%d limits on the tenant, want 1", n)
		}
		if got := scalar[int64](t, db, tenantA, `SELECT limit_value FROM authority_limits WHERE mandate_id IS NULL`); got != value {
			t.Fatalf("the tenant's limit is %d, want %d", got, value)
		}
		if got := scalar[int64](t, db, tenantA, `SELECT version FROM authority_limits WHERE mandate_id IS NULL`); got != version {
			t.Fatalf("the limit is at version %d, want %d", got, version)
		}
	}
	// The second caller starts while the first has set the limit and has not
	// committed: it waits for the first, and does not set a second one.
	second := make(chan error, 1)
	must(t, s.InTenant(ctx, tenantA, func(tx *Tx) error {
		if err := tx.SetTenantLimit(ctx, LimitSpec{Unit: "usd_micros", Measure: "sum", Window: "month", Value: 100, Span: 1}); err != nil {
			return err
		}
		var pid int
		if err := tx.SQL().QueryRowContext(ctx, `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
			return err
		}
		go func() { second <- set(100) }()
		for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
			var waits bool
			if err := db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM pg_locks WHERE NOT granted AND $1 = ANY (pg_blocking_pids(pid)))`, pid).Scan(&waits); err != nil {
				return err
			}
			if waits {
				return nil
			}
		}
		return errors.New("the second caller never waited for the first")
	}))
	must(t, <-second)
	want(100, 1)
	must(t, set(40))
	want(40, 2)
	must(t, set(40))
	want(40, 2)
	must(t, set(250))
	want(250, 3)
	wantErr(t, "a negative limit", set(-1), ErrInvalid)
	want(250, 3)
}

// lift ends stops, which are on one scope, in a transaction of its own.
func lift(ctx context.Context, s *Store, tenant string, approval WideningApproval, stops ...Stop) error {
	var ids []uuid.UUID
	for _, stop := range stops {
		if stop.ID != uuid.Nil {
			ids = append(ids, stop.ID)
		}
	}
	slices.SortFunc(ids, func(a, b uuid.UUID) int { return bytes.Compare(a[:], b[:]) })
	return s.InTenant(ctx, tenant, func(tx *Tx) error { return tx.Lift(ctx, stops[0].Scope, ids, approval) })
}

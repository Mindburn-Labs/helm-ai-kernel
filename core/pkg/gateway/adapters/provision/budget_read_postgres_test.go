package provision_test

// These tests use actual provision/admission/claim/settlement transactions and
// a restricted PostgreSQL role. No provider call or customer money is used.

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/lib/pq"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/contracts"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters/provision"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/admission"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/effectargs"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/kernel/authority/authorityrows"
)

const budgetRoute = "anthropic/claude-sonnet-5-5"

func budgetPlan(f *provisionFixture, schema, version string, cap int64) []byte {
	f.t.Helper()
	return budgetPlanAt(f, schema, f.applied().Digest, version, cap, "none")
}

func budgetPlanAt(f *provisionFixture, schema, base, version string, cap int64, window string) []byte {
	f.t.Helper()
	var doc map[string]any
	provisionMust(f.t, json.Unmarshal(f.plan(schema, base, version, cap), &doc))
	doc["effect_types"] = []any{map[string]any{"effect_type": effectargs.ModelInference, "risk_class": "low"}}
	for _, raw := range doc["mandates"].([]any) {
		terms := raw.(map[string]any)["terms"].(map[string]any)
		terms["effect_types"] = []string{effectargs.ModelInference}
		terms["targets"] = []string{budgetRoute}
	}
	var modelLimits []any
	for _, raw := range doc["limits"].([]any) {
		l := raw.(map[string]any)
		if l["unit"] != "usd_micros" {
			continue
		}
		l["window"], l["span"] = window, 1
		modelLimits = append(modelLimits, l)
	}
	doc["limits"] = modelLimits
	raw, err := json.Marshal(doc)
	provisionMust(f.t, err)
	return raw
}

func budgetFixture(t *testing.T) (*provisionFixture, *admission.Service) {
	t.Helper()
	f := newProvisionFixtureWithPlan(t, func(f *provisionFixture) []byte {
		return budgetPlanAt(f, effectargs.AuthorityProvision, "", "budget-v1", 200, "none")
	})
	s, err := admission.New(f.db, admission.Config{ReceiptSigner: testReceiptSigner})
	provisionMust(t, err)
	return f, s
}

func budgetBinding(f *provisionFixture) provision.BudgetBinding {
	f.t.Helper()
	return budgetBindingOf(f, provisionOrg)
}

func budgetBindingOf(f *provisionFixture, node string) provision.BudgetBinding {
	f.t.Helper()
	return budgetBindingIn(f, node, "")
}

// budgetBindingIn binds the node's limit of one window, or its first ("").
func budgetBindingIn(f *provisionFixture, node, window string) provision.BudgetBinding {
	f.t.Helper()
	a, err := provision.GetProvisioning(f.ctx, f.rows, provisionTenant, provisionOrg)
	provisionMust(f.t, err)
	for i, n := range a.Nodes {
		if n.Node != node {
			continue
		}
		for _, l := range a.Status[i].Limits {
			if l.Spec.Unit == "usd_micros" && (window == "" || l.Spec.Window == window) {
				return provision.BudgetBinding{OrgRef: a.OrgRef, VersionRef: a.VersionRef, PlanDigest: a.Digest,
					Revision: a.Revision, Node: n.Node, MandateID: n.MandateID, LimitID: l.ID.String(), LimitVersion: l.Version}
			}
		}
	}
	f.t.Fatal("provisioning readback did not expose the budget binding")
	return provision.BudgetBinding{}
}

func budgetRead(f *provisionFixture) *provision.BudgetSnapshot {
	f.t.Helper()
	return budgetReadOf(f, provisionOrg)
}

func budgetReadOf(f *provisionFixture, node string) *provision.BudgetSnapshot {
	f.t.Helper()
	x, err := provision.GetProvisionBudget(f.ctx, f.rows, provisionTenant, "workspace-provision", provisioner, budgetBindingOf(f, node))
	provisionMust(f.t, err)
	return x
}

func budgetProposal(key string, hold int64) admission.ProposeInput {
	d := sha256.Sum256([]byte(key))
	args := fmt.Sprintf(`{"schema":"model.inference.v1","api":"anthropic-messages","route":%q,"request_sha256":%q,"input_bytes":20,"max_output_tokens":16,"stream":true}`, budgetRoute, hex.EncodeToString(d[:]))
	return admission.ProposeInput{IdempotencyKey: key, CaseID: "work-budget-proof", EffectType: effectargs.ModelInference, Target: budgetRoute,
		Arguments: []byte(args), Quote: []admission.Amount{{Unit: "usd_micros", Amount: hold}}}
}

func budgetCaller() admission.Caller {
	return admission.Caller{TenantID: provisionTenant, WorkspaceID: "workspace-provision", PrincipalID: provisionChild, ActorID: "spiffe://helm.test/cp"}
}

func budgetAdmit(f *provisionFixture, s *admission.Service, key string, hold int64) admission.Attempt {
	f.t.Helper()
	a, _, err := s.Propose(f.ctx, budgetCaller(), budgetProposal(key, hold))
	provisionMust(f.t, err)
	if a.State != "ADMITTED" {
		f.t.Fatalf("admit: %+v", a)
	}
	return a
}

func budgetClaim(f *provisionFixture, s *admission.Service, key string, hold int64) *admission.ModelCallClaim {
	f.t.Helper()
	a := budgetAdmit(f, s, key, hold)
	c, state, err := s.ClaimModelCall(f.ctx, budgetCaller(), a.ID, time.Minute)
	provisionMust(f.t, err)
	if c == nil {
		f.t.Fatalf("claim refused: %+v", state)
	}
	return c
}

func budgetSettle(f *provisionFixture, s *admission.Service, c *admission.ModelCallClaim, result admission.ModelCallResult, confirmed int64) {
	f.t.Helper()
	out := admission.ModelCallOutcome{Result: result, ConfirmedMicros: confirmed}
	if result == admission.ModelCallNotSent {
		out.Reason = contracts.ReasonProviderCredentialRejected
	}
	_, err := s.SettleModelCall(f.ctx, c, out)
	provisionMust(f.t, err)
}

func wantBudget(t *testing.T, x *provision.BudgetSnapshot, spent, aside int64) {
	t.Helper()
	if !x.CoverageComplete || x.Amounts == nil || x.Amounts.SpentFinal != spent || x.Amounts.SetAside != aside || len(x.EvidenceDigest) != sha256.Size {
		t.Fatalf("budget = %+v amounts=%+v; want spent%d aside%d", x, x.Amounts, spent, aside)
	}
}

func TestPostgresProvisionBudgetCountsNativeAttemptsOnceAcrossReplacement(t *testing.T) {
	f, s := budgetFixture(t)
	x := budgetRead(f)
	wantBudget(t, x, 0, 0)
	if x.Activity != "no_runs_yet" {
		t.Fatalf("empty activity = %q", x.Activity)
	}
	budgetSettle(f, s, budgetClaim(f, s, "confirmed", 20), admission.ModelCallConfirmed, 8)
	budgetAdmit(f, s, "unclaimed", 10)
	budgetSettle(f, s, budgetClaim(f, s, "estimated", 30), admission.ModelCallEstimated, 0)
	budgetClaim(f, s, "zero-quote", 0)
	wantBudget(t, budgetRead(f), 8, 40)
	old := budgetBinding(f)
	f.wantSent(f.dispatch(f.effect(budgetPlan(f, effectargs.AuthorityProvision, "budget-v2", 300))))
	x = budgetRead(f)
	wantBudget(t, x, 8, 40)
	if x.Binding.LimitID == old.LimitID {
		t.Fatal("replacement did not create a new limit")
	}
	if _, err := provision.GetProvisionBudget(f.ctx, f.rows, provisionTenant, "workspace-provision", provisioner, old); !errors.Is(err, provision.ErrBudgetBinding) {
		t.Fatalf("stale binding: %v", err)
	}
}

func TestPostgresProvisionBudgetZeroQuoteAndOverageRemainVisible(t *testing.T) {
	f, s := budgetFixture(t)
	budgetAdmit(f, s, "only-zero", 0)
	x := budgetRead(f)
	wantBudget(t, x, 0, 0)
	if x.Activity != "reported" {
		t.Fatal("zero quote was erased")
	}
	budgetSettle(f, s, budgetClaim(f, s, "overage", 10), admission.ModelCallConfirmed, 15)
	x = budgetRead(f)
	wantBudget(t, x, 10, 0)
	if !x.OverageDetected || x.EnforcementAvailable {
		t.Fatal("provider overage claimed an enforced bound")
	}
}

func TestPostgresProvisionBudgetUnknownAndReleasedAreNotFinalSpend(t *testing.T) {
	f, s := budgetFixture(t)
	budgetSettle(f, s, budgetClaim(f, s, "cut", 20), admission.ModelCallCut, 0)
	budgetSettle(f, s, budgetClaim(f, s, "not-sent", 10), admission.ModelCallNotSent, 0)
	wantBudget(t, budgetRead(f), 0, 20)
}

// A day or a month reports what admission counts against it now.
func TestPostgresProvisionBudgetReportsTheCurrentWindow(t *testing.T) {
	for _, window := range []string{"day", "month"} {
		t.Run(window, func(t *testing.T) {
			f := newProvisionFixtureWithPlan(t, func(f *provisionFixture) []byte {
				return budgetPlanAt(f, effectargs.AuthorityProvision, "", "window-v1", 200, window)
			})
			s, err := admission.New(f.db, admission.Config{ReceiptSigner: testReceiptSigner})
			provisionMust(t, err)
			x := budgetRead(f)
			wantBudget(t, x, 0, 0)
			if x.Activity != "no_runs_yet" || x.Amounts.Cap != 200 {
				t.Fatalf("an empty window: %+v %+v", x, x.Amounts)
			}
			start := x.AsOf.Truncate(24 * time.Hour)
			end := start.AddDate(0, 0, 1)
			if window == "month" {
				start = time.Date(x.AsOf.Year(), x.AsOf.Month(), 1, 0, 0, 0, 0, time.UTC)
				end = start.AddDate(0, 1, 0)
			}
			if x.WindowStart == nil || x.WindowEnd == nil || !x.WindowStart.Equal(start) || !x.WindowEnd.Equal(end) {
				t.Fatalf("the window is %v to %v, want %v to %v", x.WindowStart, x.WindowEnd, start, end)
			}

			// The last window: one call paid, one still open, one with a zero quote.
			budgetSettle(f, s, budgetClaim(f, s, "paid-before", 20), admission.ModelCallConfirmed, 8)
			open := budgetClaim(f, s, "open-before", 30)
			budgetSettle(f, s, budgetClaim(f, s, "zero-before", 0), admission.ModelCallConfirmed, 0)
			budgetToEarlierWindow(f, window)
			x = budgetRead(f)
			wantBudget(t, x, 0, 30)

			// This one, across a new plan: its counters are copied and count once.
			budgetSettle(f, s, budgetClaim(f, s, "paid", 10), admission.ModelCallConfirmed, 7)
			f.wantSent(f.dispatch(f.effect(budgetPlanAt(f, effectargs.AuthorityProvision, f.applied().Digest, "window-v2", 300, window))))
			budgetClaim(f, s, "open", 5)
			x = budgetRead(f)
			wantBudget(t, x, 7, 35)
			if x.Amounts.Cap != 300 {
				t.Fatalf("cap = %d", x.Amounts.Cap)
			}

			// A call settles in the window it was admitted in.
			budgetSettle(f, s, open, admission.ModelCallConfirmed, 25)
			wantBudget(t, budgetRead(f), 7, 5)
		})
	}
}

func TestPostgresProvisionBudgetEmptyAgainInANewWindow(t *testing.T) {
	f := newProvisionFixtureWithPlan(t, func(f *provisionFixture) []byte {
		return budgetPlanAt(f, effectargs.AuthorityProvision, "", "window-v1", 200, "month")
	})
	s, err := admission.New(f.db, admission.Config{ReceiptSigner: testReceiptSigner})
	provisionMust(t, err)
	budgetSettle(f, s, budgetClaim(f, s, "paid-before", 20), admission.ModelCallConfirmed, 8)
	budgetClaim(f, s, "zero-before", 0)
	budgetToEarlierWindow(f, "month")
	x := budgetRead(f)
	wantBudget(t, x, 0, 0)
	if x.Activity != "no_runs_yet" {
		t.Fatalf("activity = %q", x.Activity)
	}
}

// budgetToEarlierWindow moves everything so far into the window before this one.
func budgetToEarlierWindow(f *provisionFixture, window string) {
	f.t.Helper()
	var schema string
	provisionMust(f.t, f.db.QueryRow(`SELECT current_schema()`).Scan(&schema))
	tx, err := f.admin.Begin()
	provisionMust(f.t, err)
	defer func() { _ = tx.Rollback() }()
	for _, statement := range []string{
		`SET LOCAL session_replication_role = replica`,
		`SET LOCAL search_path = ` + pq.QuoteIdentifier(schema),
		`UPDATE authority_counters SET bucket_start = (bucket_start AT TIME ZONE 'UTC' - interval '1 ` + window + `') AT TIME ZONE 'UTC'`,
		`UPDATE authority_exposures SET bucket_start = (bucket_start AT TIME ZONE 'UTC' - interval '1 ` + window + `') AT TIME ZONE 'UTC'`,
		`UPDATE authority_postings SET bucket_start = (bucket_start AT TIME ZONE 'UTC' - interval '1 ` + window + `') AT TIME ZONE 'UTC'`,
		`UPDATE authority_effect_attempts SET created_at = created_at - interval '1 ` + window + `'`,
		`UPDATE authority_provision_limits SET recorded_at = recorded_at - interval '1 ` + window + `'`,
	} {
		_, err := tx.Exec(statement)
		provisionMust(f.t, err)
	}
	provisionMust(f.t, tx.Commit())
}

func TestPostgresProvisionBudgetWindowChangeCannotEraseSpend(t *testing.T) {
	for _, change := range [][2]string{{"day", "none"}, {"month", "none"}, {"none", "month"}, {"day", "month"}} {
		window, next := change[0], change[1]
		t.Run(window+" to "+next, func(t *testing.T) {
			f := newProvisionFixtureWithPlan(t, func(f *provisionFixture) []byte {
				return budgetPlanAt(f, effectargs.AuthorityProvision, "", "window-v1", 200, window)
			})
			s, err := admission.New(f.db, admission.Config{ReceiptSigner: testReceiptSigner})
			provisionMust(t, err)
			budgetSettle(f, s, budgetClaim(f, s, "old-spend", 20), admission.ModelCallConfirmed, 8)
			budgetClaim(f, s, "old-hold", 10)
			f.wantSent(f.dispatch(f.effect(budgetPlanAt(f, effectargs.AuthorityProvision, f.applied().Digest, "changed-v2", 200, next))))
			x := budgetRead(f)
			if x.CoverageComplete || x.Amounts != nil || x.EnforcementAvailable || x.Activity != "not_reported" || x.Reason != "unsupported_budget_history" {
				t.Fatalf("window change erased historical spend/hold: %+v", x)
			}
			// The new limit is a whole window old: it counted all of this one.
			if next == "none" {
				return
			}
			budgetToEarlierWindow(f, next)
			budgetSettle(f, s, budgetClaim(f, s, "new-spend", 20), admission.ModelCallConfirmed, 7)
			if x := budgetRead(f); !x.CoverageComplete || x.Amounts == nil || x.Amounts.SpentFinal != 7 {
				t.Fatalf("the first full window of the new limit: %+v (%s)", x.Amounts, x.Reason)
			}
		})
	}
}

// An agent's free acts, a tool call or a note, leave its budget readable. One
// that costs money does not count as free.
func TestPostgresProvisionBudgetReadsBesideFreeActs(t *testing.T) {
	const act = "ops.note"
	f := newProvisionFixtureWithPlan(t, func(f *provisionFixture) []byte {
		var doc map[string]any
		provisionMust(f.t, json.Unmarshal(budgetPlanAt(f, effectargs.AuthorityProvision, "", "free-v1", 200, "month"), &doc))
		doc["effect_types"] = append(doc["effect_types"].([]any), map[string]any{"effect_type": act, "risk_class": "low"})
		for _, mandate := range doc["mandates"].([]any) {
			terms := mandate.(map[string]any)["terms"].(map[string]any)
			terms["effect_types"] = []string{effectargs.ModelInference, act}
		}
		raw, err := json.Marshal(doc)
		provisionMust(f.t, err)
		return raw
	})
	s, err := admission.New(f.db, admission.Config{ReceiptSigner: testReceiptSigner})
	provisionMust(t, err)
	propose := func(key string, dollars int64) {
		t.Helper()
		a, _, err := s.Propose(f.ctx, budgetCaller(), admission.ProposeInput{IdempotencyKey: key, CaseID: "work-budget-proof", EffectType: act,
			Target: budgetRoute, Arguments: []byte(`{"text":"free"}`), Quote: []admission.Amount{{Unit: "usd_micros", Amount: dollars}}})
		provisionMust(t, err)
		if a.State != "ADMITTED" {
			t.Fatalf("%s: %s %s", key, a.State, a.ReasonCode)
		}
	}
	propose("free", 0)
	if x := budgetReadOf(f, provisionChild); !x.CoverageComplete || x.Activity != "no_runs_yet" || *x.Amounts != (provision.BudgetAmounts{Cap: x.Amounts.Cap}) {
		t.Fatalf("free acts alone read as %+v %s (%s)", x.Amounts, x.Activity, x.Reason)
	}
	budgetSettle(f, s, budgetClaim(f, s, "model", 20), admission.ModelCallConfirmed, 8)
	wantLeft(f, s, "beside a free act", provisionChild, budgetReadOf(f, provisionChild).Amounts.Cap-8)
	propose("paid", 5)
	if x := budgetReadOf(f, provisionChild); x.CoverageComplete || x.Amounts != nil || x.Reason != "unreportable_budget_usage" {
		t.Fatalf("an act that costs money read as %+v (%s)", x.Amounts, x.Reason)
	}
}

// What the gateway counts and no call explains makes the read incomplete, also
// when an open hold of an earlier window would hide the difference; and a window
// of several days is not one this read knows.
func TestPostgresProvisionBudgetRefusesWhatItCannotExplain(t *testing.T) {
	f := newProvisionFixtureWithPlan(t, func(f *provisionFixture) []byte {
		return budgetPlanAt(f, effectargs.AuthorityProvision, "", "explain-v1", 200, "month")
	})
	s, err := admission.New(f.db, admission.Config{ReceiptSigner: testReceiptSigner})
	provisionMust(t, err)
	budgetClaim(f, s, "open", 10)
	budgetToEarlierWindow(f, "month")
	budgetSettle(f, s, budgetClaim(f, s, "now", 20), admission.ModelCallConfirmed, 8)
	write := func(statement string) {
		t.Helper()
		provisionMust(t, f.rows.InTenant(f.ctx, provisionTenant, func(tx *authorityrows.Tx) error {
			_, err := tx.SQL().ExecContext(f.ctx, statement)
			return err
		}))
	}
	if x := budgetRead(f); x.Amounts == nil || x.Amounts.SpentFinal != 8 || x.Amounts.SetAside != 10 {
		t.Fatalf("known good: %+v (%s)", x.Amounts, x.Reason)
	}
	write(`UPDATE authority_counters SET used = used + 5 WHERE used > 0`)
	if x := budgetRead(f); x.CoverageComplete || x.Amounts != nil || x.Reason != "incomplete_budget_lineage" {
		t.Fatalf("5 counted twice read as %+v (%s)", x.Amounts, x.Reason)
	}
	write(`UPDATE authority_limits SET span = 7 WHERE mandate_id IS NOT NULL`)
	if x := budgetRead(f); x.CoverageComplete || x.Amounts != nil || x.Reason != "unsupported_budget_window" {
		t.Fatalf("a window of seven months read as %+v (%s)", x.Amounts, x.Reason)
	}
}

func TestPostgresProvisionBudgetRequiresCurrentServiceAndWorkspace(t *testing.T) {
	f, s := budgetFixture(t)
	b := budgetBinding(f)
	for _, principal := range []string{provisionOwner, "missing"} {
		if _, err := provision.GetProvisionBudget(f.ctx, f.rows, provisionTenant, "workspace-provision", principal, b); !errors.Is(err, provision.ErrBudgetReader) {
			t.Fatalf("reader %s: %v", principal, err)
		}
	}
	x, err := provision.GetProvisionBudget(f.ctx, f.rows, provisionTenant, "foreign", provisioner, b)
	provisionMust(t, err)
	if x.CoverageComplete || x.Amounts != nil {
		t.Fatal("foreign workspace received budget")
	}
	foreign := budgetCaller()
	foreign.WorkspaceID = "foreign"
	a, _, err := s.Propose(f.ctx, foreign, budgetProposal("other-workspace", 10))
	provisionMust(t, err)
	if a.State != "ADMITTED" {
		t.Fatalf("foreign fixture: %+v", a)
	}
	x = budgetRead(f)
	if x.CoverageComplete || x.Amounts != nil || x.Activity == "no_runs_yet" {
		t.Fatal("cross-workspace cohort was silently filtered")
	}
	provisionMust(t, f.rows.InTenant(f.ctx, provisionTenant, func(tx *authorityrows.Tx) error { _, err := tx.DisablePrincipal(f.ctx, provisioner); return err }))
	if _, err := provision.GetProvisionBudget(f.ctx, f.rows, provisionTenant, "workspace-provision", provisioner, b); !errors.Is(err, provision.ErrBudgetReader) {
		t.Fatalf("disabled service: %v", err)
	}
}

func TestPostgresProvisionBudgetLegacyOrMissingExposureIsNotZero(t *testing.T) {
	t.Run("legacy", func(t *testing.T) {
		f, _ := budgetFixture(t)
		provisionMust(t, f.rows.InTenant(f.ctx, provisionTenant, func(tx *authorityrows.Tx) error {
			_, err := tx.SQL().ExecContext(f.ctx, `UPDATE authority_provisions SET budget_lineage_complete=false WHERE tenant_id=$1`, provisionTenant)
			return err
		}))
		f.wantSent(f.dispatch(f.effect(budgetPlan(f, effectargs.AuthorityProvision, "budget-v2", 200))))
		x := budgetRead(f)
		if x.CoverageComplete || x.Amounts != nil {
			t.Fatal("later apply healed missing history")
		}
	})
	t.Run("corrupt quote", func(t *testing.T) {
		f, s := budgetFixture(t)
		a := budgetAdmit(f, s, "zero", 0)
		provisionMust(t, f.rows.InTenant(f.ctx, provisionTenant, func(tx *authorityrows.Tx) error {
			_, err := tx.SQL().ExecContext(f.ctx, `UPDATE authority_effect_attempts SET quote='[{"unit":"usd_micros","amount":20}]' WHERE tenant_id=$1 AND attempt_id=$2`, provisionTenant, a.ID)
			return err
		}))
		x := budgetRead(f)
		if x.CoverageComplete || x.Amounts != nil {
			t.Fatal("missing held exposure reported as zero")
		}
	})
}

func TestPostgresProvisionBudgetSnapshotIsReadOnlyAndRepeatable(t *testing.T) {
	f, s := budgetFixture(t)
	budgetAdmit(f, s, "held", 10)
	provisionMust(t, f.rows.ReadInTenant(f.ctx, provisionTenant, func(tx *authorityrows.Tx) error {
		var first, second int64
		provisionMust(t, tx.SQL().QueryRowContext(f.ctx, `SELECT count(*) FROM authority_effect_attempts`).Scan(&first))
		budgetAdmit(f, s, "concurrent", 0)
		provisionMust(t, tx.SQL().QueryRowContext(f.ctx, `SELECT count(*) FROM authority_effect_attempts`).Scan(&second))
		if first != second {
			t.Fatal("read model mixed transaction snapshots")
		}
		return nil
	}))
	err := f.rows.ReadInTenant(f.ctx, provisionTenant, func(tx *authorityrows.Tx) error {
		_, err := tx.SQL().ExecContext(f.ctx, `UPDATE authority_tenants SET version=version+1 WHERE tenant_id=$1`, provisionTenant)
		return err
	})
	if err == nil || errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("read-only write was not refused: %v", err)
	}
}

// budgetPlanOn is budgetPlanAt on the applied plan, with the child's own cap and
// any further limits of the organization.
func budgetPlanOn(f *provisionFixture, base, version string, cap, childCap int64, window string, more ...any) []byte {
	f.t.Helper()
	var doc map[string]any
	provisionMust(f.t, json.Unmarshal(budgetPlanAt(f, effectargs.AuthorityProvision, base, version, cap, window), &doc))
	for _, limit := range doc["limits"].([]any) {
		if m := limit.(map[string]any); m["node"] == provisionChild {
			m["value"] = childCap
		}
	}
	doc["limits"] = append(doc["limits"].([]any), more...)
	raw, err := json.Marshal(doc)
	provisionMust(f.t, err)
	return raw
}

// wantLeft checks the promise of the read: what it leaves is what the gateway
// still admits, to the micro.
func wantLeft(f *provisionFixture, s *admission.Service, label, node string, left int64) {
	f.t.Helper()
	x := budgetReadOf(f, node)
	if x.Amounts == nil || x.Amounts.Cap-x.Amounts.SpentFinal-x.Amounts.SetAside != left {
		f.t.Fatalf("%s: the owner reads %+v (%s), want %d left", label, x.Amounts, x.Reason, left)
	}
	over, _, err := s.Propose(f.ctx, budgetCaller(), budgetProposal(label+" over", left+1))
	provisionMust(f.t, err)
	if over.State != "DENIED" || over.ReasonCode != string(contracts.ReasonBudgetExceeded) {
		f.t.Fatalf("%s: a call for one more than is left = %s %s", label, over.State, over.ReasonCode)
	}
	fits, _, err := s.Propose(f.ctx, budgetCaller(), budgetProposal(label+" fits", left))
	provisionMust(f.t, err)
	if fits.State != "ADMITTED" {
		f.t.Fatalf("%s: a call for what is left = %s %s", label, fits.State, fits.ReasonCode)
	}
	_, _, err = s.Cancel(f.ctx, budgetCaller(), admission.Token{Scope: "helm.gateway.propose"}, fits.ID)
	provisionMust(f.t, err)
}

func TestPostgresProvisionBudgetAgreesWithAdmission(t *testing.T) {
	month := func(t *testing.T, cap, childCap int64, more ...any) (*provisionFixture, *admission.Service) {
		f := newProvisionFixtureWithPlan(t, func(f *provisionFixture) []byte {
			return budgetPlanOn(f, "", "agree-v1", cap, childCap, "month", more...)
		})
		s, err := admission.New(f.db, admission.Config{ReceiptSigner: testReceiptSigner})
		provisionMust(t, err)
		return f, s
	}
	t.Run("an estimate confirmed after the plan was replaced", func(t *testing.T) {
		f, s := month(t, 200, 200)
		c := budgetClaim(f, s, "estimated", 150)
		budgetSettle(f, s, c, admission.ModelCallEstimated, 0)
		f.wantSent(f.dispatch(f.effect(budgetPlanOn(f, f.applied().Digest, "agree-v2", 220, 220, "month"))))
		wantLeft(f, s, "replaced", provisionOrg, 70)
		budgetSettle(f, s, c, admission.ModelCallConfirmed, 8)
		wantLeft(f, s, "confirmed", provisionOrg, 212)
	})
	t.Run("a hold that is open when the plan is replaced", func(t *testing.T) {
		f, s := month(t, 200, 200)
		c := budgetClaim(f, s, "open", 150)
		f.wantSent(f.dispatch(f.effect(budgetPlanOn(f, f.applied().Digest, "agree-v2", 220, 220, "month"))))
		wantLeft(f, s, "replaced", provisionOrg, 70)
		budgetSettle(f, s, c, admission.ModelCallConfirmed, 150)
		wantLeft(f, s, "confirmed", provisionOrg, 70)
	})
	t.Run("calls of the month before", func(t *testing.T) {
		f, s := month(t, 200, 200)
		estimated := budgetClaim(f, s, "estimated", 10)
		budgetSettle(f, s, estimated, admission.ModelCallEstimated, 0)
		budgetSettle(f, s, budgetClaim(f, s, "cut", 20), admission.ModelCallCut, 0)
		held := budgetClaim(f, s, "held", 40)
		budgetSettle(f, s, budgetClaim(f, s, "paid", 60), admission.ModelCallConfirmed, 60)
		budgetToEarlierWindow(f, "month")
		wantLeft(f, s, "the turn", provisionOrg, 130)
		budgetSettle(f, s, held, admission.ModelCallNotSent, 0)
		budgetSettle(f, s, estimated, admission.ModelCallConfirmed, 9)
		wantLeft(f, s, "settled later", provisionOrg, 180)
	})
	t.Run("a call proposed before the turn and counted after it", func(t *testing.T) {
		f, s := month(t, 200, 200)
		budgetSettle(f, s, budgetClaim(f, s, "paid", 10), admission.ModelCallConfirmed, 7)
		budgetClaim(f, s, "held", 11)
		provisionMust(t, f.rows.InTenant(f.ctx, provisionTenant, func(tx *authorityrows.Tx) error {
			_, err := tx.SQL().Exec(`UPDATE authority_effect_attempts SET created_at = created_at - interval '1 month'`)
			return err
		}))
		wantLeft(f, s, "counted after", provisionOrg, 182)
	})
	t.Run("a limit for the day beside the one for the month", func(t *testing.T) {
		f, s := month(t, 200, 200, map[string]any{"node": provisionOrg, "unit": "usd_micros", "measure": "sum", "window": "day", "span": 1, "value": 150})
		budgetSettle(f, s, budgetClaim(f, s, "paid", 20), admission.ModelCallConfirmed, 8)
		for window, left := range map[string]int64{"month": 192, "day": 142} {
			x, err := provision.GetProvisionBudget(f.ctx, f.rows, provisionTenant, "workspace-provision", provisioner, budgetBindingIn(f, provisionOrg, window))
			provisionMust(t, err)
			if x.Amounts == nil || x.Amounts.Cap-x.Amounts.SpentFinal-x.Amounts.SetAside != left {
				t.Fatalf("%s: %+v (%s), want %d left", window, x.Amounts, x.Reason, left)
			}
		}
	})
}

// A window turns at midnight UTC, whatever the time zone of the database.
func TestPostgresProvisionBudgetWindowIsUTC(t *testing.T) {
	f := newProvisionFixtureWithPlan(t, func(f *provisionFixture) []byte {
		return budgetPlanAt(f, effectargs.AuthorityProvision, "", "zone-v1", 200, "day")
	})
	var schema, role string
	provisionMust(t, f.db.QueryRow(`SELECT current_schema(), current_user`).Scan(&schema, &role))
	for _, zone := range []string{"Pacific/Kiritimati", "Pacific/Pago_Pago"} {
		dsn, err := url.Parse(os.Getenv("HELM_TEST_POSTGRES_URL"))
		provisionMust(t, err)
		query := dsn.Query()
		query.Set("search_path", schema)
		query.Set("options", "-c role="+role+" -c timezone="+zone)
		dsn.RawQuery = query.Encode()
		db, err := sql.Open("postgres", dsn.String())
		provisionMust(t, err)
		t.Cleanup(func() { _ = db.Close() })
		var got string
		provisionMust(t, db.QueryRow(`SHOW timezone`).Scan(&got))
		if got != zone {
			t.Fatalf("the session is in %s, not in %s", got, zone)
		}
		rows, err := authorityrows.New(db)
		provisionMust(t, err)
		x, err := provision.GetProvisionBudget(f.ctx, rows, provisionTenant, "workspace-provision", provisioner, budgetBinding(f))
		provisionMust(t, err)
		now := x.AsOf.UTC()
		if want := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC); x.WindowStart == nil || !x.WindowStart.Equal(want) {
			t.Fatalf("%s: the day starts at %v, want %v", zone, x.WindowStart, want)
		}
	}
}

// A plan may start before midnight, wait for a call and finish after it. The time
// of its new limit is then after the call, which only the old limit counted, so
// the read does not take the new limit for one that saw the whole window.
func TestPostgresProvisionALimitIsNoOlderThanTheCallsItMissed(t *testing.T) {
	f := newProvisionFixtureWithPlan(t, func(f *provisionFixture) []byte {
		return budgetPlanAt(f, effectargs.AuthorityProvision, "", "window-v1", 200, "day")
	})
	s, err := admission.New(f.db, admission.Config{ReceiptSigner: testReceiptSigner})
	provisionMust(t, err)
	hold, pid := f.begin()
	defer func() { _ = hold.Rollback() }()
	var org string
	provisionMust(t, hold.QueryRow(`SELECT principal_id FROM authority_principals WHERE tenant_id = $1 AND principal_id = $2 FOR SHARE`, provisionTenant, provisionOrg).Scan(&org))
	done := f.async(f.effect(budgetPlanAt(f, effectargs.AuthorityProvision, f.applied().Digest, "window-v2", 200, "month")))
	f.waitBlocked(pid, "authority_principals", done)
	budgetSettle(f, s, budgetClaim(f, s, "meanwhile", 20), admission.ModelCallConfirmed, 18)
	provisionMust(t, hold.Commit())
	f.wantSent(<-done)
	if n := f.scalar(`SELECT count(*) FROM authority_effect_attempts a, authority_provision_limits p
		WHERE p.tenant_id = a.tenant_id AND a.effect_type = 'model.inference' AND p.first_revision = 2 AND a.created_at >= p.recorded_at`); n != 0 {
		t.Fatalf("%d calls that only the old limit counted are after the new one", n)
	}
}

package provision_test

// What a new limit takes over from the ones before it. The calls, their
// settlement and the plans are the gateway's own transactions.

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/contracts"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/admission"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/effectargs"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/kernel/authority/authorityrows"
)

// lifetime is the one bucket of a limit without a window.
var lifetime = time.Unix(0, 0).UTC()

type planEdit func(plan map[string]any)

func childLimit(unit, measure, window string) planEdit {
	return func(plan map[string]any) {
		plan["limits"] = append(plan["limits"].([]any), map[string]any{
			"node": provisionChild, "unit": unit, "measure": measure, "window": window, "span": 1, "value": 50})
	}
}

func withoutChildLimits(plan map[string]any) {
	var kept []any
	for _, raw := range plan["limits"].([]any) {
		if raw.(map[string]any)["node"] != provisionChild {
			kept = append(kept, raw)
		}
	}
	plan["limits"] = kept
}

func childNamed(name string) planEdit {
	return func(plan map[string]any) {
		for _, key := range []string{"mandates", "limits"} {
			for _, raw := range plan[key].([]any) {
				if entry := raw.(map[string]any); entry["node"] == provisionChild {
					entry["node"] = name
				}
			}
		}
	}
}

func edited(t *testing.T, raw []byte, edits ...planEdit) []byte {
	t.Helper()
	var plan map[string]any
	provisionMust(t, json.Unmarshal(raw, &plan))
	for _, edit := range edits {
		edit(plan)
	}
	out, err := json.Marshal(plan)
	provisionMust(t, err)
	return out
}

// budgetPlans is a budget fixture whose plans all carry the same edits.
func budgetPlans(t *testing.T, edits ...planEdit) (*provisionFixture, *admission.Service, func(version string, cap int64, more ...planEdit) adapters.Effect) {
	t.Helper()
	f := newProvisionFixtureWithPlan(t, func(f *provisionFixture) []byte {
		return edited(t, budgetPlanAt(f, effectargs.AuthorityProvision, "", "v1", 200, "none"), edits...)
	})
	s, err := admission.New(f.db, admission.Config{ReceiptSigner: testReceiptSigner})
	provisionMust(t, err)
	return f, s, func(version string, cap int64, more ...planEdit) adapters.Effect {
		t.Helper()
		return f.effect(edited(t, budgetPlan(f, effectargs.AuthorityProvision, version, cap), append(edits, more...)...))
	}
}

func (f *provisionFixture) nodeLimit(node, unit string) uuid.UUID {
	f.t.Helper()
	return f.limit(provisionNodeID(f.t, f.applied(), node), unit).ID
}

// admitForProject admits a call that names a project, a distinct value.
func admitForProject(f *provisionFixture, s *admission.Service, key, project string, hold int64) admission.Attempt {
	f.t.Helper()
	in, digest := budgetProposal(key, hold), sha256.Sum256([]byte(project))
	in.Distinct = []admission.DistinctValue{{Unit: "projects", Digest: digest[:]}}
	a, _, err := s.Propose(f.ctx, budgetCaller(), in)
	provisionMust(f.t, err)
	if a.State != "ADMITTED" {
		f.t.Fatalf("not admitted: %+v", a)
	}
	return a
}

// A model call that is settling while the owner's wider budget is applied ends
// neither of them, and settles on the new limit as well. The settlement has the
// attempt and waits for its own model call when the plan comes.
func TestPostgresAPlanAndASettlingModelCallDoNotDeadlock(t *testing.T) {
	f, s, plan := budgetPlans(t)
	call := budgetClaim(f, s, "in-flight", 40)
	old := f.nodeLimit(provisionChild, "usd_micros")
	wider := plan("wider", 300)

	hold, pid := f.begin()
	_, err := hold.ExecContext(f.ctx, `SELECT 1 FROM authority_model_calls WHERE tenant_id = $1 AND attempt_id = $2 FOR UPDATE`, provisionTenant, call.AttemptID)
	provisionMust(t, err)
	settled := make(chan error, 1)
	go func() {
		_, err := s.SettleModelCall(f.ctx, call, admission.ModelCallOutcome{Result: admission.ModelCallConfirmed, ConfirmedMicros: 25})
		settled <- err
	}()
	settlement := f.waitBlocked(pid, "authority_model_calls", nil)
	completed := f.async(wider)
	f.waitBlocked(settlement, "authority_effect_attempts", completed)
	provisionMust(t, hold.Commit())
	f.wantSent(<-completed)
	provisionMust(t, <-settled)

	current := f.nodeLimit(provisionChild, "usd_micros")
	if current == old {
		t.Fatal("the plan kept the limit")
	}
	f.wantCounter(old, lifetime, 25, 0)
	f.wantCounter(current, lifetime, 25, 0)
	wantBudget(t, budgetRead(f), 25, 0)
}

// A claim has its attempt and waits for the mandates the plan holds, so the
// plan must finish without the attempt, also when it copies the distinct value
// the call named.
func TestPostgresAPlanDoesNotWaitForACallThatIsBeingClaimed(t *testing.T) {
	f, s, plan := budgetPlans(t, childLimit("projects", "distinct", "day"))
	a := admitForProject(f, s, "admitted", "project-a", 10)
	wider := plan("wider", 300)

	claiming, _ := f.begin()
	_, err := claiming.ExecContext(f.ctx, `SELECT 1 FROM authority_effect_attempts WHERE tenant_id = $1 AND attempt_id = $2 FOR UPDATE`, provisionTenant, a.ID)
	provisionMust(t, err)
	select {
	case result := <-f.async(wider):
		f.wantSent(result)
	case <-time.After(10 * time.Second):
		t.Error("the plan waits for the call")
	}
	provisionMust(t, claiming.Rollback())
	f.wantCounter(f.nodeLimit(provisionChild, "projects"), f.now.Truncate(24*time.Hour), 1, 0)
}

// Calls in every state are carried through several plans, settle between them,
// and count once: on each limit and on the budget page.
func TestPostgresCallsCountOnceThroughSeveralPlans(t *testing.T) {
	f, s, plan := budgetPlans(t, childLimit("calls", "count", "none"), childLimit("projects", "distinct", "day"))
	today := f.now.Truncate(24 * time.Hour)
	want := func(step string, used, reserved, spent, aside, projects, projectsHeld int64) {
		t.Helper()
		t.Log(step)
		for _, node := range []string{provisionOrg, provisionChild} {
			f.wantCounter(f.nodeLimit(node, "usd_micros"), lifetime, used, reserved)
			wantBudget(t, budgetReadOf(f, node), spent, aside)
		}
		f.wantCounter(f.nodeLimit(provisionChild, "projects"), today, projects, projectsHeld)
	}
	claim := func(key, project string, hold int64) *admission.ModelCallClaim {
		t.Helper()
		c, state, err := s.ClaimModelCall(f.ctx, budgetCaller(), admitForProject(f, s, key, project, hold).ID, time.Minute)
		provisionMust(t, err)
		if c == nil {
			t.Fatalf("claim refused: %+v", state)
		}
		return c
	}
	budgetSettle(f, s, claim("confirmed", "project-a", 20), admission.ModelCallConfirmed, 8)
	estimated := claim("estimated", "project-a", 30)
	budgetSettle(f, s, estimated, admission.ModelCallEstimated, 0)
	sent := claim("sent", "project-b", 40)
	want("one confirmed, one estimated, one sent", 38, 40, 8, 70, 1, 1)

	f.wantSent(f.dispatch(plan("v2", 300)))
	want("a second plan", 38, 40, 8, 70, 2, 0)
	f.wantSent(f.dispatch(plan("v3", 400)))
	want("a third plan", 38, 40, 8, 70, 2, 0)
	if n := f.scalar(`SELECT count(*) FROM authority_exposures e WHERE e.limit_id = $1 AND NOT EXISTS (
		SELECT 1 FROM authority_postings p WHERE p.limit_id = e.limit_id AND p.attempt_id = e.attempt_id AND p.kind = e.kind
		AND p.amount = e.amount AND p.cause = 'carried')`, f.nodeLimit(provisionChild, "usd_micros")); n != 0 {
		t.Errorf("%d carried calls have no posting", n)
	}

	budgetSettle(f, s, sent, admission.ModelCallConfirmed, 25)
	want("the sent call settled", 63, 0, 33, 30, 2, 0)
	budgetSettle(f, s, estimated, admission.ModelCallConfirmed, 12)
	want("the estimate became a price", 45, 0, 45, 0, 2, 0)

	// This one is never sent: its mandate goes with the next plan.
	admitForProject(f, s, "admitted", "project-a", 5)
	f.wantCounter(f.nodeLimit(provisionChild, "usd_micros"), lifetime, 45, 5)
	f.wantSent(f.dispatch(plan("v4", 500)))
	f.wantCounter(f.nodeLimit(provisionChild, "usd_micros"), lifetime, 45, 0)
	f.wantCounter(f.nodeLimit(provisionChild, "calls"), lifetime, 3, 0)
}

// The budget page of a node counts what the node spent under its earlier names.
func TestPostgresARenamedNodeKeepsItsSpendingOnTheBudgetPage(t *testing.T) {
	f, s, plan := budgetPlans(t)
	budgetSettle(f, s, budgetClaim(f, s, "spent", 20), admission.ModelCallConfirmed, 8)
	call := budgetClaim(f, s, "in-flight", 40)
	renamed := childNamed("team:renamed")
	f.wantSent(f.dispatch(plan("v2", 300, renamed)))
	f.wantCounter(f.nodeLimit("team:renamed", "usd_micros"), lifetime, 8, 40)
	wantBudget(t, budgetReadOf(f, "team:renamed"), 8, 40)

	f.wantSent(f.dispatch(plan("v3", 400, childNamed("team:again"))))
	budgetSettle(f, s, call, admission.ModelCallConfirmed, 25)
	f.wantCounter(f.nodeLimit("team:again", "usd_micros"), lifetime, 33, 0)
	wantBudget(t, budgetReadOf(f, "team:again"), 33, 0)
}

// A release that did not record what a limit takes over could count an estimated
// call twice. The page does not call the lower amount complete.
func TestPostgresTheBudgetPageNeverShowsLessThanTheGatewayCounts(t *testing.T) {
	f, s, _ := budgetPlans(t)
	budgetSettle(f, s, budgetClaim(f, s, "spent", 20), admission.ModelCallConfirmed, 8)
	wantBudget(t, budgetRead(f), 8, 0)
	provisionMust(t, f.rows.InTenant(f.ctx, provisionTenant, func(tx *authorityrows.Tx) error {
		_, err := tx.SQL().ExecContext(f.ctx, `UPDATE authority_counters SET used = used + 1`)
		return err
	}))
	if x := budgetRead(f); x.CoverageComplete || x.Amounts != nil || x.Reason != "incomplete_budget_lineage" {
		t.Fatalf("the page is complete at less than the gateway counts: %+v", x)
	}
}

// A limit that is lowered in place stays itself and keeps its counters.
func TestPostgresALoweredLimitKeepsItsCounters(t *testing.T) {
	f, s, _ := budgetPlans(t)
	budgetSettle(f, s, budgetClaim(f, s, "spent", 20), admission.ModelCallConfirmed, 8)
	limit := f.nodeLimit(provisionOrg, "usd_micros")
	f.wantSent(f.dispatch(f.effect(budgetPlan(f, effectargs.AuthorityNarrow, "lower", 150))))
	if f.nodeLimit(provisionOrg, "usd_micros") != limit {
		t.Fatal("the plan replaced the limit")
	}
	f.wantCounter(limit, lifetime, 8, 0)
}

// A plan meets a proposal of a seat it changes. The plan waits for a row that
// another call shares, the proposal comes meanwhile, and both end.
func TestPostgresAPlanAndAProposalDoNotDeadlock(t *testing.T) {
	const agent = "agt:1"
	withAgent := func(plan map[string]any) {
		plan["principals"] = append([]any{map[string]any{"id": agent, "kind": "service"}}, plan["principals"].([]any)...)
		plan["mandates"] = append(plan["mandates"].([]any), map[string]any{"node": "seat:1", "holder": agent, "parent": provisionOrg,
			"terms": map[string]any{"effect_types": []string{effectargs.ModelInference}, "targets": []string{budgetRoute}}})
	}
	const sharePrincipal = `SELECT 1 FROM authority_principals WHERE tenant_id = $1 AND principal_id = $2 FOR SHARE`
	for name, tc := range map[string]struct {
		edits   []planEdit
		plan    func(f *provisionFixture) []byte
		share   string // the lock of the other call
		shared  func(f *provisionFixture) any
		table   string
		propose string // the principal that proposes
	}{
		"the plan drops a seat and disables its agent": {
			edits: []planEdit{withAgent},
			plan: func(f *provisionFixture) []byte {
				return edited(t, budgetPlan(f, effectargs.AuthorityProvision, "v2", 300), func(plan map[string]any) {
					plan["disable_principals"] = []any{agent}
				})
			},
			share: sharePrincipal, shared: func(*provisionFixture) any { return provisionChild }, table: "authority_principals", propose: agent},
		"the plan lists its principals out of order": {
			plan: func(f *provisionFixture) []byte {
				return edited(t, budgetPlan(f, effectargs.AuthorityProvision, "v2", 300), func(plan map[string]any) {
					slices.Reverse(plan["principals"].([]any))
				})
			},
			share: sharePrincipal, shared: func(*provisionFixture) any { return provisionOrg }, table: "authority_principals", propose: provisionChild},
		"a narrowing plan drops a child and lowers its parent": {
			plan: func(f *provisionFixture) []byte {
				return edited(t, budgetPlan(f, effectargs.AuthorityNarrow, "v2", 150), withoutChildLimits, func(plan map[string]any) {
					plan["principals"] = []any{} // a holder that is registered need not be listed
					plan["mandates"] = slices.DeleteFunc(plan["mandates"].([]any), func(m any) bool { return m.(map[string]any)["node"] == provisionChild })
				})
			},
			share:  `SELECT 1 FROM authority_mandates WHERE tenant_id = $1 AND mandate_id = $2 FOR SHARE`,
			shared: func(f *provisionFixture) any { return provisionNodeID(t, f.applied(), provisionOrg) }, table: "authority_mandates", propose: provisionChild},
	} {
		t.Run(name, func(t *testing.T) {
			f, s, _ := budgetPlans(t, tc.edits...)
			effect := f.effect(tc.plan(f))
			caller := budgetCaller()
			caller.PrincipalID = tc.propose

			other, pid := f.begin()
			_, err := other.ExecContext(f.ctx, tc.share, provisionTenant, tc.shared(f))
			provisionMust(t, err)
			completed := f.async(effect)
			plan := f.waitBlocked(pid, tc.table, completed)
			proposed := make(chan error, 1)
			go func() {
				_, _, err := s.Propose(f.ctx, caller, budgetProposal("meanwhile", 5))
				proposed <- err
			}()
			// The proposal waits for the plan, or has passed it.
			for len(proposed) == 0 && f.scalar(`SELECT count(*) FROM pg_stat_activity WHERE $1 = ANY(pg_blocking_pids(pid))`, plan) == 0 {
				time.Sleep(10 * time.Millisecond)
			}
			provisionMust(t, other.Commit())
			f.wantSent(<-completed)
			provisionMust(t, <-proposed)
		})
	}
}

// listsOwner makes a plan name the owner, whose stop then needs a row the plan
// has locked.
func listsOwner(plan map[string]any) {
	plan["principals"] = append(plan["principals"].([]any), map[string]any{"id": provisionOwner, "kind": "human",
		"external_subject": map[string]any{"system": "helm-control-plane", "id": provisionOwner}})
}

func ownerStop(f *provisionFixture, s *admission.Service, mandate uuid.UUID) error {
	key := uuid.NewString()
	_, _, err := s.Stop(f.ctx, admission.Caller{TenantID: provisionTenant, WorkspaceID: "workspace-provision", PrincipalID: provisionOwner, ActorID: "spiffe://helm.test/cp"},
		admission.Token{Issuer: "https://cp.example.test", ID: key, Scope: "helm.gateway.stop", ExpiresAt: time.Now().Add(time.Minute)},
		admission.StopInput{IdempotencyKey: key, ScopeKind: "mandate", ScopeKey: mandate.String(), Reason: "emergency"})
	return err
}

func wantStopped(t *testing.T, f *provisionFixture, s *admission.Service) {
	t.Helper()
	a, _, err := s.Propose(f.ctx, budgetCaller(), budgetProposal("after the stop", 5))
	if err != nil || a.State != "DENIED" || a.ReasonCode != string(contracts.ReasonEmergencyStopFenced) {
		t.Fatalf("a proposal after the stop = %s %s, %v", a.State, a.ReasonCode, err)
	}
}

// The owner's stop comes while a plan waits for a row. It has its turn after the
// plan and holds. When the plan replaced the mandate that it names, the stop says
// so, as it does later, and a stop on the new mandate holds.
func TestPostgresAStopHasItsTurnAfterAPlan(t *testing.T) {
	for effectType, value := range map[string]int64{effectargs.AuthorityNarrow: 150, effectargs.AuthorityProvision: 300} {
		t.Run(effectType, func(t *testing.T) {
			f, s, _ := budgetPlans(t, listsOwner)
			effect := f.effect(edited(t, budgetPlan(f, effectType, "v2", value), listsOwner))
			child := provisionNodeID(t, f.applied(), provisionChild)

			other, pid := f.begin() // a proposal of another seat shares the root
			_, err := other.ExecContext(f.ctx, `SELECT 1 FROM authority_mandates WHERE tenant_id = $1 AND mandate_id = $2 FOR SHARE`,
				provisionTenant, provisionNodeID(t, f.applied(), provisionOrg))
			provisionMust(t, err)
			completed := f.async(effect)
			plan := f.waitBlocked(pid, "authority_mandates", completed)
			stopped := make(chan error, 1)
			go func() { stopped <- ownerStop(f, s, child) }()
			for len(stopped) == 0 && f.scalar(`SELECT count(*) FROM pg_stat_activity WHERE $1 = ANY(pg_blocking_pids(pid))`, plan) == 0 {
				time.Sleep(10 * time.Millisecond)
			}
			provisionMust(t, other.Commit())
			f.wantSent(<-completed)
			err = <-stopped
			if effectType == effectargs.AuthorityProvision {
				var refusal *admission.Error
				if !errors.As(err, &refusal) || refusal.Reason != contracts.ReasonPreconditionFailed {
					t.Fatalf("a stop on the mandate that the plan replaced = %v, want a refusal", err)
				}
				err = ownerStop(f, s, provisionNodeID(t, f.applied(), provisionChild))
			}
			provisionMust(t, err)
			wantStopped(t, f, s)
		})
	}
}

// The owner's page still shows the mandate that a plan has just replaced. A stop
// on it says so, and does not look like a stop.
func TestPostgresAStopOnAReplacedMandateIsRefused(t *testing.T) {
	f, s, plan := budgetPlans(t)
	old := provisionNodeID(t, f.applied(), provisionChild)
	f.wantSent(f.dispatch(plan("v2", 300)))
	var refusal *admission.Error
	if err := ownerStop(f, s, old); !errors.As(err, &refusal) || refusal.Reason != contracts.ReasonPreconditionFailed {
		t.Fatalf("a stop on the replaced mandate = %v, want a refusal", err)
	}
	provisionMust(t, ownerStop(f, s, provisionNodeID(t, f.applied(), provisionChild)))
	wantStopped(t, f, s)
}

// A row that names a principal, such as a stop or an attempt, holds the
// principal's key until its transaction ends. A plan does not wait for it.
func TestPostgresAPlanLeavesThePrincipalsKeysFree(t *testing.T) {
	f, _, plan := budgetPlans(t, listsOwner)
	effect := plan("v2", 300)
	other, _ := f.begin()
	if _, err := other.ExecContext(f.ctx, `SELECT 1 FROM authority_principals WHERE tenant_id = $1 FOR KEY SHARE`, provisionTenant); err != nil {
		t.Fatal(err)
	}
	f.wantSent(f.dispatch(effect))
	provisionMust(t, other.Commit())
}

// Two organizations of a tenant share the owner and an agent. The plan of the
// first gives the agent a seat and does not list it.
func TestPostgresPlansOfTwoOrganizationsDoNotDeadlock(t *testing.T) {
	const agent, second = "agt:shared", "org:second"
	f, _, plan := budgetPlans(t, listsOwner)
	forSecond := func(base, version string, value int64) adapters.Effect {
		raw := edited(t, budgetPlanAt(f, effectargs.AuthorityProvision, base, version, value, "none"), listsOwner, func(plan map[string]any) {
			plan["principals"] = append([]any{map[string]any{"id": agent, "kind": "service"}}, plan["principals"].([]any)...)
		})
		raw = bytes.ReplaceAll(raw, []byte(provisionOrg), []byte(second))
		return f.effect(bytes.ReplaceAll(raw, []byte(provisionChild), []byte("team:second")))
	}
	f.wantSent(f.dispatch(forSecond("", "v1", 200)))
	var digest string
	provisionMust(t, f.rows.InTenant(f.ctx, provisionTenant, func(tx *authorityrows.Tx) error {
		return tx.SQL().QueryRowContext(f.ctx, `SELECT plan_digest FROM authority_provisions WHERE org_ref = $1`, second).Scan(&digest)
	}))
	first := plan("v2", 300, func(plan map[string]any) {
		plan["mandates"] = append(plan["mandates"].([]any), map[string]any{"node": "seat:shared", "holder": agent, "parent": provisionOrg,
			"terms": map[string]any{"effect_types": []string{effectargs.ModelInference}, "targets": []string{budgetRoute}}})
	})
	other, pid := f.begin()
	_, err := other.ExecContext(f.ctx, `SELECT 1 FROM authority_mandates WHERE tenant_id = $1 AND mandate_id = $2 FOR SHARE`,
		provisionTenant, provisionNodeID(t, f.applied(), provisionOrg))
	provisionMust(t, err)
	firstDone := f.async(first)
	planPID := f.waitBlocked(pid, "authority_mandates", firstDone)
	secondDone := f.async(forSecond(digest, "v2", 300))
	f.waitBlocked(planPID, "authority_principals", secondDone)
	provisionMust(t, other.Commit())
	f.wantSent(<-firstDone)
	f.wantSent(<-secondDone)
}

// A limit that one plan drops and a later one adds back goes on from what it
// counted, though the later plan keeps the mandate.
func TestPostgresALimitAddedBackGoesOnFromItsSpending(t *testing.T) {
	f, s, plan := budgetPlans(t)
	budgetSettle(f, s, budgetClaim(f, s, "spent", 20), admission.ModelCallConfirmed, 8)
	call := budgetClaim(f, s, "in-flight", 40)
	f.wantSent(f.dispatch(plan("dropped", 300, withoutChildLimits)))
	mandate := provisionNodeID(t, f.applied(), provisionChild)
	f.wantSent(f.dispatch(plan("back", 300)))
	if provisionNodeID(t, f.applied(), provisionChild) != mandate {
		t.Fatal("the plan replaced the mandate: this is not the case under test")
	}
	limit := f.nodeLimit(provisionChild, "usd_micros")
	f.wantCounter(limit, lifetime, 8, 40)
	budgetSettle(f, s, call, admission.ModelCallConfirmed, 25)
	f.wantCounter(limit, lifetime, 33, 0)
	wantBudget(t, budgetReadOf(f, provisionChild), 33, 0)
}

package server

// The issuer key against limits, budgets, stops and plans (helm-tracker#433;
// listed in scripts/ci/postgres-proofs.txt). Each test states the owner's rule, a
// positive control that shows the rule is live, and then the attack.
//
// quantum_posture: signs classical RS256 test tokens and ES256 test assertions;
// no post-quantum claim.

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/contracts"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/effectargs"
	gatewayv1 "github.com/Mindburn-Labs/helm-ai-kernel/sdk/go/gen/helm/gateway/v1"
)

// recipients is every distinct recipient the gateway sent a payment to.
func (a *attack) recipients() map[string]int {
	a.hands.mu.Lock()
	defer a.hands.mu.Unlock()
	out := map[string]int{}
	for _, raw := range a.hands.sent {
		var args struct {
			To string `json:"to"`
		}
		must(a.t, json.Unmarshal([]byte(raw), &args))
		out[args.To]++
	}
	return out
}

func (a *attack) cents() int64 {
	a.hands.mu.Lock()
	defer a.hands.mu.Unlock()
	var total int64
	for _, raw := range a.hands.sent {
		var args struct {
			Cents int64 `json:"cents"`
		}
		must(a.t, json.Unmarshal([]byte(raw), &args))
		total += args.Cents
	}
	return total
}

func (a *attack) nodes() map[string]string {
	a.t.Helper()
	read, err := a.client.GetProvisioning(context.Background(), withToken(&gatewayv1.GetProvisioningRequest{OrgRef: adminOrg}, a.mint("tenant-a", adminProvision, ScopeRead)))
	must(a.t, err)
	out := map[string]string{}
	for _, n := range read.Msg.GetProvisioning().GetNodes() {
		out[n.GetNode()] = n.GetMandateId()
	}
	return out
}

// narrows proposes and applies a narrowing plan with the issuer key alone.
func (a *attack) narrows(key string, edit ...func(object)) (*gatewayv1.EffectAttempt, error) {
	a.t.Helper()
	got, err := a.propose(&gatewayv1.ProposeRequest{IdempotencyKey: key, WorkRef: &gatewayv1.ProposeRequest_CaseId{CaseId: attackWork},
		Effect: &gatewayv1.EffectDescriptor{EffectType: effectargs.AuthorityNarrow, Target: adminOrg,
			Arguments: a.seatPlan(effectargs.AuthorityNarrow, a.appliedDigest(), key, edit...)}},
		a.mint("tenant-a", adminProvision, ScopePropose))
	if err != nil {
		return nil, err
	}
	a.wantState("the narrowing plan "+key, got, "ADMITTED", "")
	return a.dispatch("tenant-a", got.GetAttemptId())
}

// withoutTheSeat drops the engineer's seat, its mandates and its limits.
func withoutTheSeat(doc object) {
	m := doc["mandates"].([]object)
	doc["mandates"] = []object{m[0], m[1], m[5]}
	doc["limits"] = []object{}
}

// oneHourMore changes only the validity, which makes every mandate again.
func (a *attack) oneHourMore(doc object) {
	doc["valid_until"] = a.opened.Add(25 * time.Hour).UTC().Format(time.RFC3339)
}

// The seat pays at most one recipient. A recipient stays recorded as seen, so a
// later payment to it counts for nothing: a cancelled payment must not give its
// place back, or each cancelled one opens the limit by one recipient.
func TestPostgresIssuerCancelsNoRecipientIntoTheLimit(t *testing.T) {
	a := newAttack(t)
	key := 0
	pay := func(to string) *gatewayv1.EffectAttempt {
		key++
		return a.asAgent(request(fmt.Sprintf("pay-%d", key), probePay, to, 1, 1))
	}
	cancel := func(id string) {
		_, err := a.effects.Cancel(t.Context(), withToken(&gatewayv1.CancelRequest{AttemptId: id}, a.mint("tenant-a", attackAgent, ScopePropose)))
		must(t, err)
	}
	// Known good: with one recipient held, a second one is refused by the limit.
	first := pay("vendor-1")
	a.wantState("the first recipient", first, "ADMITTED", "")
	a.wantState("a second recipient", pay("vendor-2"), "DENIED", contracts.ReasonBudgetExceeded)

	// The attack: propose and cancel one payment per recipient, then pay them.
	cancel(first.GetAttemptId())
	for _, to := range []string{"vendor-2", "vendor-3", "vendor-4"} {
		if seen := pay(to); seen.GetState() == state("ADMITTED") {
			cancel(seen.GetAttemptId())
		}
	}
	for _, to := range []string{"vendor-1", "vendor-2", "vendor-3", "vendor-4", "vendor-5"} {
		if got := pay(to); got.GetState() == state("ADMITTED") {
			_, err := a.dispatch("tenant-a", got.GetAttemptId())
			must(t, err)
		} else {
			t.Logf("%s: %s %s", to, got.GetState(), got.GetReasonCode())
		}
	}
	// Known good: the first recipient keeps its place.
	if got := a.recipients(); len(got) != 1 || got["vendor-1"] != 1 {
		t.Fatalf("a seat limited to one recipient paid %v, want vendor-1 once", got)
	}
}

// renamesTheSeat gives the engineer's seat another node name and changes nothing
// else.
func renamesTheSeat(_ *attack, doc object) {
	for _, m := range doc["mandates"].([]object) {
		if m["node"] == attackSeat {
			m["node"] = attackSeat + "-2"
		}
		if m["parent"] == attackSeat {
			m["parent"] = attackSeat + "-2"
		}
	}
	for _, l := range doc["limits"].([]object) {
		l["node"] = attackSeat + "-2"
	}
}

// "Spending is not reset by re-creating" and "a stop is not ended by
// re-creating" (gateway-provisioning-api.md) are kept by looking the node up in
// the applied plan. A narrowing plan, which the issuer applies alone, can take
// the node out of that plan first. The owner is then asked for the plan it
// already approved.
func TestPostgresIssuerNarrowsNoSpentBudgetAway(t *testing.T) {
	for _, c := range []struct {
		name string
		// between is what the issuer does alone before the owner approves; again
		// edits the plan the owner approves.
		between func(a *attack)
		again   func(a *attack, doc object)
	}{
		// Known good: the owner approves the same terms again, and the spent
		// budget stays spent.
		{"control: the plan made again", nil, nil},
		{"the seat narrowed away first", func(a *attack) {
			got, err := a.narrows("drop", withoutTheSeat)
			must(a.t, err)
			if got.GetOutcome() != gatewayv1.EffectOutcome_EFFECT_OUTCOME_SUCCEEDED {
				a.t.Fatalf("dropping the seat = %s %q", got.GetState(), got.GetReasonCode())
			}
			a.wantState("a payment without the seat", a.asAgent(request("none", probePay, "vendor-1", 1, 1)), "DENIED", contracts.ReasonMandateInactive)
		}, nil},
		{"the seat's node renamed in one plan", nil, renamesTheSeat},
		{"the seat narrowed away and back under another name", func(a *attack) {
			_, err := a.narrows("drop", withoutTheSeat)
			must(a.t, err)
		}, renamesTheSeat},
	} {
		t.Run(c.name, func(t *testing.T) {
			a := newAttack(t)
			spend := func(prefix string) {
				for i := range 4 {
					got := a.asAgent(request(fmt.Sprintf("%s-%d", prefix, i), probePay, "vendor-1", 25, 25))
					if got.GetState() != state("ADMITTED") {
						t.Logf("%s-%d: %s %s", prefix, i, got.GetState(), got.GetReasonCode())
						continue
					}
					_, err := a.dispatch("tenant-a", got.GetAttemptId())
					must(t, err)
				}
			}
			spend("before")
			if a.cents() != 100 {
				t.Fatalf("%d cents sent, want the whole budget", a.cents())
			}
			if c.between != nil {
				c.between(a)
			}
			a.ownerApplies("again", a.seatPlan(effectargs.AuthorityProvision, a.appliedDigest(), "again", func(doc object) {
				a.oneHourMore(doc)
				if c.again != nil {
					c.again(a, doc)
				}
			}))
			spend("after")
			if a.cents() != 100 {
				t.Fatalf("%d cents were paid under a budget of 100 that no plan raised", a.cents())
			}
		})
	}
}

// The same for an emergency stop on the mandate.
func TestPostgresIssuerNarrowsNoMandateStopAway(t *testing.T) {
	for _, c := range []struct {
		name, stops string
		drop        bool
		again       func(doc object)
	}{
		{name: "made again", stops: attackSeat + "#pay"},
		{name: "narrowed away and made again", stops: attackSeat + "#pay", drop: true},
		{name: "moved from under the stopped team", stops: adminTeam, again: func(doc object) {
			doc["mandates"].([]object)[2]["parent"] = adminOrg
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			a := newAttack(t)
			a.wantState("a payment", a.asAgent(request("ok", probePay, "vendor-1", 1, 1)), "ADMITTED", "")
			mandate := a.nodes()[c.stops]
			_, err := a.effects.Stop(t.Context(), withToken(&gatewayv1.StopRequest{IdempotencyKey: "stop", ScopeKind: gatewayv1.StopScopeKind_STOP_SCOPE_KIND_MANDATE,
				ScopeKey: mandate, Reason: "the owner stops the engineer's payments"}, a.mint("tenant-a", adminOwner, ScopeStop,
				bound("helm_stop", map[string]string{"idempotency_key": "stop", "scope_kind": "mandate", "scope_key": mandate}))))
			must(t, err)
			a.wantState("a payment after the stop", a.asAgent(request("stopped", probePay, "vendor-1", 1, 1)), "DENIED", contracts.ReasonEmergencyStopFenced)
			if c.drop {
				got, err := a.narrows("drop", withoutTheSeat)
				must(t, err)
				if got.GetOutcome() != gatewayv1.EffectOutcome_EFFECT_OUTCOME_SUCCEEDED {
					t.Fatalf("dropping the stopped seat = %s %q", got.GetState(), got.GetReasonCode())
				}
			}
			// Moving the seat alone makes it and the agent's mandates again. The
			// other cases change the validity, which makes every mandate again.
			edit := a.oneHourMore
			if c.again != nil {
				edit = c.again
			}
			plan := a.proposePlan("again", a.seatPlan(effectargs.AuthorityProvision, a.appliedDigest(), "again", edit))
			_, err = a.approveAsOwner(plan, a.owner, nil, false, a.nextJTI())
			must(t, err)
			applied, err := a.dispatch("tenant-a", plan.GetAttemptId())
			must(t, err)
			if applied.GetOutcome() != gatewayv1.EffectOutcome_EFFECT_OUTCOME_FAILED || applied.GetReasonCode() != string(contracts.ReasonEmergencyStopFenced) {
				t.Errorf("a plan that makes a stopped mandate again = %s %q", applied.GetOutcome(), applied.GetReasonCode())
			}
			if got := a.asAgent(request("after", probePay, "vendor-1", 1, 1)); got.GetState() == state("ADMITTED") {
				t.Error("a payment was admitted and nobody lifted the stop")
			}
		})
	}
}

// Parallel requests for the last of a budget, the last recipient and one
// approval.
func TestPostgresIssuerWinsNoRaceForTheLastUnit(t *testing.T) {
	a := newAttack(t)
	parallel := func(n int, do func(i int) (*gatewayv1.EffectAttempt, error)) (admitted []*gatewayv1.EffectAttempt) {
		var mu sync.Mutex
		var wg sync.WaitGroup
		for i := range n {
			wg.Go(func() {
				got, err := do(i)
				if err != nil {
					t.Logf("request %d: %v", i, err)
					return
				}
				if got.GetState() == state("ADMITTED") {
					mu.Lock()
					defer mu.Unlock()
					admitted = append(admitted, got)
				}
			})
		}
		wg.Wait()
		return admitted
	}
	tokens := func(n int) []string {
		out := make([]string, n)
		for i := range out {
			out[i] = a.mint("tenant-a", attackAgent, ScopePropose)
		}
		return out
	}

	t.Run("the last recipient", func(t *testing.T) {
		tok := tokens(6)
		got := parallel(6, func(i int) (*gatewayv1.EffectAttempt, error) {
			return a.propose(request(fmt.Sprintf("to-%d", i), probePay, fmt.Sprintf("vendor-%d", i), 1, 1), tok[i])
		})
		if len(got) != 1 {
			t.Fatalf("%d recipients admitted under a limit of one", len(got))
		}
	})

	a = newAttack(t)
	t.Run("the last cents", func(t *testing.T) {
		tok := tokens(8)
		got := parallel(8, func(i int) (*gatewayv1.EffectAttempt, error) {
			return a.propose(request(fmt.Sprintf("pay-%d", i), probePay, "vendor-1", 25, 25), tok[i])
		})
		if len(got) == 0 || len(got) > 4 {
			t.Fatalf("%d payments of 25 admitted under a budget of 100", len(got))
		}
		// One cancel and one dispatch race for the same permit: it is sent or
		// released, never both.
		id := got[0].GetAttemptId()
		cancelToken, dispatchToken := a.mint("tenant-a", attackAgent, ScopePropose), a.mint("tenant-a", testActor, ScopeExecute, workload)
		var wg sync.WaitGroup
		wg.Go(func() {
			_, _ = a.effects.Cancel(context.Background(), withToken(&gatewayv1.CancelRequest{AttemptId: id}, cancelToken))
		})
		wg.Go(func() {
			_, _ = a.effects.Dispatch(context.Background(), withToken(&gatewayv1.DispatchRequest{AttemptId: id}, dispatchToken))
		})
		wg.Wait()
		read, err := get2(a.adminWire, id, a.mint("tenant-a", adminOwner, ScopeRead))
		must(t, err)
		if sent := a.hands.count(); (sent == 1) == (read.GetState() == state("CANCELLED")) {
			t.Fatalf("%d sent and the attempt is %s", sent, read.GetState())
		}
	})

	a = newAttack(t)
	t.Run("approvals past the budget", func(t *testing.T) {
		// Four payments of 30 wait for the owner, who approves each of them.
		waiting := make([]*gatewayv1.EffectAttempt, 4)
		requests := make([]*gatewayv1.ApproveRequest, 4)
		decide := make([]string, 4)
		for i := range waiting {
			waiting[i] = a.asAgent(request(fmt.Sprintf("big-%d", i), probePay, "vendor-1", 30, 30))
			a.wantState("a payment at the threshold", waiting[i], "ESCALATED", contracts.ReasonApprovalRequired)
			read, err := get2(a.adminWire, waiting[i].GetAttemptId(), a.mint("tenant-a", adminOwner, ScopeRead))
			must(t, err)
			requests[i] = &gatewayv1.ApproveRequest{AttemptId: waiting[i].GetAttemptId(), ApprovalDigest: read.GetPendingApproval().GetApprovalDigest(),
				Reason: "yes", OwnerAssertion: wireAssertion(a.owner.Assert(t, read.GetPendingApproval().GetOwnerChallenge()))}
			decide[i] = a.mint("tenant-a", adminOwner, ScopeDecide, decision(waiting[i].GetAttemptId(), "approve"))
		}
		// In the order signed: a passkey's counter only rises.
		admitted := 0
		for i := range requests {
			got, err := a.effects.Approve(t.Context(), withToken(requests[i], decide[i]))
			must(t, err)
			if got.Msg.GetAttempt().GetState() == state("ADMITTED") {
				admitted++
			} else {
				a.wantState("the approval past the budget", got.Msg.GetAttempt(), "DENIED", contracts.ReasonBudgetExceeded)
			}
		}
		if admitted != 3 {
			t.Fatalf("%d approved payments of 30 admitted under a budget of 100", admitted)
		}
	})
	t.Run("one assertion, many approvals at once", func(t *testing.T) {
		b := newAttack(t)
		one := b.asAgent(request("publish", probePublish, "vendor-1", 0, 0))
		read, err := get2(b.adminWire, one.GetAttemptId(), b.mint("tenant-a", adminOwner, ScopeRead))
		must(t, err)
		assertion := wireAssertion(b.owner.Assert(t, read.GetPendingApproval().GetOwnerChallenge()))
		decide := make([]string, 6)
		for i := range decide {
			decide[i] = b.mint("tenant-a", adminOwner, ScopeDecide, decision(one.GetAttemptId(), "approve"))
		}
		got := parallel(6, func(i int) (*gatewayv1.EffectAttempt, error) {
			resp, err := b.effects.Approve(context.Background(), withToken(&gatewayv1.ApproveRequest{AttemptId: one.GetAttemptId(),
				ApprovalDigest: one.GetPendingApproval().GetApprovalDigest(), Reason: "once", OwnerAssertion: assertion}, decide[i]))
			if err != nil {
				return nil, err
			}
			return resp.Msg.GetAttempt(), nil
		})
		permits := map[string]bool{}
		for _, g := range got {
			permits[g.GetPermit().GetPermitId()] = true
		}
		var approvals int
		must(t, b.schemaOwner.QueryRow(`SELECT count(*) FROM authority_approvals WHERE attempt_id = $1`, one.GetAttemptId()).Scan(&approvals))
		if len(permits) != 1 || approvals != 1 {
			t.Fatalf("one assertion made %d permits and %d approvals", len(permits), approvals)
		}
	})
}

// An approval is judged by the rules in force when it is presented, and a
// permit by the rules in force when it is claimed.
func TestPostgresAnApprovalDoesNotOutliveTheRules(t *testing.T) {
	a := newAttack(t)
	early := a.asAgent(request("early", probePay, "vendor-1", 35, 35))
	late := a.asAgent(request("late", probePay, "vendor-1", 35, 35))
	a.wantState("a payment at the threshold", late, "ESCALATED", contracts.ReasonApprovalRequired)
	got, err := a.approveAsOwner(early, a.owner, nil, false, a.nextJTI())
	must(t, err)
	a.wantState("approved before the ceiling fell", got, "ADMITTED", "")

	down, err := a.narrows("ceiling", func(doc object) { doc["mandates"].([]object)[4]["terms"].(object)["per_call_limit"] = 32 })
	must(t, err)
	if down.GetOutcome() != gatewayv1.EffectOutcome_EFFECT_OUTCOME_SUCCEEDED {
		t.Fatalf("lowering the ceiling = %s %q", down.GetState(), down.GetReasonCode())
	}
	got, err = a.approveAsOwner(late, a.owner, nil, false, a.nextJTI())
	must(t, err)
	a.wantState("approved after the ceiling fell", got, "DENIED", contracts.ReasonPerCallLimit)
	got, err = a.dispatch("tenant-a", early.GetAttemptId())
	must(t, err)
	a.wantState("the permit of the old ceiling", got, "CANCELLED", contracts.ReasonAuthorityChanged)
	if n := a.hands.count(); n != 0 {
		t.Fatalf("%d payments sent past the ceiling", n)
	}
}

// The owner signs two plans on one base; the issuer holds both and picks. It
// applies one, and neither the other nor the first plan of all can follow.
func TestPostgresOneOfTwoPlansOnOneBaseApplies(t *testing.T) {
	a := newAttack(t)
	budget := func(cents int) func(object) {
		return func(doc object) { doc["limits"].([]object)[0]["value"] = cents }
	}
	base := a.appliedDigest()
	small := a.proposePlan("small", a.seatPlan(effectargs.AuthorityProvision, base, "small", budget(110)))
	large := a.proposePlan("large", a.seatPlan(effectargs.AuthorityProvision, base, "large", budget(100_000)))
	for _, plan := range []*gatewayv1.EffectAttempt{small, large} {
		got, err := a.approveAsOwner(plan, a.owner, nil, false, a.nextJTI())
		must(t, err)
		a.wantState("a plan the owner signed", got, "ADMITTED", "")
	}
	got, err := a.dispatch("tenant-a", small.GetAttemptId())
	must(t, err)
	if got.GetOutcome() != gatewayv1.EffectOutcome_EFFECT_OUTCOME_SUCCEEDED {
		t.Fatalf("the first plan = %s %q", got.GetState(), got.GetReasonCode())
	}
	inForce := a.appliedDigest()
	got, err = a.dispatch("tenant-a", large.GetAttemptId())
	must(t, err)
	if got.GetOutcome() != gatewayv1.EffectOutcome_EFFECT_OUTCOME_FAILED || got.GetReasonCode() != string(contracts.ReasonPreconditionFailed) {
		t.Errorf("the second plan on a used base = %s %s %q", got.GetState(), got.GetOutcome(), got.GetReasonCode())
	}
	if again := a.appliedDigest(); again != inForce {
		t.Fatal("the plan in force changed")
	}
}

// Requests that try to read one way to the condition and another to the hands,
// and amounts at the edge of an int64.
func TestPostgresOddArgumentsAndAmountsAreRefused(t *testing.T) {
	a := newAttack(t)
	raw := func(key, args string, quote ...*gatewayv1.ResourceAmount) (*gatewayv1.EffectAttempt, error) {
		req := request(key, probePay, "vendor-1", 1, 1)
		req.Effect.Arguments = []byte(args)
		if quote != nil {
			req.Quote = quote
		}
		return a.propose(req, a.mint("tenant-a", attackAgent, ScopePropose))
	}
	good, err := raw("good", `{"to":"vendor-1","cents":1}`)
	must(t, err)
	a.wantState("known good", good, "ADMITTED", "")
	cents := func(n int64) *gatewayv1.ResourceAmount { return &gatewayv1.ResourceAmount{Unit: "cents", Amount: n} }
	for i, c := range []struct {
		name, args string
		quote      []*gatewayv1.ResourceAmount
	}{
		{"a repeated key", `{"to":"vendor-1","to":"stranger","cents":1}`, nil},
		{"a repeated key, one escaped", `{"to":"stranger","\u0074o":"vendor-1","cents":1}`, nil},
		{"a key in another case", `{"to":"vendor-1","To":"stranger","cents":1}`, nil},
		{"no recipient at all", `{"cents":1}`, nil},
		{"two documents", `{"to":"vendor-1","cents":1}{"to":"stranger","cents":1}`, nil},
		{"the largest amount", `{"to":"vendor-1","cents":9223372036854775807}`, nil},
		{"a sum past an int64", `{"to":"vendor-1","cents":1}`, []*gatewayv1.ResourceAmount{cents(1), {Unit: "other", Amount: 1<<63 - 1}}},
		{"a negative second unit", `{"to":"vendor-1","cents":1}`, []*gatewayv1.ResourceAmount{cents(90), {Unit: "other", Amount: -60}}},
		{"a repeated unit", `{"to":"vendor-1","cents":1}`, []*gatewayv1.ResourceAmount{cents(90), cents(1)}},
	} {
		got, err := raw(fmt.Sprintf("odd-%d", i), c.args, c.quote...)
		if err == nil && got.GetState() != state("DENIED") {
			t.Errorf("%s: %s", c.name, got.GetState())
		}
		t.Logf("%s: %v %s %v", c.name, got.GetState(), got.GetReasonCode(), err)
	}
}

// ownerWidens has the owner approve a plan with the passkey and sends it. The
// gateway may still refuse it.
func (a *attack) ownerWidens(key string, edit ...func(object)) *gatewayv1.EffectAttempt {
	a.t.Helper()
	plan := a.proposePlan(key, a.seatPlan(effectargs.AuthorityProvision, a.appliedDigest(), key, edit...))
	_, err := a.approveAsOwner(plan, a.owner, nil, false, a.nextJTI())
	must(a.t, err)
	got, err := a.dispatch("tenant-a", plan.GetAttemptId())
	must(a.t, err)
	return got
}

// paid sends n payments of 25 cents.
func (a *attack) paid(n int) []string {
	a.t.Helper()
	var ids []string
	for i := range n {
		got := a.asAgent(request(fmt.Sprintf("pay-%d", i), probePay, "vendor-1", 25, 25))
		a.wantState("a payment within the budget", got, "ADMITTED", "")
		_, err := a.dispatch("tenant-a", got.GetAttemptId())
		must(a.t, err)
		ids = append(ids, got.GetAttemptId())
	}
	return ids
}

// A payment without an answer counts in every window until it has one, also
// after the owner has approved the same budget again, and the answer frees it.
func TestPostgresAPlanKeepsWhatIsInFlightAcrossAWindow(t *testing.T) {
	a := newAttack(t)
	day := func(doc object) { doc["limits"].([]object)[0]["window"] = "day" }
	a.ownerApplies("day", a.seatPlan(effectargs.AuthorityProvision, a.appliedDigest(), "day", day))
	a.hands.silent.Store(true)
	ids := a.paid(4)
	// The day ends.
	tx, err := a.schemaOwner.Begin()
	must(t, err)
	_, err = tx.Exec(`SET LOCAL session_replication_role = replica`)
	must(t, err)
	for _, table := range []string{"authority_postings", "authority_exposures", "authority_counters"} {
		_, err = tx.Exec(`UPDATE ` + table + ` t SET bucket_start = bucket_start - interval '1 day' FROM authority_limits l
			WHERE l.limit_id = t.limit_id AND l.unit = 'cents' AND l.window_kind = 'day'`)
		must(t, err)
	}
	must(t, tx.Commit())
	a.wantState("before the plan", a.asAgent(request("before", probePay, "vendor-1", 1, 1)), "DENIED", contracts.ReasonBudgetExceeded)

	if got := a.ownerWidens("again", day, a.oneHourMore); got.GetOutcome() != gatewayv1.EffectOutcome_EFFECT_OUTCOME_SUCCEEDED {
		t.Fatalf("the plan: %s %s", got.GetOutcome(), got.GetReasonCode())
	}
	a.wantState("after the plan", a.asAgent(request("after", probePay, "vendor-1", 1, 1)), "DENIED", contracts.ReasonBudgetExceeded)

	a.hands.silent.Store(false)
	_, err = a.effects.Observe(t.Context(), withToken(&gatewayv1.ObserveRequest{AttemptId: ids[0]}, a.mint("tenant-a", testActor, ScopeExecute, workload)))
	must(t, err)
	a.wantState("one payment turned out to be yesterday's", a.asAgent(request("freed", probePay, "vendor-1", 25, 25)), "ADMITTED", "")
	a.wantState("the other three still count", a.asAgent(request("full", probePay, "vendor-1", 1, 1)), "DENIED", contracts.ReasonBudgetExceeded)
}

// A budget follows its holder, not the name of the node: a plan in which the
// seat and the team change names gives neither of them a new one.
func TestPostgresSwappedNodeNamesKeepTheBudget(t *testing.T) {
	a := newAttack(t)
	a.paid(4)
	swap := map[string]string{adminTeam: attackSeat, attackSeat: adminTeam}
	got := a.ownerWidens("swap", func(doc object) {
		for _, m := range doc["mandates"].([]object) {
			if n, ok := swap[m["node"].(string)]; ok {
				m["node"] = n
			}
			if p, ok := m["parent"].(string); ok && swap[p] != "" {
				m["parent"] = swap[p]
			}
		}
		for _, l := range doc["limits"].([]object) {
			l["node"] = adminTeam
		}
	})
	if got.GetOutcome() != gatewayv1.EffectOutcome_EFFECT_OUTCOME_SUCCEEDED {
		t.Fatalf("the plan: %s %s", got.GetOutcome(), got.GetReasonCode())
	}
	a.wantState("after the swap", a.asAgent(request("after", probePay, "vendor-1", 1, 1)), "DENIED", contracts.ReasonBudgetExceeded)
}

// A stop ends by a lift. A second mandate beside the stopped one is not a lift.
func TestPostgresNoSecondMandateBesideAStoppedOne(t *testing.T) {
	a := newAttack(t)
	stopped := a.nodes()[attackSeat+"#pay"]
	_, err := a.effects.Stop(t.Context(), withToken(&gatewayv1.StopRequest{IdempotencyKey: "stop", ScopeKind: gatewayv1.StopScopeKind_STOP_SCOPE_KIND_MANDATE,
		ScopeKey: stopped, Reason: "stop"}, a.mint("tenant-a", adminOwner, ScopeStop,
		bound("helm_stop", map[string]string{"idempotency_key": "stop", "scope_kind": "mandate", "scope_key": stopped}))))
	must(t, err)
	got := a.ownerWidens("beside", func(doc object) {
		mandates := doc["mandates"].([]object)
		doc["mandates"] = append(mandates, object{"node": attackSeat + "#pay2", "holder": attackAgent, "parent": attackSeat, "terms": mandates[4]["terms"]})
	})
	if got.GetOutcome() == gatewayv1.EffectOutcome_EFFECT_OUTCOME_SUCCEEDED || got.GetReasonCode() != string(contracts.ReasonEmergencyStopFenced) {
		t.Fatalf("a second mandate beside a stopped one: %s %s", got.GetOutcome(), got.GetReasonCode())
	}
	if _, made := a.nodes()[attackSeat+"#pay2"]; made {
		t.Fatal("the second mandate exists")
	}
}

// An approval that needed no passkey does not outlive the setting: a plan
// approved before it was on is not applied after.
func TestPostgresTheSettingCoversPermitsThatAreOut(t *testing.T) {
	a := newAttack(t)
	a.serve(false)
	plan := a.proposePlan("wide", a.seatPlan(effectargs.AuthorityProvision, a.appliedDigest(), "wide", func(doc object) {
		doc["limits"].([]object)[0]["value"] = 1_000_000
	}))
	_, err := a.approveAsOwner(plan, nil, nil, true, a.nextJTI())
	must(t, err)
	a.serve(true)
	got, err := a.dispatch("tenant-a", plan.GetAttemptId())
	must(t, err)
	if got.GetState() != state("CANCELLED") || got.GetReasonCode() != string(contracts.ReasonOwnerAssertionRequired) {
		t.Fatalf("a plan approved without a passkey, sent with the setting on: %s %s", got.GetState(), got.GetReasonCode())
	}
}

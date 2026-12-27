package server

// Plans that the issuer key makes to get around what the owner approved, and what
// a limit does not bound (helm-tracker#433; listed in
// scripts/ci/postgres-proofs.txt).
//
// quantum_posture: signs classical RS256 test tokens and ES256 test assertions;
// no post-quantum claim.

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/internal/testkit/passkey"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/contracts"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/admission"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/effectargs"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/kernel/authority/authorityrows"
	gatewayv1 "github.com/Mindburn-Labs/helm-ai-kernel/sdk/go/gen/helm/gateway/v1"
)

// newAttackWith is newAttack over the adapter that wrap makes of the hands. No
// plan is applied yet.
func newAttackWith(t *testing.T, wrap func(*hands) adapters.Adapter) *attack {
	t.Helper()
	h := &hands{}
	a := &attack{adminWire: newAdminWireWith(t, true, wrap(h)), hands: h, owner: passkey.New(t, passkey.ES256, ownerRPID), opened: time.Now()}
	_, err := a.genesis("tenant-a", a.owner, nil, serviceSpec(adminProvision), serviceSpec(testActor), ownerSpec(adminOwner, a.owner))
	must(t, err)
	return a
}

// euroHands reads a payment to a recipient called "...-eur" as euro cents.
type euroHands struct{ *hands }

func (h euroHands) Assess(effect adapters.Effect) (adapters.Assessment, error) {
	got, err := h.hands.Assess(effect)
	if err == nil && strings.Contains(string(effect.Arguments), `-eur"`) {
		got.Quote[0].Unit = "eurocents"
	}
	return got, err
}

// What no limit counts, only the owner's own approval can spend. A plan that
// narrows needs no press, so it may add a limit only in a unit that one of the
// owner's limits counts already.
func TestPostgresANarrowingPlanOpensNoUnitTheOwnerDidNotLimit(t *testing.T) {
	a := newAttackWith(t, func(h *hands) adapters.Adapter { return euroHands{h} })
	a.ownerApplies("v1", a.seatPlan(effectargs.AuthorityProvision, "", "v1"))
	limit := func(unit string, value int) func(object) {
		return func(doc object) {
			doc["limits"] = append(doc["limits"].([]object), object{"node": attackSeat, "unit": unit, "measure": "sum", "window": "day", "span": 1, "value": value})
		}
	}
	pay := func(key string) error {
		_, err := a.propose(request(key, probePay, "vendor-eur", 29, 0), a.mint("tenant-a", attackAgent, ScopePropose))
		return err
	}
	wantRPCError(t, "control: euro cents under a limit on cents", pay("before"), connect.CodeFailedPrecondition, contracts.ReasonBudgetError)
	base := a.appliedDigest()
	refused, err := a.narrows("euros", limit("eurocents", 1_000_000_000))
	must(t, err)
	if refused.GetReasonCode() != string(contracts.ReasonDelegationScopeViolation) || a.appliedDigest() != base {
		t.Fatalf("a narrowing plan with a limit on euro cents = %s %q", refused.GetState(), refused.GetReasonCode())
	}
	wantRPCError(t, "euro cents after that plan", pay("after"), connect.CodeFailedPrecondition, contracts.ReasonBudgetError)

	// The operator's limit on the whole tenant permits no spending, so it lets no
	// such plan through either.
	must(t, a.rows.InTenant(t.Context(), "tenant-a", func(tx *authorityrows.Tx) error {
		return tx.SetTenantLimit(t.Context(), authorityrows.LimitSpec{Unit: "eurocents", Measure: "sum", Window: "none", Value: 1_000_000_000, Span: 1})
	}))
	refused, err = a.narrows("tenant-euros", limit("eurocents", 1_000_000_000))
	must(t, err)
	if refused.GetReasonCode() != string(contracts.ReasonDelegationScopeViolation) || a.appliedDigest() != base {
		t.Fatalf("under a tenant limit, a narrowing plan with a limit on euro cents = %s %q", refused.GetState(), refused.GetReasonCode())
	}
	wantRPCError(t, "euro cents under the tenant's limit", pay("tenant"), connect.CodeFailedPrecondition, contracts.ReasonBudgetError)

	// Known good: one more limit in cents only takes away.
	got, err := a.narrows("cents", limit("cents", 50))
	must(t, err)
	if got.GetOutcome() != gatewayv1.EffectOutcome_EFFECT_OUTCOME_SUCCEEDED {
		t.Fatalf("a narrowing plan with one more limit in cents = %s %q", got.GetState(), got.GetReasonCode())
	}
}

// An adapter declares its effect high, so each waits for a press. A plan that
// lists the effect lower does not take the press away.
func TestPostgresAPlanDoesNotLowerTheDeclaredClass(t *testing.T) {
	a := newAttackWith(t, func(h *hands) adapters.Adapter { return h })
	a.ownerApplies("v1", a.seatPlan(effectargs.AuthorityProvision, "", "v1", func(doc object) {
		if e := doc["effect_types"].([]object)[2]; e["effect_type"] != probePublish {
			t.Fatalf("control: the plan's third effect is %v", e["effect_type"])
		}
		doc["effect_types"].([]object)[2]["risk_class"] = "low"
	}))
	a.wantState("an effect declared high and listed low", a.asAgent(request("publish", probePublish, "vendor-1", 0, 0)), "ESCALATED", contracts.ReasonApprovalRequired)
}

// Plans that call themselves narrow: each keeps the terms the owner approved and
// moves something beside them.
func TestPostgresAPlanThatOnlyLooksNarrowerIsNotApplied(t *testing.T) {
	a := newAttack(t)
	base := a.appliedDigest()
	mine := passkey.New(t, passkey.ES256, ownerRPID)
	seat := func(doc object) []object { return doc["mandates"].([]object) }
	for name, edit := range map[string]func(object){
		"a passkey for the owner": func(doc object) {
			doc["principals"] = append(doc["principals"].([]object), withCredential(adminOwner, true, mine))
		},
		"the pay mandate for the peer":  func(doc object) { seat(doc)[4]["holder"] = attackPeer },
		"the pay mandate for a human":   func(doc object) { seat(doc)[4]["holder"] = adminOwner },
		"the pay mandate for a service": func(doc object) { seat(doc)[4]["holder"] = adminProvision },
		"the pay mandate under the org": func(doc object) { seat(doc)[4]["parent"] = adminOrg },
		"two nodes that swap their names": func(doc object) {
			seat(doc)[3]["node"], seat(doc)[4]["node"] = seat(doc)[4]["node"], seat(doc)[3]["node"]
		},
		"the limit on another node": func(doc object) { doc["limits"].([]object)[0]["node"] = attackSeat + "#read" },
		"the limit over a longer span": func(doc object) {
			doc["limits"].([]object)[0]["window"], doc["limits"].([]object)[0]["span"] = "day", 2
		},
		"the limit as a count":          func(doc object) { doc["limits"].([]object)[0]["measure"] = "count" },
		"the limit in another unit":     func(doc object) { doc["limits"].([]object)[0]["unit"] = "Cents" },
		"an earlier start":              func(doc object) { doc["valid_from"] = a.opened.Add(-time.Hour).UTC().Format(time.RFC3339) },
		"an hour more":                  a.oneHourMore,
		"a higher stage":                func(doc object) { doc["stage"] = "certified-live" },
		"an empty condition":            func(doc object) { seat(doc)[4]["terms"].(object)["condition"] = "" },
		"a threshold above the ceiling": func(doc object) { seat(doc)[4]["terms"].(object)["approval_threshold"] = 41 },
		"an effect the seat's team has not": func(doc object) {
			seat(doc)[3]["terms"].(object)["effect_types"] = []string{probeRead, probePublish, probePay}
		},
	} {
		got, err := a.propose(&gatewayv1.ProposeRequest{IdempotencyKey: name, WorkRef: &gatewayv1.ProposeRequest_CaseId{CaseId: attackWork},
			Effect: &gatewayv1.EffectDescriptor{EffectType: effectargs.AuthorityNarrow, Target: adminOrg, Arguments: a.seatPlan(effectargs.AuthorityNarrow, base, "narrow", edit)}},
			a.mint("tenant-a", adminProvision, ScopePropose))
		if err == nil && got.GetState() == state("ADMITTED") {
			got, err = a.dispatch("tenant-a", got.GetAttemptId())
		}
		if a.appliedDigest() != base {
			t.Fatalf("%s: applied without a press", name)
		}
	}
	// Control: a plan that does narrow applies the same way.
	got, err := a.narrows("control", budget(99))
	must(t, err)
	if got.GetOutcome() != gatewayv1.EffectOutcome_EFFECT_OUTCOME_SUCCEEDED || a.appliedDigest() == base {
		t.Fatalf("control: %s %q", got.GetOutcome(), got.GetReasonCode())
	}
}

// A decide token that names an agent, a service, the requester, a unit or nobody
// is no human, whatever assertion comes with it.
func TestPostgresNoTokenMakesAHuman(t *testing.T) {
	a := newAttack(t)
	mine := passkey.New(t, passkey.ES256, ownerRPID)
	wide := a.proposePlan("wide", a.seatPlan(effectargs.AuthorityProvision, a.appliedDigest(), "wide", budget(1_000_000)))
	for _, as := range []string{attackAgent, adminProvision, testActor, adminOrg, "usr_nobody", "Usr_owner", adminOwner + " "} {
		for name, key := range map[string]*passkey.Authenticator{"the issuer's passkey": mine, "the owner's own": a.owner} {
			challenge := admission.OwnerChallengeV1("tenant-a", as, wide.GetAttemptId(), wide.GetPendingApproval().GetApprovalDigest())
			if _, err := a.approves("tenant-a", as, wide, key.Assert(t, challenge)); err == nil {
				t.Errorf("%q approved a wider plan with %s", as, name)
			}
		}
	}
	a.wantEscalated("a false human", wide.GetAttemptId())
	got, err := a.approveAsOwner(wide, a.owner, nil, false, a.nextJTI())
	must(t, err)
	a.wantState("control: the owner", got, "ADMITTED", "")
}

// blindHands is an adapter that reads no amounts, as every adapter of this
// release.
type blindHands struct{ adapters.Adapter }

// yesterday moves what a day limit has counted one day back: the calls were
// admitted before midnight.
func (a *attack) yesterday() {
	a.t.Helper()
	tx, err := a.schemaOwner.Begin()
	must(a.t, err)
	defer func() { _ = tx.Rollback() }()
	_, err = tx.Exec(`SET LOCAL session_replication_role = replica`)
	must(a.t, err)
	for _, table := range []string{"authority_postings", "authority_exposures", "authority_counters"} {
		_, err = tx.Exec(`UPDATE ` + table + ` t SET bucket_start = bucket_start - interval '1 day' FROM authority_limits l
			WHERE l.limit_id = t.limit_id AND l.window_kind = 'day'`)
		must(a.t, err)
	}
	must(a.t, tx.Commit())
}

// Limits of the claim, not defects of a check. CTL-068 and the documents state
// each: when one of these fails, the boundary moved, and they must say so.
func TestPostgresWhatALimitDoesNotBound(t *testing.T) {
	t.Run("a day limit lets out twice its value around the end of the day", func(t *testing.T) {
		a := newAttackWith(t, func(h *hands) adapters.Adapter { return h })
		a.ownerApplies("v1", a.seatPlan(effectargs.AuthorityProvision, "", "v1", func(doc object) {
			doc["limits"] = []object{{"node": attackSeat, "unit": "cents", "measure": "sum", "window": "day", "span": 1, "value": 100}}
		}))
		admit := func(prefix string) (ids []string) {
			for i := range 5 {
				got := a.asAgent(request(fmt.Sprintf("%s-%d", prefix, i), probePay, "vendor-1", 25, 25))
				if i == 4 {
					a.wantState("control: past the limit of the day", got, "DENIED", contracts.ReasonBudgetExceeded)
					continue
				}
				a.wantState("within the limit of the day", got, "ADMITTED", "")
				ids = append(ids, got.GetAttemptId())
			}
			return ids
		}
		send := func(ids []string) {
			for _, id := range ids {
				_, err := a.dispatch("tenant-a", id)
				must(t, err)
			}
		}
		held := admit("late")
		a.yesterday() // midnight; nothing has been sent
		// A call that is still open counts in the new day too, one that is done in
		// the day it was admitted.
		a.wantState("before the held calls are sent", a.asAgent(request("early", probePay, "vendor-1", 25, 25)), "DENIED", contracts.ReasonBudgetExceeded)
		send(held)
		send(admit("today"))
		if a.cents() != 200 {
			t.Errorf("%d cents were sent in one day under a limit of 100", a.cents())
		}
	})
	t.Run("a threshold counts the caller's number where the adapter reads none", func(t *testing.T) {
		a := newAttackWith(t, func(h *hands) adapters.Adapter { return blindHands{h} })
		a.ownerApplies("v1", a.seatPlan(effectargs.AuthorityProvision, "", "v1"))
		a.wantState("control: a quote at the threshold", a.asAgent(request("honest", probePay, "vendor-1", 30, 30)), "ESCALATED", contracts.ReasonApprovalRequired)
		a.wantState("a payment of a million cents quoted at 0", a.asAgent(request("quoted-0", probePay, "vendor-1", 1_000_000, 0)), "ADMITTED", "")
	})
	t.Run("a plan that leaves a passkey out does not end it", func(t *testing.T) {
		a := newAttack(t)
		other := passkey.New(t, passkey.ES256, ownerRPID)
		a.ownerApplies("both", a.seatPlan(effectargs.AuthorityProvision, a.appliedDigest(), "both", lists(withCredential(adminOwner, true, other))))
		a.ownerApplies("one", a.seatPlan(effectargs.AuthorityProvision, a.appliedDigest(), "one", lists(withCredential(adminOwner, true, a.owner))))
		publish := a.asAgent(request("publish", probePublish, "vendor-1", 0, 0))
		got, err := a.approves("tenant-a", adminOwner, publish, other.Assert(t, a.challengeOf(publish, adminOwner)))
		must(t, err)
		a.wantState("an act approved with the passkey that the last plan leaves out", got, "ADMITTED", "")
	})
}

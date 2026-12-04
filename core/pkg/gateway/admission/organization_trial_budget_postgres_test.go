package admission

import (
	"context"
	"testing"
	"time"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/contracts"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/effectargs"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/kernel/authority/authorityrows"
)

// The trial grant is an input to Kernel admission. This proof starts with an
// applied organization plan and checks the shared allowance across its seats.
func TestPostgresSiblingSeatsShareOneOrganizationTrialAllowance(t *testing.T) {
	const trial = int64(5_000_000)
	ctx := context.Background()
	f := newPlanFixture(t)
	second := worker
	second.PrincipalID = "agent-b"
	must(t, f.rows.CreatePrincipal(ctx, tenantA, second.PrincipalID, authorityrows.PrincipalAgent))

	plan := f.plan(effectargs.AuthorityProvision, "", "org-trial-v1", func(doc map[string]any) {
		terms := map[string]any{"effect_types": []string{effectargs.ModelInference}, "targets": []string{modelRoute}}
		doc["effect_types"] = []any{map[string]any{"effect_type": effectargs.ModelInference, "risk_class": "low"}}
		doc["principals"] = []any{
			map[string]any{"id": planOrg, "kind": "service"},
			map[string]any{"id": worker.PrincipalID, "kind": "agent", "ensure_only": true},
			map[string]any{"id": second.PrincipalID, "kind": "agent", "ensure_only": true},
		}
		doc["mandates"] = []any{
			map[string]any{"node": planOrg, "holder": planOrg, "parent": nil, "terms": terms},
			map[string]any{"node": "seat:trial-a", "holder": worker.PrincipalID, "parent": planOrg, "terms": terms},
			map[string]any{"node": "seat:trial-b", "holder": second.PrincipalID, "parent": planOrg, "terms": terms},
		}
		// Both seats have enough independent headroom for either denied call.
		// Only their common organization limit can produce the expected denials.
		var limits []any
		for _, node := range []string{planOrg, "seat:trial-a", "seat:trial-b"} {
			limits = append(limits, map[string]any{"node": node, "unit": UnitUSDMicros, "measure": "sum", "window": "none", "span": 1, "value": trial})
		}
		doc["limits"] = limits
	})
	f.applyBase(tenantA, plan)
	var rootLimit string
	applied := f.provisioning(tenantA)
	for i, node := range applied.Nodes {
		if node.Node != planOrg {
			continue
		}
		for _, limit := range applied.Status[i].Limits {
			spec := limit.Spec
			if spec.Unit == UnitUSDMicros && spec.Measure == "sum" && spec.Window == "none" && spec.Value == trial {
				rootLimit = limit.ID.String()
			}
		}
	}
	if rootLimit == "" {
		t.Fatal("the applied organization root has no lifetime trial limit")
	}
	checkRoot := func(used, held int64) {
		t.Helper()
		gotUsed, gotHeld := f.counter(rootLimit)
		if gotUsed != used || gotHeld != held {
			t.Fatalf("organization trial used=%d held=%d, want %d and %d", gotUsed, gotHeld, used, held)
		}
		f.ledgerBalances()
	}
	propose := func(caller Caller, key string, amount int64) Attempt {
		t.Helper()
		a, _, err := f.svc.Propose(ctx, caller, modelProposal(key, modelRoute, amount))
		must(t, err)
		return a
	}
	settle := func(caller Caller, a Attempt, cost int64) {
		t.Helper()
		wantState(t, "trial request", a, "ADMITTED", "")
		claim, _, err := f.svc.ClaimModelCall(ctx, caller, a.ID, time.Minute)
		must(t, err)
		if claim == nil {
			t.Fatal("admitted trial request could not be claimed")
		}
		result, err := f.svc.SettleModelCall(ctx, claim, ModelCallOutcome{Result: ModelCallConfirmed, ConfirmedMicros: cost})
		must(t, err)
		wantOutcome(t, "trial settlement", result, "SETTLED", "SUCCEEDED", "")
	}

	checkRoot(0, 0)
	first := propose(worker, "trial-a-held", 4_000_000)
	wantState(t, "first seat reserves", first, "ADMITTED", "")
	checkRoot(0, 4_000_000)
	denied := propose(second, "trial-b-while-held", 1_000_001)
	wantState(t, "second seat cannot exceed the held remainder", denied, "DENIED", contracts.ReasonBudgetExceeded)
	if len(denied.Exposures) != 0 {
		t.Fatal("denied sibling call wrote an exposure")
	}
	checkRoot(0, 4_000_000)

	settle(worker, first, 3_000_000)
	checkRoot(3_000_000, 0)
	fitting := propose(second, "trial-b-fits-after-settlement", 2_000_000)
	wantState(t, "sibling reserves the released remainder", fitting, "ADMITTED", "")
	checkRoot(3_000_000, 2_000_000)
	settle(second, fitting, 2_000_000)
	checkRoot(trial, 0)
	denied = propose(worker, "trial-a-after-exhaustion", 1)
	wantState(t, "first seat cannot exceed the settled allowance", denied, "DENIED", contracts.ReasonBudgetExceeded)
	if len(denied.Exposures) != 0 {
		t.Fatal("exhausted organization admitted an exposure")
	}
	checkRoot(trial, 0)
}

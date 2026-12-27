package admission

import (
	"context"
	"reflect"
	"testing"

	"github.com/google/uuid"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/contracts"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/kernel/authority/authorityrows"
)

// spends makes a scripted adapter a money hand: every effect spends cents.
func spends(cents int64) func(adapters.Effect) (adapters.Assessment, error) {
	return func(adapters.Effect) (adapters.Assessment, error) {
		return adapters.Assessment{Quote: []adapters.Amount{{Unit: "cents", Amount: cents}}}, nil
	}
}

// seat is a worker episode of agent-a on one work item.
func seat(workItem string) Caller {
	return Caller{TenantID: tenantA, WorkspaceID: workspace, PrincipalID: "agent-a", ActorID: actor,
		Episode: &Episode{EpisodeID: "ep-" + workItem, WorkItemID: workItem, OrganizationVersionID: "ver-1"}}
}

// centsLimit gives agent-a the skeleton mandate, and it and the human's mandate
// a daily limit on cents each.
func (f *fixture) centsLimit(value int64) {
	f.t.Helper()
	for _, id := range []uuid.UUID{f.rootMandate(tenantA, "agent-a", skeletonTerms(f.now)).ID, f.mandate.ID} {
		_, err := f.rows.CreateLimit(f.t.Context(), tenantA,
			authorityrows.LimitSpec{MandateID: &id, Unit: "cents", Measure: "sum", Window: "day", Value: value, Span: 1})
		must(f.t, err)
	}
}

// workNote is a worker's tool call as the worker endpoint proposes it: every
// summed unit of its mandates quoted at zero.
func workNote(text string) ProposeInput {
	return ProposeInput{EffectType: noteType, Target: "ops", Arguments: []byte(`{"text":"` + text + `"}`),
		Quote: []Amount{{Unit: "cents", Amount: 0}}}
}

// TestPostgresAnAmountNoLimitCountsIsRefused: the mandate limits cents and the
// act spends euros. The worker's zero for cents must not carry it past.
func TestPostgresAnAmountNoLimitCountsIsRefused(t *testing.T) {
	f := newFixture(t)
	f.centsLimit(5000)
	euros := int64(3000)
	svc := f.withAdapter(&scripted{assess: func(adapters.Effect) (adapters.Assessment, error) {
		return adapters.Assessment{Quote: []adapters.Amount{{Unit: "eur_minor", Amount: euros}}}, nil
	}})
	_, err := f.ask(svc, "work-1", "refund")
	wantRefusal(t, "euros under a limit on cents", err, CodeFailedPrecondition, contracts.ReasonBudgetError)
	if n := f.count(tenantA, `SELECT count(*) FROM authority_effect_attempts`); n != 0 {
		t.Fatalf("the refusal left %d attempts", n)
	}
	if _, _, err := svc.Propose(t.Context(), human, note("k-rpc")); err == nil {
		t.Fatal("a caller that quotes nothing passed the same act")
	}
	// The operator's ceiling on the tenant is no permission to spend.
	must(t, f.rows.InTenant(t.Context(), tenantA, func(tx *authorityrows.Tx) error {
		return tx.SetTenantLimit(t.Context(), authorityrows.LimitSpec{Unit: "eur_minor", Measure: "sum", Window: "none", Value: 1_000_000, Span: 1})
	}))
	_, err = f.ask(svc, "work-1", "refund")
	wantRefusal(t, "euros that only the tenant's limit counts", err, CodeFailedPrecondition, contracts.ReasonBudgetError)
	euros = 0
	free, err := f.ask(svc, "work-1", "refund")
	must(t, err)
	wantState(t, "an act that spends nothing", free, "ADMITTED", "")
}

func TestPostgresMoneyLimitCountsAWorkersAct(t *testing.T) {
	f := newFixture(t)
	f.centsLimit(5000)
	svc := f.withAdapter(&scripted{assess: spends(3000)})
	refund := func(text string) Attempt {
		t.Helper()
		a, _, err := svc.ProposeWorkEffect(context.Background(), seat("work-1"), workNote(text))
		must(t, err)
		return a
	}

	first := refund("one")
	wantState(t, "30.00 under a limit of 50.00", first, "ADMITTED", "")
	if want := []Amount{{Unit: "cents", Amount: 3000}}; !reflect.DeepEqual(first.Quote, want) {
		t.Fatalf("the attempt quotes %v, want the assessed %v", first.Quote, want)
	}
	wantState(t, "another 30.00", refund("two"), "DENIED", contracts.ReasonBudgetExceeded)
	if again := refund("one"); again.ID != first.ID {
		t.Fatalf("the first act asked again is attempt %s, want %s", again.ID, first.ID)
	}

	// A caller that quotes through the RPC cannot lower the assessed amount.
	in := note("k-rpc")
	in.Quote = []Amount{{Unit: "cents", Amount: 1}}
	got, _, err := svc.Propose(context.Background(), human, in)
	must(t, err)
	if want := []Amount{{Unit: "cents", Amount: 3000}}; !reflect.DeepEqual(got.Quote, want) {
		t.Fatalf("a caller's quote of 1 stored %v, want the assessed %v", got.Quote, want)
	}
}

func TestPostgresAssessRefusalLeavesNoAttempt(t *testing.T) {
	f := newFixture(t)
	svc := f.withAdapter(&scripted{assess: func(adapters.Effect) (adapters.Assessment, error) {
		return adapters.Assessment{}, adapters.Refuse(contracts.ReasonSchemaViolation, "amount must be more than zero")
	}})
	_, _, err := svc.Propose(context.Background(), human, note("k1"))
	wantRefusal(t, "an effect Assess refuses", err, CodeFailedPrecondition, contracts.ReasonSchemaViolation)
	if n := f.count(tenantA, attemptCount); n != 0 {
		t.Fatalf("%d attempts stored", n)
	}
}

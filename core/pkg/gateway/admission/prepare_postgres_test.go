package admission

import (
	"context"
	"reflect"
	"sync"
	"testing"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/contracts"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters"
)

// prepared records what a scripted adapter's Prepare was handed, and answers
// refusal when the test sets one.
type prepared struct {
	mu      sync.Mutex
	refusal error
	effects []adapters.Effect
}

func (p *prepared) prepare(effect adapters.Effect) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.effects = append(p.effects, effect)
	return p.refusal
}

func (p *prepared) answer(refusal error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.refusal = refusal
}

func (p *prepared) calls() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.effects)
}

var refusedByProvider = adapters.Refuse(contracts.ReasonPreconditionFailed, "the payment has nothing left to refund")

const attemptCount = `SELECT count(*) FROM authority_effect_attempts`

func TestPostgresAdapterRefusalLeavesNoAttemptAndNothingToApprove(t *testing.T) {
	f := newFixture(t)
	// One mandate the human's note is admitted under, and one under which the
	// agent's note waits for the owner.
	terms := skeletonTerms(f.now)
	terms.ApprovalRequired = []string{noteType}
	f.rootMandate(tenantA, "agent-a", terms)
	seen := &prepared{refusal: refusedByProvider}
	svc := f.withAdapter(&scripted{prepare: seen.prepare})
	worker := Caller{TenantID: tenantA, WorkspaceID: workspace, PrincipalID: "agent-a",
		Episode: &Episode{EpisodeID: "ep-1", WorkItemID: "work-1", OrganizationVersionID: "ver-1"}}

	for _, tc := range []struct {
		name    string
		propose func() error
		from    string // the requester Prepare is told about
	}{
		{"an effect that would be admitted", func() error {
			_, _, err := svc.Propose(context.Background(), human, note("k-admitted"))
			return err
		}, "human-a"},
		{"a worker's effect that would wait for the owner", func() error {
			_, _, err := svc.ProposeWorkEffect(context.Background(), worker,
				ProposeInput{EffectType: noteType, Target: "ops", Arguments: []byte(`{"text":"hi"}`)})
			return err
		}, "agent-a"},
	} {
		before := seen.calls()
		wantRefusal(t, tc.name, tc.propose(), CodeFailedPrecondition, contracts.ReasonPreconditionFailed)
		if n := f.count(tenantA, attemptCount); n != 0 {
			t.Fatalf("%s: %d attempts stored after the adapter refused", tc.name, n)
		}
		if seen.calls() != before+1 {
			t.Fatalf("%s: Prepare ran %d times, want once", tc.name, seen.calls()-before)
		}
		want := &adapters.Invocation{TenantID: tenantA, WorkspaceID: workspace, RequesterPrincipalID: tc.from}
		if got := seen.effects[before].Invocation; !reflect.DeepEqual(got, want) {
			t.Fatalf("%s: Prepare got invocation %+v, want %+v (no attempt, permit or claim)", tc.name, got, want)
		}
	}

	seen.answer(nil)
	admitted, _, err := svc.Propose(context.Background(), human, note("k-admitted"))
	must(t, err)
	wantState(t, "the same request once the provider allows it", admitted, "ADMITTED", "")
	escalated, _, err := svc.ProposeWorkEffect(context.Background(), worker,
		ProposeInput{EffectType: noteType, Target: "ops", Arguments: []byte(`{"text":"hi"}`)})
	must(t, err)
	wantState(t, "the worker's effect once the provider allows it", escalated, "ESCALATED", contracts.ReasonApprovalRequired)
}

func TestPostgresPrepareRunsOnlyForANewEffectTheMandateAllows(t *testing.T) {
	f := newFixture(t)
	seen := &prepared{}
	svc := f.withAdapter(&scripted{prepare: seen.prepare})

	first, _, err := svc.Propose(context.Background(), human, note("k1"))
	must(t, err)
	wantState(t, "admitted", first, "ADMITTED", "")

	// Asking again for a stored effect returns it, whatever the provider would
	// say now.
	seen.answer(refusedByProvider)
	again, existing, err := svc.Propose(context.Background(), human, note("k1"))
	must(t, err)
	if !existing || again.ID != first.ID {
		t.Fatalf("the same key again: attempt %s existing %t, want %s true", again.ID, existing, first.ID)
	}

	// A worker reads nothing of a provider it holds no mandate for.
	elsewhere := note("k2")
	elsewhere.Target = "elsewhere"
	denied, _, err := svc.Propose(context.Background(), human, elsewhere)
	must(t, err)
	if denied.State != "DENIED" {
		t.Fatalf("outside the mandate: attempt is %s %q, want DENIED", denied.State, denied.ReasonCode)
	}
	if seen.calls() != 1 {
		t.Fatalf("Prepare ran %d times, want once: not for a stored key, not for a denial", seen.calls())
	}
}

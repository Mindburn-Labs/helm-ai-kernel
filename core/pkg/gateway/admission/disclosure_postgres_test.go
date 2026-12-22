package admission

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/contracts"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/effectargs"
)

func TestPostgresDisclosureFencesPriorPermitsAndSurvivesRestart(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	fake := &scripted{}
	source := DisclosureEndpoint{Target: repo}
	rules := []DisclosureRule{{Source: source, AllowedDestinations: []DisclosureEndpoint{source}}}
	generation, err := ActivatePolicy(ctx, f.owner, 1, rules)
	must(t, err)
	config := Config{ReceiptSigner: testReceiptSigner, Adapters: []adapters.Adapter{fake}, Credentials: fakeCredentials{}, DisclosureRules: rules, PolicyGeneration: generation}
	svc, err := New(f.runtime, config)
	must(t, err)
	f.svc = svc
	prior := f.propose(human, note("before"))
	wantState(t, "clean note", prior, "ADMITTED", "")
	read := f.propose(human, proposal("source", effectargs.GitHubRepositoryGet, repo, []byte(`{"schema":"helm.github.repository.get.v1"}`)))
	result, _, err := svc.Dispatch(ctx, workload, read.ID)
	must(t, err)
	wantOutcome(t, "read", result, "OBSERVED", "SUCCEEDED", "")
	if result.LatestObservation == nil || result.LatestObservation.GitHubRepository == nil {
		t.Fatal("expected a retained typed result")
	}
	// A gateway with no configured sources still enforces the stored ceiling.
	config.DisclosureRules = nil
	config.PolicyGeneration, err = ActivatePolicy(ctx, f.owner, generation, nil)
	must(t, err)
	svc, err = New(f.runtime, config)
	must(t, err)
	f.svc = svc
	got, _, err := svc.Dispatch(ctx, workload, prior.ID)
	must(t, err)
	wantState(t, "old permit", got, "CANCELLED", contracts.ReasonInformationFlowDenied)
	if got.Permit == nil || got.Permit.ConsumedAt != nil || got.Permit.VoidReasonCode != string(contracts.ReasonInformationFlowDenied) || fake.dispatched.Load() != 1 {
		t.Fatalf("refused claim: permit %+v, adapter calls %d", got.Permit, fake.dispatched.Load())
	}
	wantState(t, "new proposal", f.propose(human, note("after")), "DENIED", contracts.ReasonInformationFlowDenied)
	approved := f.propose(human, proposal("approved-destination", effectargs.GitHubRepositoryGet, repo, []byte(`{"schema":"helm.github.repository.get.v1"}`)))
	wantState(t, "allowed destination", approved, "ADMITTED", "")
	other := Caller{TenantID: tenantA, WorkspaceID: workspace, PrincipalID: "human-c", ActorID: actor}
	f.rootMandate(tenantA, other.PrincipalID, skeletonTerms(f.now))
	wantState(t, "independent principal sharing the transport", f.propose(other, note("other-clean")), "ADMITTED", "")
	replayed, err := svc.Get(ctx, other, read.ID)
	must(t, err)
	if replayed.LatestObservation.GitHubRepository.DefaultBranch != "main" {
		t.Fatal("missing replay data")
	}
	wantState(t, "retained result reader", f.propose(other, note("other-after-replay")), "DENIED", contracts.ReasonInformationFlowDenied)
}

// Hold a classified claim open before commit while a different connection
// tries to consume an older permit. The waiting writer must read the winner's
// new restriction in a fresh statement, even if the source process then dies.
func TestPostgresDisclosureOrdersConcurrentPermitClaims(t *testing.T) {
	f := newFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	fake := &scripted{}
	source := DisclosureEndpoint{Target: repo}
	rules := []DisclosureRule{{Source: source}}
	generation, err := ActivatePolicy(ctx, f.owner, 1, rules)
	must(t, err)
	svc, err := New(f.runtime, Config{ReceiptSigner: testReceiptSigner, Adapters: []adapters.Adapter{fake}, Credentials: fakeCredentials{}, DisclosureRules: rules, PolicyGeneration: generation})
	must(t, err)
	f.svc = svc
	write := f.propose(human, note("concurrent-write"))
	read := f.propose(human, proposal("concurrent-read", effectargs.GitHubRepositoryGet, repo, []byte(`{"schema":"helm.github.repository.get.v1"}`)))
	claimed := make(chan struct{})
	commit := make(chan struct{})
	committed := make(chan error, 1)
	go func() {
		committed <- svc.inTenant(ctx, tenantA, func(tx *sql.Tx) error {
			a, err := lockAttempt(ctx, tx, workload, read.ID)
			if err != nil {
				return err
			}
			c, err := svc.claim(ctx, tx, a, workload)
			if err != nil {
				return err
			}
			if c == nil {
				return errors.New("source claim was refused")
			}
			close(claimed)
			select {
			case <-commit:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		})
	}()
	select {
	case <-claimed:
	case err := <-committed:
		t.Fatalf("source claim: %v", err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	type result struct {
		attempt Attempt
		err     error
	}
	written := make(chan result, 1)
	go func() {
		attempt, _, err := svc.Dispatch(ctx, workload, write.ID)
		written <- result{attempt, err}
	}()
	for {
		var waiting bool
		err := f.owner.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM pg_stat_activity
			WHERE usename=$1 AND wait_event_type='Lock' AND wait_event='advisory')`, f.role).Scan(&waiting)
		must(t, err)
		if waiting {
			break
		}
		select {
		case got := <-written:
			t.Fatalf("writer passed an uncommitted source claim: %+v, %v", got.attempt, got.err)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-time.After(5 * time.Millisecond):
		}
	}
	close(commit)
	must(t, <-committed)
	got := <-written
	must(t, got.err)
	wantState(t, "ordered prior permit", got.attempt, "CANCELLED", contracts.ReasonInformationFlowDenied)
	if fake.dispatched.Load() != 0 {
		t.Fatal("writer reached the provider")
	}
}

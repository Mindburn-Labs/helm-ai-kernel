package admission

// The stops are read once more right before an act leaves (helm-tracker#300),
// against real PostgreSQL 16 (listed in scripts/ci/postgres-proofs.txt). The
// claim is committed, the adapter is still at work, and a stop answers.

import (
	"context"
	"database/sql"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/contracts"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/effectargs"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/kernel/authority/authorityrows"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/kernel/authority/mandates"
)

// slowCredentials is a custody whose answer takes as long as during says.
type slowCredentials struct{ during func() }

func (c slowCredentials) Token(context.Context, string, adapters.Effect) (string, error) {
	c.during()
	return "token", nil
}

// honest answers as an adapter must: what the token source refuses is not sent,
// for the reason that it gives.
type honest struct {
	*scripted
	ask func(context.Context, adapters.TokenSource) (string, error)
}

func (h honest) Dispatch(ctx context.Context, creds adapters.TokenSource, effect adapters.Effect, _ []byte) adapters.DispatchResult {
	if _, err := h.ask(ctx, creds); err != nil {
		why := adapters.NoCredential(err, "no token")
		return adapters.DispatchResult{Status: adapters.DispatchNotSent, Reason: why.Reason, Detail: why.Detail}
	}
	h.dispatched.Add(1)
	return adapters.DispatchResult{Status: adapters.DispatchSent}
}

func ask(ctx context.Context, creds adapters.TokenSource) (string, error) { return creds.Token(ctx) }

func TestPostgresAStopHoldsBackAClaimedActThatIsNotSentYet(t *testing.T) {
	for _, c := range []struct {
		name string
		stop StopInput // a mandate's key is the fixture's
		sent int32
	}{
		{"the workload its token names", StopInput{ScopeKind: "principal", ScopeKey: "carrier"}, 0},
		{"the tenant", StopInput{ScopeKind: "tenant"}, 0},
		{"the person it is for", StopInput{ScopeKind: "principal", ScopeKey: human.PrincipalID}, 0},
		{"the workload that sends it", StopInput{ScopeKind: "principal", ScopeKey: workload.PrincipalID}, 0},
		{"its mandate", StopInput{ScopeKind: "mandate"}, 0},
		{"its effect type", StopInput{ScopeKind: "effect_type", ScopeKey: effectargs.GitHubPullRequestCreateDraft}, 0},
		{"the workload that carried its approval", StopInput{ScopeKind: "principal", ScopeKey: "approval-carrier"}, 0},
		{"another effect type", StopInput{ScopeKind: "effect_type", ScopeKey: noteType}, 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			ctx := t.Context()
			fake := honest{&scripted{}, ask}
			var svc *Service
			svc, err := New(f.runtime, Config{ReceiptSigner: testReceiptSigner, Adapters: []adapters.Adapter{fake}, Credentials: slowCredentials{func() {
				in := c.stop
				in.IdempotencyKey, in.Reason = "stop-1", "while the credential is fetched"
				if in.ScopeKind == "mandate" {
					in.ScopeKey = f.mandate.ID.String()
				}
				_, _, err := svc.Stop(ctx, operator, stopToken(), in)
				must(t, err)
			}}})
			must(t, err)
			for _, id := range []string{"carrier", "approval-carrier"} {
				must(t, f.rows.CreatePrincipal(ctx, tenantA, id, authorityrows.PrincipalService))
			}
			approver := approverB
			approver.ActorID = "approval-carrier"
			asked := f.escalated("under-way")
			a, _, err := svc.Approve(ctx, approver, decideToken("helm.gateway.decide"), approval(asked, ""))
			must(t, err)
			wantState(t, "the act", a, "ADMITTED", "")
			carried := workload
			carried.ActorID = "carrier"
			got, _, err := svc.Dispatch(ctx, carried, a.ID)
			must(t, err)
			if n := fake.dispatched.Load(); n != c.sent {
				t.Fatalf("%d acts sent after the stop answered, want %d", n, c.sent)
			}
			if c.sent == 1 {
				if got.Outcome != "SUCCEEDED" {
					t.Fatalf("an act that no stop covers = %s %q", got.State, got.Outcome)
				}
				return
			}
			wantState(t, "the act that was held back", got, "OBSERVED", contracts.ReasonEmergencyStopFenced)
			if got.Outcome != "FAILED" {
				t.Fatalf("outcome %q, want FAILED: nothing was sent", got.Outcome)
			}
			f.ledgerBalances()
		})
	}
}

// hearing is a custody that hears of stops by itself, as a hosted gateway does.
type hearing struct {
	slowCredentials
	pressed atomic.Bool
}

func (h *hearing) Sendable(context.Context, string) error {
	if h.pressed.Load() {
		return adapters.Refuse(contracts.ReasonEmergencyStopFenced, "the owner pressed Stop")
	}
	return nil
}

// An act has its credential and waits for its turn in the tenant's queue. What the
// custody hears of meanwhile holds it back.
func TestPostgresAStopHeardWhileAnActWaitsForItsTurnHoldsItBack(t *testing.T) {
	for name, c := range map[string]struct {
		pressed bool
		sent    int32
	}{"the owner pressed Stop": {true, 0}, "nobody did": {false, 1}} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			ctx := t.Context()
			place := make(chan *sql.Tx, 1)
			custody := &hearing{slowCredentials: slowCredentials{func() {
				ahead, err := f.owner.BeginTx(ctx, nil)
				must(t, err)
				must(t, mandates.TakePlace(ctx, ahead, tenantA))
				place <- ahead
			}}}
			fake := honest{&scripted{}, ask}
			svc, err := New(f.runtime, Config{ReceiptSigner: testReceiptSigner, Adapters: []adapters.Adapter{fake}, Credentials: custody})
			must(t, err)
			a, _, err := svc.Propose(ctx, human, note("waits"))
			must(t, err)
			ended := make(chan error, 1)
			go func() {
				_, _, err := svc.Dispatch(ctx, workload, a.ID)
				ended <- err
			}()
			ahead := <-place
			f.waitForLock("pg_advisory_xact_lock_shared(")
			custody.pressed.Store(c.pressed)
			must(t, ahead.Commit())
			must(t, <-ended)
			if n := fake.dispatched.Load(); n != c.sent {
				t.Fatalf("%d acts sent, want %d", n, c.sent)
			}
			if c.pressed {
				got, err := svc.Get(ctx, human, a.ID)
				must(t, err)
				wantState(t, "the act that was held back", got, "OBSERVED", contracts.ReasonEmergencyStopFenced)
			}
		})
	}
}

// What the gateway cannot read it does not take for "no stop".
func TestPostgresAnActWhoseStopsCannotBeReadIsNotSent(t *testing.T) {
	f := newFixture(t)
	fake := honest{&scripted{}, func(ctx context.Context, creds adapters.TokenSource) (string, error) {
		ctx, cancel := context.WithCancel(ctx)
		cancel()
		return creds.Token(ctx)
	}}
	svc := f.withAdapter(fake)
	a := f.propose(human, note("unread"))
	got, _, err := svc.Dispatch(t.Context(), workload, a.ID)
	must(t, err)
	wantState(t, "the act", got, "OBSERVED", contracts.ReasonEmergencyStopUnverified)
	if fake.dispatched.Load() != 0 {
		t.Fatal("it was sent")
	}
}

// The answer of the outside service exists only in the process that asked. A
// database that is away when it comes gets it a moment later, and the act is
// not sent again.
func TestPostgresAnAnswerIsRecordedWhenTheDatabaseIsBack(t *testing.T) {
	f := newFixture(t)
	var back sync.WaitGroup
	t.Cleanup(back.Wait)
	fake := honest{&scripted{}, func(ctx context.Context, creds adapters.TokenSource) (string, error) {
		token, err := creds.Token(ctx)
		_, away := f.owner.Exec(`ALTER TABLE authority_effect_attempts RENAME TO away`)
		must(t, away)
		back.Go(func() {
			time.Sleep(300 * time.Millisecond)
			if _, err := f.owner.Exec(`ALTER TABLE away RENAME TO authority_effect_attempts`); err != nil {
				t.Error(err)
			}
		})
		return token, err
	}}
	svc := f.withAdapter(fake)
	a := f.propose(human, note("answered"))
	got, _, err := svc.Dispatch(t.Context(), workload, a.ID)
	must(t, err)
	if got.Outcome != "SUCCEEDED" || fake.dispatched.Load() != 1 {
		t.Fatalf("the act = %s %q, sent %d times", got.State, got.Outcome, fake.dispatched.Load())
	}
}

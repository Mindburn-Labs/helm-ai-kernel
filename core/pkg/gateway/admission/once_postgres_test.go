package admission

import (
	"context"
	"database/sql"
	"encoding/json"
	"testing"
	"time"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/contracts"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters"
	authorityrows "github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/kernel/authority/mandates"
)

// onceByText is a money hand whose act is named by the note's text.
func onceByText(effect adapters.Effect) (adapters.Assessment, error) {
	var args struct{ Text string }
	err := json.Unmarshal(effect.Arguments, &args)
	return adapters.Assessment{Quote: []adapters.Amount{{Unit: "cents", Amount: 100}}, OnceKey: "refund/" + args.Text}, err
}

// ask proposes a worker's note from one work item.
func (f *fixture) ask(svc *Service, workItem, text string) (Attempt, error) {
	a, _, err := svc.ProposeWorkEffect(context.Background(), seat(workItem), workNote(text))
	return a, err
}

// TestPostgresNobodyTakesTheKeyOfAnothersWork: a key that the gateway makes from
// the work is refused from a caller, or the work could not be asked for.
func TestPostgresNobodyTakesTheKeyOfAnothersWork(t *testing.T) {
	f := newFixture(t)
	f.centsLimit(100_000)
	svc := f.withAdapter(&scripted{assess: onceByText})
	first, err := f.ask(svc, "work-1", "refund")
	must(t, err)
	_, _, err = svc.Propose(t.Context(), worker, note(first.IdempotencyKey+":1"))
	wantRefusal(t, "a work key from a caller", err, CodeInvalidArgument, contracts.ReasonSchemaViolation)
}

func wantHeld(t *testing.T, what string, err error) {
	t.Helper()
	wantRefusal(t, what, err, CodeAlreadyExists, contracts.ReasonIdempotencyConflict)
}

func TestPostgresOneActIsOneAttemptAcrossWorkItems(t *testing.T) {
	f := newFixture(t)
	f.centsLimit(100_000)
	svc := f.withAdapter(&scripted{assess: onceByText})

	// A denied proposal claims nothing.
	outside := workNote("pay-1")
	outside.Target = "elsewhere"
	denied, _, err := svc.ProposeWorkEffect(context.Background(), seat("work-0"), outside)
	must(t, err)
	wantState(t, "outside the mandate", denied, "DENIED", contracts.ReasonEffectOutOfScope)

	first, err := f.ask(svc, "work-1", "pay-1")
	must(t, err)
	wantState(t, "first", first, "ADMITTED", "")
	_, err = f.ask(svc, "work-2", "pay-1")
	wantHeld(t, "the same act from another work item", err)
	byRPC := note("k-other")
	byRPC.Arguments = []byte(`{"text":"pay-1"}`)
	_, _, err = svc.Propose(context.Background(), human, byRPC)
	wantHeld(t, "the same act from another requester", err)
	if n := f.count(tenantA, `SELECT count(*) FROM authority_effect_attempts WHERE state <> 'DENIED'`); n != 1 {
		t.Fatalf("%d attempts of one act", n)
	}
	again, err := f.ask(svc, "work-1", "pay-1")
	must(t, err)
	if again.ID != first.ID {
		t.Fatalf("its own work item got attempt %s, want %s", again.ID, first.ID)
	}

	other, err := f.ask(svc, "work-2", "pay-2")
	must(t, err)
	wantState(t, "another act", other, "ADMITTED", "")
}

func TestPostgresOnceKeyIsReleasedOnlyWhenTheActCertainlyDidNotHappen(t *testing.T) {
	f := newFixture(t)
	f.centsLimit(100_000)
	a := &scripted{assess: onceByText}
	svc := f.withAdapter(a)
	ctx := context.Background()

	sent := func(adapters.Effect) adapters.DispatchResult {
		return adapters.DispatchResult{Status: adapters.DispatchSent}
	}
	answers := func(status adapters.DispatchStatus) func(adapters.Effect) adapters.DispatchResult {
		return func(adapters.Effect) adapters.DispatchResult {
			return adapters.DispatchResult{Status: status, Reason: contracts.ReasonProviderError}
		}
	}
	for _, tc := range []struct {
		name     string
		dispatch func(adapters.Effect) adapters.DispatchResult
		observe  func(adapters.Effect) adapters.ObserveResult
		released bool
	}{
		{"succeeded", sent, succeeded, false},
		{"unknown", answers(adapters.DispatchIndefinite), func(adapters.Effect) adapters.ObserveResult {
			return adapters.ObserveResult{Outcome: adapters.OutcomeUnknown}
		}, false},
		{"contradicted", sent, contradicted, false},
		{"never-sent", answers(adapters.DispatchNotSent), succeeded, true},
	} {
		a.set(tc.dispatch, tc.observe)
		first, err := f.ask(svc, "first-"+tc.name, tc.name)
		must(t, err)
		_, _, err = svc.Dispatch(ctx, workload, first.ID)
		must(t, err)
		second, err := f.ask(svc, "second-"+tc.name, tc.name)
		if !tc.released {
			wantHeld(t, tc.name, err)
			continue
		}
		must(t, err)
		wantState(t, tc.name, second, "ADMITTED", "")
	}

	// Absent after the dispatch fence is as certain as never sent.
	a.set(answers(adapters.DispatchIndefinite), absent)
	first, err := f.ask(svc, "first-absent", "absent")
	must(t, err)
	_, _, err = svc.Dispatch(ctx, workload, first.ID)
	must(t, err)
	_, err = f.ask(svc, "second-absent", "absent")
	wantHeld(t, "unknown until the fence passes", err)
	f.passFence(first.ID)
	gone, _, err := svc.Observe(ctx, workload, first.ID)
	must(t, err)
	wantOutcome(t, "absent", gone, "RECONCILED", "FAILED", contracts.ReasonReadbackMismatch)
	second, err := f.ask(svc, "second-absent", "absent")
	must(t, err)
	wantState(t, "after a certain failure", second, "ADMITTED", "")
}

func TestPostgresRejectedActReleasesItsOnceKey(t *testing.T) {
	f := newFixture(t)
	terms := skeletonTerms(f.now)
	terms.ApprovalRequired = []string{noteType}
	f.rootMandate(tenantA, "agent-a", terms)
	svc := f.withAdapter(&scripted{assess: onceByText})

	first, err := f.ask(svc, "work-1", "pay-1")
	must(t, err)
	wantState(t, "waits for the owner", first, "ESCALATED", contracts.ReasonApprovalRequired)
	_, err = f.ask(svc, "work-2", "pay-1")
	wantHeld(t, "while the owner is being asked", err)
	_, _, err = svc.Reject(context.Background(), approverB, decideToken("helm.gateway.decide"), approval(first, "not this payment"))
	must(t, err)
	second, err := f.ask(svc, "work-2", "pay-1")
	must(t, err)
	wantState(t, "after the rejection", second, "ESCALATED", contracts.ReasonApprovalRequired)
}

func TestPostgresCertainlyFailedWorkIsANewAttempt(t *testing.T) {
	f := newFixture(t)
	f.centsLimit(100_000)
	a := &scripted{assess: onceByText}
	svc := f.withAdapter(a)
	ctx := context.Background()

	answer := func(status adapters.DispatchStatus) func(adapters.Effect) adapters.DispatchResult {
		return func(adapters.Effect) adapters.DispatchResult {
			return adapters.DispatchResult{Status: status, Reason: contracts.ReasonProviderError}
		}
	}
	// drive proposes the work, dispatches it and returns the attempt it was.
	drive := func(dispatch adapters.DispatchStatus, observe func(adapters.Effect) adapters.ObserveResult) Attempt {
		t.Helper()
		a.set(answer(dispatch), observe)
		attempt, err := f.ask(svc, "work-1", "pay-1")
		must(t, err)
		wantState(t, "proposed", attempt, "ADMITTED", "")
		_, _, err = svc.Dispatch(ctx, workload, attempt.ID)
		must(t, err)
		return attempt
	}

	// The provider answered "too fast" twice: each call certainly did nothing.
	first := drive(adapters.DispatchNotSent, succeeded)
	second := drive(adapters.DispatchNotSent, succeeded)
	third := drive(adapters.DispatchSent, succeeded)
	if first.ID == second.ID || second.ID == third.ID {
		t.Fatalf("a failed attempt was returned again: %s %s %s", first.ID, second.ID, third.ID)
	}
	// Done now, so the same work asked again is the attempt that did it.
	again, err := f.ask(svc, "work-1", "pay-1")
	must(t, err)
	if again.ID != third.ID {
		t.Fatalf("done work got attempt %s, want %s", again.ID, third.ID)
	}
	if n := f.count(tenantA, attemptCount); n != 3 {
		t.Fatalf("%d attempts, want 3", n)
	}
}

func TestPostgresContradictedWorkIsNotProposedAgain(t *testing.T) {
	f := newFixture(t)
	f.centsLimit(100_000)
	a := &scripted{assess: onceByText}
	svc := f.withAdapter(a)
	ctx := context.Background()

	// The read-back found an object that is not the effect, which a write of
	// ours may have made: the failure is not certain.
	a.set(func(adapters.Effect) adapters.DispatchResult {
		return adapters.DispatchResult{Status: adapters.DispatchSent}
	}, contradicted)
	first, err := f.ask(svc, "work-1", "pay-1")
	must(t, err)
	_, _, err = svc.Dispatch(ctx, workload, first.ID)
	must(t, err)
	again, err := f.ask(svc, "work-1", "pay-1")
	must(t, err)
	if again.ID != first.ID || again.Outcome != "FAILED" {
		t.Fatalf("got attempt %s %s, want the failed %s", again.ID, again.Outcome, first.ID)
	}
}

// timers records what a service enqueues.
type timers []Job

func (l *timers) EnqueueTx(_ context.Context, _ *sql.Tx, job Job) error {
	*l = append(*l, job)
	return nil
}

// TestPostgresAModelCallThatWasNotSentFreesItsHold: the gateway dies between the
// admission of a model call and its claim. The permit's timer gives the money
// back.
func TestPostgresAModelCallThatWasNotSentFreesItsHold(t *testing.T) {
	f := newFixture(t)
	_, limit := f.modelFixture(10_000)
	var due timers
	svc, err := New(f.runtime, Config{ReceiptSigner: testReceiptSigner, Jobs: &due})
	must(t, err)
	a, _, err := svc.Propose(t.Context(), worker, modelProposal("mi:e1:d1:0", modelRoute, 9_000))
	must(t, err)
	wantState(t, "model call", a, "ADMITTED", "")
	if len(due) != 1 || due[0].Kind != JobExpire || due[0].AttemptID != a.ID || due[0].RunAt.Sub(a.Permit.ExpiresAt).Abs() > time.Second {
		t.Fatalf("enqueued %+v for a permit until %v", due, a.Permit.ExpiresAt)
	}
	f.exec(tenantA, `UPDATE authority_permits SET expires_at = now() - interval '1 second' WHERE attempt_id = $1`, a.ID)
	_, err = svc.Expire(t.Context(), due[0].TenantID, due[0].WorkspaceID, due[0].AttemptID)
	must(t, err)
	if used, reserved := f.counter(limit.ID.String()); used != 0 || reserved != 0 {
		t.Fatalf("used %d, reserved %d after the timer", used, reserved)
	}
}

// TestPostgresAPermitEndsWithItsMandate: nobody can use a permit once a mandate
// above it is over, also when the act has left the gateway by then. The earliest
// end in the chain counts, and the timer with it.
func TestPostgresAPermitEndsWithItsMandate(t *testing.T) {
	f := newFixture(t)
	var due timers
	svc, err := New(f.runtime, Config{ReceiptSigner: testReceiptSigner, Jobs: &due})
	must(t, err)
	must(t, f.rows.CreatePrincipal(t.Context(), tenantA, "agent-b", authorityrows.PrincipalAgent))
	child, err := f.rows.Delegate(t.Context(), tenantA, f.mandate.ID, "human-a", "agent-b", authorityrows.Terms{
		EffectTypes: []string{noteType}, ValidFrom: f.now.Add(-30 * time.Minute), ValidUntil: f.now.Add(4 * time.Minute),
		Targets: []string{"ops"}, Condition: skeletonCondition})
	must(t, err)
	caller := Caller{TenantID: tenantA, WorkspaceID: workspace, PrincipalID: "agent-b", ActorID: actor}
	propose := func(key string) Attempt {
		t.Helper()
		due = nil
		a, _, err := svc.Propose(t.Context(), caller, note(key))
		must(t, err)
		wantState(t, key, a, "ADMITTED", "")
		if len(due) != 1 || due[0].Kind != JobExpire || due[0].RunAt.Sub(a.Permit.ExpiresAt).Abs() > time.Second {
			t.Fatalf("%s: enqueued %+v for a permit until %v", key, due, a.Permit.ExpiresAt)
		}
		return a
	}
	if a := propose("own-end"); a.Permit.ExpiresAt.After(child.Terms.ValidUntil) {
		t.Errorf("the permit lasts until %v, the mandate until %v", a.Permit.ExpiresAt, child.Terms.ValidUntil)
	}
	// The one above it ends earlier still, written around the store.
	root := f.now.Add(2 * time.Minute)
	f.exec(tenantA, `UPDATE authority_mandates SET valid_until = $2 WHERE mandate_id = $1`, f.mandate.ID, root)
	f.exec(tenantA, `UPDATE authority_mandates SET valid_until = $2 WHERE mandate_id = $1`, child.ID, root)
	if a := propose("the-end-above"); a.Permit.ExpiresAt.After(root) {
		t.Errorf("the permit lasts until %v, the mandate above until %v", a.Permit.ExpiresAt, root)
	}
}

// TestPostgresAnUnsentActIsAskedAgain: the gateway did not send an admitted
// act, and nobody decided against it. Its reservation and its once-key are
// free, and the same work gets a new attempt.
func TestPostgresAnUnsentActIsAskedAgain(t *testing.T) {
	f := newFixture(t)
	f.centsLimit(100_000)
	svc := f.withAdapter(&scripted{assess: onceByText})
	ctx := t.Context()
	lapse := func(a Attempt) {
		f.exec(tenantA, `UPDATE authority_permits SET expires_at = now() - interval '1 second' WHERE attempt_id = $1`, a.ID)
	}
	for text, end := range map[string]func(Attempt) error{
		"dispatched after its permit lapsed": func(a Attempt) error {
			lapse(a)
			_, _, err := svc.Dispatch(ctx, workload, a.ID)
			return err
		},
		"never dispatched": func(a Attempt) error {
			if notBefore, err := svc.Expire(ctx, tenantA, workspace, a.ID); err != nil || notBefore.IsZero() {
				t.Errorf("a permit in time: not before %v, %v", notBefore, err)
			}
			lapse(a)
			_, err := svc.Expire(ctx, tenantA, workspace, a.ID)
			return err
		},
		"its account was disconnected": func(a Attempt) error {
			return svc.CancelReaching(ctx, tenantA, workspace, func(target string) bool { return target == a.Target })
		},
	} {
		t.Run(text, func(t *testing.T) {
			first, err := f.ask(svc, "work-1", text)
			must(t, err)
			wantState(t, "first", first, "ADMITTED", "")
			must(t, end(first))
			ended, err := svc.Get(ctx, human, first.ID)
			must(t, err)
			if ended.State != "CANCELLED" {
				t.Fatalf("the unsent act is %s", ended.State)
			}
			if n := f.count(tenantA, `SELECT COALESCE(sum(reserved), 0) FROM authority_counters`); n != 0 {
				t.Fatalf("%d cents are still reserved", n)
			}
			again, err := f.ask(svc, "work-1", text)
			must(t, err)
			wantState(t, "asked again", again, "ADMITTED", "")
			if again.ID == first.ID {
				t.Fatal("the same work got the cancelled attempt back")
			}
			must(t, end(again))
		})
	}

	// A stop ends, and with it the denial it caused.
	until := time.Now().Add(time.Second)
	_, _, err := svc.Stop(ctx, human, stopToken(), StopInput{IdempotencyKey: "short", ScopeKind: "effect_type", ScopeKey: noteType, Reason: "incident", ExpiresAt: &until})
	must(t, err)
	denied, err := f.ask(svc, "work-1", "during a stop")
	must(t, err)
	wantState(t, "during the stop", denied, "DENIED", contracts.ReasonEmergencyStopFenced)
	time.Sleep(time.Until(until) + 100*time.Millisecond)
	after, err := f.ask(svc, "work-1", "during a stop")
	must(t, err)
	wantState(t, "after the stop", after, "ADMITTED", "")

	// Its own requester took it back: the answer stands.
	first, err := f.ask(svc, "work-1", "taken back")
	must(t, err)
	_, _, err = svc.Cancel(ctx, seat("work-1"), Token{Scope: scopePropose}, first.ID)
	must(t, err)
	again, err := f.ask(svc, "work-1", "taken back")
	must(t, err)
	if again.ID != first.ID || again.State != "CANCELLED" {
		t.Fatalf("a cancelled act came back as %s %s", again.ID, again.State)
	}
}

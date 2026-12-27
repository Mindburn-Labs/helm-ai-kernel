package admission

import (
	"database/sql"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/contracts"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/kernel/authority/authorityrows"
)

// declared is the scripted adapter with one declaration of the test's choice.
type declared struct {
	*scripted
	declaration adapters.Declaration
}

func (d declared) Declarations() []adapters.Declaration {
	d.declaration.EffectType = noteType
	d.declaration.Observable = adapters.ObservableYes
	return []adapters.Declaration{d.declaration}
}

func try(episode string) Caller {
	c := seat("work-1")
	c.Episode.EpisodeID = episode
	return c
}

// TestPostgresASecondTryMakesItsOwnReadsAndStatementsAndRepeatsNoAct: two tries
// (episodes) of one work item make the same call, word for word. A read and a
// try's own statement are each try's own, and once within a try. Everything
// else is done once for the work: the second try hears that it was asked for,
// without the attempt, and nothing is dispatched again.
func TestPostgresASecondTryMakesItsOwnReadsAndStatementsAndRepeatsNoAct(t *testing.T) {
	for name, c := range map[string]struct {
		declaration adapters.Declaration
		own         bool
	}{
		"a read": {adapters.Declaration{Idempotent: adapters.IdempotentYes, Reversible: adapters.ReversibleNotApplicable}, true},
		"a try's own statement": {adapters.Declaration{Idempotent: adapters.IdempotentYes, Reversible: adapters.ReversibleNo,
			Internal: true, PerEpisode: true}, true},
		"an internal write": {adapters.Declaration{Idempotent: adapters.IdempotentYes, Reversible: adapters.ReversibleNo, Internal: true}, false},
		"an outside act":    {adapters.Declaration{Idempotent: adapters.IdempotentYes, Reversible: adapters.ReversibleYes}, false},
		"a call that costs": {adapters.Declaration{Idempotent: adapters.IdempotentConditional, Reversible: adapters.ReversibleNotApplicable}, false},
		"no declared kind":  {adapters.Declaration{}, false},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			f.centsLimit(100_000)
			provider := &scripted{}
			svc := f.withAdapter(declared{provider, c.declaration})
			act := func(caller Caller) (Attempt, bool, error) {
				a, existing, err := svc.ProposeWorkEffect(t.Context(), caller, workNote("same words"))
				if err == nil && a.State == "ADMITTED" {
					_, _, err = svc.Dispatch(t.Context(), caller, a.ID)
				}
				return a, existing, err
			}

			first, existing, err := act(try("ep-1"))
			must(t, err)
			if existing {
				t.Fatal("the first try found an attempt before it made one")
			}
			again, existing, err := act(try("ep-1"))
			must(t, err)
			if !existing || again.ID != first.ID || provider.dispatched.Load() != 1 {
				t.Fatalf("the same try repeated its call: existing %v, dispatched %d times", existing, provider.dispatched.Load())
			}

			second, existing, err := act(try("ep-2"))
			if !c.own {
				wantRefusal(t, "an act of the first try", err, CodeNotFound, contracts.ReasonIdempotencyConflict)
				if !strings.Contains(err.Error(), "an earlier try") || strings.Contains(err.Error(), first.ID) || second.ID != "" || provider.dispatched.Load() != 1 {
					t.Fatalf("a second try heard %q, got %q, dispatched %d times", err, second.ID, provider.dispatched.Load())
				}
				return
			}
			must(t, err)
			if existing || second.ID == first.ID || provider.dispatched.Load() != 2 {
				t.Fatalf("the second try did not get its own: existing %v, dispatched %d times", existing, provider.dispatched.Load())
			}
			// The second try's own attempt is not another seat's.
			stranger := try("ep-2")
			stranger.ActorID = "another-actor"
			if _, _, err := act(stranger); err != errNotFound {
				t.Fatalf("another actor under the same episode: %v", err)
			}
		})
	}
}

// TestOnlyAnInternalWriteMayBePerEpisode: an act that reaches a provider can
// never be declared a try's own statement, or a second try would repeat it.
func TestOnlyAnInternalWriteMayBePerEpisode(t *testing.T) {
	for name, d := range map[string]adapters.Declaration{
		"outside write": {PerEpisode: true, Reversible: adapters.ReversibleNo},
		"read":          {PerEpisode: true, Reversible: adapters.ReversibleNotApplicable, Internal: true},
	} {
		if _, err := New(new(sql.DB), Config{ReceiptSigner: testReceiptSigner, Adapters: []adapters.Adapter{declared{&scripted{}, d}}, Credentials: fakeCredentials{}}); err == nil || !strings.Contains(err.Error(), "declared per episode") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// TestPostgresTheSameActInOtherWordsAsksAPerson: the first try did the act. A
// second try that asks for the same kind of act on the same target, worded
// anew, does not get it without a person, whose approval lets it through.
func TestPostgresTheSameActInOtherWordsAsksAPerson(t *testing.T) {
	outside := adapters.Declaration{Idempotent: adapters.IdempotentYes, Reversible: adapters.ReversibleYes}
	internal := outside
	internal.Internal = true
	other := func(c Caller, change func(*Caller)) Caller { change(&c); return c }
	for name, c := range map[string]struct {
		declaration adapters.Declaration
		first       adapters.DispatchResult
		second      Caller
		want        string
	}{
		"done":                 {outside, adapters.DispatchResult{Status: adapters.DispatchSent}, try("ep-2"), "ESCALATED"},
		"outcome unknown":      {outside, adapters.DispatchResult{Status: adapters.DispatchIndefinite}, try("ep-2"), "refused"},
		"certainly not done":   {outside, adapters.DispatchResult{Status: adapters.DispatchNotSent}, try("ep-2"), "ADMITTED"},
		"by the same try":      {outside, adapters.DispatchResult{Status: adapters.DispatchSent}, try("ep-1"), "ADMITTED"},
		"a row of the company": {internal, adapters.DispatchResult{Status: adapters.DispatchSent}, try("ep-2"), "ADMITTED"},
		"for another work item": {outside, adapters.DispatchResult{Status: adapters.DispatchSent},
			other(try("ep-2"), func(c *Caller) { c.Episode.WorkItemID = "work-2" }), "ADMITTED"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			f.centsLimit(100_000)
			provider := &scripted{dispatch: func(adapters.Effect) adapters.DispatchResult { return c.first }}
			svc := f.withAdapter(declared{provider, c.declaration})
			first, _, err := svc.ProposeWorkEffect(t.Context(), try("ep-1"), workNote("refund ten euros"))
			must(t, err)
			_, _, err = svc.Dispatch(t.Context(), try("ep-1"), first.ID)
			must(t, err)
			if c.first.Status == adapters.DispatchSent {
				_, _, err = svc.Observe(t.Context(), try("ep-1"), first.ID)
				must(t, err)
			}

			second, existing, err := svc.ProposeWorkEffect(t.Context(), c.second, workNote("please pay back 10 EUR"))
			if c.want == "refused" {
				wantRefusal(t, "while nobody knows", err, CodeFailedPrecondition, contracts.ReasonIdempotencyConflict)
				if n := f.count(tenantA, `SELECT count(*) FROM authority_effect_attempts`); n != 1 {
					t.Fatalf("the refused act left %d attempts", n)
				}
				return
			}
			must(t, err)
			if existing || second.ID == first.ID || second.State != c.want {
				t.Fatalf("in other words: state %s, want %s", second.State, c.want)
			}
			if c.want != "ESCALATED" {
				return
			}
			if _, _, err := svc.Dispatch(t.Context(), c.second, second.ID); err == nil || provider.dispatched.Load() != 1 {
				t.Fatalf("it was sent without a person: %v, dispatched %d times", err, provider.dispatched.Load())
			}
			approved, _, err := svc.Approve(t.Context(), approverB, decideToken("helm.gateway.decide"), approval(second, "it is another one"))
			must(t, err)
			wantState(t, "approved by a person", approved, "ADMITTED", "")
		})
	}
}

// TestPostgresTheSameActUnderAKeyOfItsOwnAsksAPerson: a session's plain Propose
// names its own key. It is a try of the same work all the same, on either side.
func TestPostgresTheSameActUnderAKeyOfItsOwnAsksAPerson(t *testing.T) {
	keyed := func(key, text string) ProposeInput {
		in := workNote(text)
		in.IdempotencyKey = key
		return in
	}
	for name, plain := range map[string][2]bool{"the second": {false, true}, "the first": {true, false}, "both": {true, true}} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			f.centsLimit(100_000)
			svc := f.withAdapter(declared{&scripted{}, adapters.Declaration{Idempotent: adapters.IdempotentYes, Reversible: adapters.ReversibleYes}})
			propose := func(i int, caller Caller, text string) Attempt {
				t.Helper()
				var a Attempt
				var err error
				if plain[i] {
					a, _, err = svc.Propose(t.Context(), caller, keyed(text, text))
				} else {
					a, _, err = svc.ProposeWorkEffect(t.Context(), caller, workNote(text))
				}
				must(t, err)
				return a
			}
			first := propose(0, try("ep-1"), "refund ten euros")
			_, _, err := svc.Dispatch(t.Context(), try("ep-1"), first.ID)
			must(t, err)
			wantState(t, "the second try's act", propose(1, try("ep-2"), "please pay back 10 EUR"), "ESCALATED", contracts.ReasonApprovalRequired)
		})
	}
}

// TestPostgresAPersonsNoSurvivesOtherWords: a person has the first try's refund
// to decide, refused it, or it was cancelled. A second try asks for a refund
// small enough that the mandate asks nobody: a person decides it all the same.
func TestPostgresAPersonsNoSurvivesOtherWords(t *testing.T) {
	for _, state := range []string{"ESCALATED", "REJECTED", "CANCELLED"} {
		t.Run(state, func(t *testing.T) {
			f := newFixture(t)
			terms := skeletonTerms(f.now)
			terms.ApprovalThreshold = new(int64(1000))
			mandate := f.rootMandate(tenantA, "agent-a", terms).ID
			_, err := f.rows.CreateLimit(t.Context(), tenantA,
				authorityrows.LimitSpec{MandateID: &mandate, Unit: "cents", Measure: "sum", Window: "day", Value: 100_000, Span: 1})
			must(t, err)
			svc := f.withAdapter(declared{&scripted{assess: func(e adapters.Effect) (adapters.Assessment, error) {
				cents := int64(500)
				if strings.Contains(string(e.Arguments), "fifty") {
					cents = 5000
				}
				return adapters.Assessment{Quote: []adapters.Amount{{Unit: "cents", Amount: cents}}}, nil
			}}, adapters.Declaration{Idempotent: adapters.IdempotentYes, Reversible: adapters.ReversibleYes}})

			first, _, err := svc.ProposeWorkEffect(t.Context(), try("ep-1"), workNote("refund fifty euros"))
			must(t, err)
			wantState(t, "the first try's refund", first, "ESCALATED", contracts.ReasonApprovalRequired)
			switch state {
			case "REJECTED":
				first, _, err = svc.Reject(t.Context(), approverB, decideToken("helm.gateway.decide"), approval(first, "no refund"))
			case "CANCELLED":
				first, _, err = svc.Cancel(t.Context(), try("ep-1"), decideToken("helm.gateway.propose"), first.ID)
			}
			must(t, err)
			if first.State != state {
				t.Fatalf("the first try's refund is %s, want %s", first.State, state)
			}

			elsewhere := try("ep-2")
			elsewhere.Episode.WorkItemID = "work-2"
			free, _, err := svc.ProposeWorkEffect(t.Context(), elsewhere, workNote("please pay back 5 EUR"))
			must(t, err)
			wantState(t, "the small refund for other work", free, "ADMITTED", "")
			second, _, err := svc.ProposeWorkEffect(t.Context(), try("ep-2"), workNote("please pay back 5 EUR"))
			must(t, err)
			wantState(t, "the small refund for the same work", second, "ESCALATED", contracts.ReasonApprovalRequired)
		})
	}
}

// TestPostgresAnActOnItsWayHoldsTheNextOneBack: the first try's act is approved
// and not sent. A second try's act in other words is refused, for it cannot know
// of the first one. The successor whose signed grant names the first gets a
// person's decision, and refused too once it is sent and nobody knows its outcome.
func TestPostgresAnActOnItsWayHoldsTheNextOneBack(t *testing.T) {
	f := newFixture(t)
	const seatA = "agt:seat-a"
	must(t, f.rows.CreatePrincipal(t.Context(), tenantA, seatA, authorityrows.PrincipalAgent))
	mandate := f.rootMandate(tenantA, seatA, skeletonTerms(f.now)).ID
	_, err := f.rows.CreateLimit(t.Context(), tenantA,
		authorityrows.LimitSpec{MandateID: &mandate, Unit: "cents", Measure: "sum", Window: "day", Value: 100_000, Span: 1})
	must(t, err)
	svc := f.withAdapter(declared{&scripted{dispatch: func(adapters.Effect) adapters.DispatchResult {
		return adapters.DispatchResult{Status: adapters.DispatchIndefinite}
	}}, adapters.Declaration{Idempotent: adapters.IdempotentYes, Reversible: adapters.ReversibleYes}})
	of := func(episode string) Caller {
		c := try(episode)
		c.PrincipalID = seatA
		return c
	}
	first, _, err := svc.ProposeWorkEffect(t.Context(), of("ep-1"), workNote("refund ten euros"))
	must(t, err)
	wantState(t, "the first try's act", first, "ADMITTED", "")
	successor := func(names ...string) Caller {
		c := of("ep-2")
		c.Continuation = &Continuation{TenantID: c.TenantID, WorkspaceID: c.WorkspaceID, OrganizationID: "org-1",
			WorkItemID: c.Episode.WorkItemID, OrganizationVersionID: c.Episode.OrganizationVersionID,
			SuccessorEpisodeID: "ep-2", SuccessorPrincipalID: c.PrincipalID, SuccessorActorID: c.ActorID,
			Sources: []ContinuationSource{{EpisodeID: "ep-1", PrincipalID: c.PrincipalID, ActorID: c.ActorID, AttemptIDs: names}}}
		return c
	}

	_, _, err = svc.ProposeWorkEffect(t.Context(), of("ep-2"), workNote("pay back 10 EUR"))
	wantRefusal(t, "a try without a grant", err, CodeFailedPrecondition, contracts.ReasonIdempotencyConflict)
	_, _, err = svc.ProposeWorkEffect(t.Context(), successor(), workNote("pay back 10 EUR"))
	wantRefusal(t, "a successor whose grant does not name it", err, CodeFailedPrecondition, contracts.ReasonIdempotencyConflict)
	second, _, err := svc.ProposeWorkEffect(t.Context(), successor(first.ID), workNote("pay back 10 EUR"))
	must(t, err)
	wantState(t, "a successor whose grant names it", second, "ESCALATED", contracts.ReasonApprovalRequired)

	_, _, err = svc.Dispatch(t.Context(), of("ep-1"), first.ID)
	must(t, err)
	_, _, err = svc.ProposeWorkEffect(t.Context(), successor(first.ID), workNote("give 10 EUR back"))
	wantRefusal(t, "a successor while nobody knows", err, CodeFailedPrecondition, contracts.ReasonIdempotencyConflict)
}

// TestPostgresTheActsOfAWorkItemAreFoundByIndex: every act of a worker asks for
// the work's earlier ones, so the question must not read the whole history.
func TestPostgresTheActsOfAWorkItemAreFoundByIndex(t *testing.T) {
	f := newFixture(t)
	tx, err := f.runtime.BeginTx(t.Context(), nil)
	must(t, err)
	defer func() { _ = tx.Rollback() }()
	_, err = tx.Exec(`SELECT set_config('app.current_tenant', $1, true), set_config('enable_seqscan', 'off', true)`, tenantA)
	must(t, err)
	rows, err := tx.Query(`EXPLAIN `+earlierTries, tenantA, uuid.NewString())
	must(t, err)
	defer func() { _ = rows.Close() }()
	var plan strings.Builder
	for rows.Next() {
		var line string
		must(t, rows.Scan(&line))
		plan.WriteString(line + "\n")
	}
	must(t, rows.Err())
	if !strings.Contains(plan.String(), "authority_effect_attempts_by_work") {
		t.Fatalf("the plan reads past the index:\n%s", plan.String())
	}
}

// TestPostgresAnotherSeatDoesNotLearnOfAnAct: only the principal that asked,
// under the organization version it asked in, hears what an earlier try did.
func TestPostgresAnotherSeatDoesNotLearnOfAnAct(t *testing.T) {
	f := newFixture(t)
	f.centsLimit(100_000)
	svc := f.withAdapter(declared{&scripted{}, adapters.Declaration{Idempotent: adapters.IdempotentYes, Reversible: adapters.ReversibleYes}})
	_, _, err := svc.ProposeWorkEffect(t.Context(), try("ep-1"), workNote("same words"))
	must(t, err)
	version := try("ep-2")
	version.Episode.OrganizationVersionID = "ver-2"
	if _, _, err := svc.ProposeWorkEffect(t.Context(), version, workNote("same words")); err != errNotFound {
		t.Fatalf("under another organization version: %v", err)
	}
	must(t, f.rows.CreatePrincipal(t.Context(), tenantA, "agent-b", authorityrows.PrincipalAgent))
	f.rootMandate(tenantA, "agent-b", skeletonTerms(f.now))
	seatB := try("ep-2")
	seatB.PrincipalID = "agent-b"
	if _, _, err := svc.ProposeWorkEffect(t.Context(), seatB, workNote("same words")); err != errNotFound {
		t.Fatalf("another seat on the same work: %v", err)
	}
}

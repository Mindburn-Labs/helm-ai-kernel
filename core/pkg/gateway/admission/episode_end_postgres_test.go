package admission

// A session that is over admits and sends nothing more, against real PostgreSQL
// 16 (listed in scripts/ci/postgres-proofs.txt).

import (
	"testing"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/contracts"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters"
)

func TestPostgresAnEndedEpisodeStartsNothing(t *testing.T) {
	f := newFixture(t)
	f.rootMandate(tenantA, "agent-a", skeletonTerms(f.now))
	svc := f.withAdapter(&scripted{})
	ctx := t.Context()
	worker, other := episodeWorker("ep-1", "ver-1"), episodeWorker("ep-2", "ver-1")
	waiting := f.propose(worker, workerNote("before"))
	wantState(t, "before the end", waiting, "ADMITTED", "")

	ended, err := f.svc.EndEpisode(ctx, controlPlane, "ep-1")
	must(t, err)
	_, _, err = f.svc.Propose(ctx, worker, workerNote("after"))
	wantRefusal(t, "a proposal after the end", err, CodePermissionDenied, contracts.ReasonInsufficientPrivilege)
	_, _, err = svc.Dispatch(ctx, worker, waiting.ID)
	wantRefusal(t, "a dispatch after the end", err, CodePermissionDenied, contracts.ReasonInsufficientPrivilege)
	if n := f.count(tenantA, `SELECT count(*) FROM authority_effect_attempts WHERE tenant_id = $1 AND episode_id = 'ep-1'`, tenantA); n != 1 {
		t.Fatalf("the ended session has %d attempts, and one was made before the end", n)
	}

	// The seat's next session works, and so does one of the same id elsewhere.
	wantState(t, "the next session", f.propose(other, workerNote("next")), "ADMITTED", "")
	elsewhere := worker
	elsewhere.WorkspaceID = "ws-b"
	wantState(t, "the same id in another workspace", f.propose(elsewhere, workerNote("elsewhere")), "ADMITTED", "")

	again, err := f.svc.EndEpisode(ctx, controlPlane, "ep-1")
	must(t, err)
	if !again.Equal(ended) {
		t.Fatalf("ended at %s, and then at %s", ended, again)
	}
	// A session can be over before its first call.
	_, err = f.svc.EndEpisode(ctx, controlPlane, "ep-3")
	must(t, err)
	_, _, err = f.svc.Propose(ctx, episodeWorker("ep-3", "ver-1"), workerNote("first"))
	wantRefusal(t, "the first call of an ended session", err, CodePermissionDenied, contracts.ReasonInsufficientPrivilege)
}

// The owner's yes does not have to come while the agent is still running.
func TestPostgresWhatAnEndedEpisodeAskedForCanBeApproved(t *testing.T) {
	f := newFixture(t)
	terms := skeletonTerms(f.now)
	terms.ApprovalRequired = []string{noteType}
	f.rootMandate(tenantA, "agent-a", terms)
	ctx := t.Context()
	asked := f.propose(episodeWorker("ep-1", "ver-1"), workerNote("asked"))
	wantState(t, "the session asks", asked, "ESCALATED", contracts.ReasonApprovalRequired)
	_, err := f.svc.EndEpisode(ctx, controlPlane, "ep-1")
	must(t, err)

	approved, _, err := f.svc.Approve(ctx, approverB, decideToken("helm.gateway.decide"), approval(asked, "yes"))
	must(t, err)
	wantState(t, "approved after the end", approved, "ADMITTED", "")
	// The session's token no longer takes back what the owner allowed.
	_, _, err = f.svc.Cancel(ctx, episodeWorker("ep-1", "ver-1"), Token{Scope: scopePropose}, asked.ID)
	wantRefusal(t, "the ended session cancels", err, CodePermissionDenied, contracts.ReasonInsufficientPrivilege)
	sent, _, err := f.withAdapter(&scripted{}).Dispatch(ctx, controlPlane, asked.ID)
	must(t, err)
	if sent.State != "DISPATCHED" && sent.State != "OBSERVED" {
		t.Fatalf("the approved act is %s", sent.State)
	}
}

func TestPostgresOnlyAServiceEndsAnEpisode(t *testing.T) {
	f := newFixture(t)
	f.rootMandate(tenantA, "agent-a", skeletonTerms(f.now))
	stranger, inside := controlPlane, controlPlane
	stranger.PrincipalID = "svc-nobody"
	inside.Episode = &Episode{EpisodeID: "ep-2", WorkItemID: "work-ep-2"}
	for name, c := range map[string]struct {
		caller Caller
		id     string
		code   Code
		reason contracts.ReasonCode
	}{
		"the session itself":     {episodeWorker("ep-1", "ver-1"), "ep-1", CodePermissionDenied, contracts.ReasonInsufficientPrivilege},
		"a service in a session": {inside, "ep-1", CodePermissionDenied, contracts.ReasonInsufficientPrivilege},
		"a person":               {human, "ep-1", CodePermissionDenied, contracts.ReasonInsufficientPrivilege},
		"an unknown service":     {stranger, "ep-1", CodePermissionDenied, contracts.ReasonInsufficientPrivilege},
		"no id":                  {controlPlane, "", CodeInvalidArgument, contracts.ReasonSchemaViolation},
		"what is no id at all":   {controlPlane, "ep 1", CodeInvalidArgument, contracts.ReasonSchemaViolation},
	} {
		_, err := f.svc.EndEpisode(t.Context(), c.caller, c.id)
		wantRefusal(t, name, err, c.code, c.reason)
	}
	wantState(t, "the session goes on", f.propose(episodeWorker("ep-1", "ver-1"), workerNote("on")), "ADMITTED", "")
}

// An admission that has read the session as open is over before the end answers.
func TestPostgresTheEndWaitsForAdmissionsUnderWay(t *testing.T) {
	f := newFixture(t)
	ctx := t.Context()
	admission := f.slowAct()
	_, err := admission.ExecContext(ctx, `SELECT set_config('app.current_tenant', $1, true)`, tenantA)
	must(t, err)
	worker := episodeWorker("ep-1", "ver-1")
	must(t, requireOpenEpisode(ctx, admission, worker))

	done := make(chan error, 1)
	go func() {
		_, err := f.svc.EndEpisode(ctx, controlPlane, "ep-1")
		done <- err
	}()
	f.waitForLock("pg_advisory_xact_lock(")
	select {
	case err := <-done:
		t.Fatalf("the end answered (%v) while an admission was under way", err)
	default:
	}
	must(t, admission.Commit())
	must(t, <-done)
}

// The session ends after its act was claimed and before the act leaves.
func TestPostgresAnEndedEpisodeHoldsBackItsClaimedAct(t *testing.T) {
	f := newFixture(t)
	f.rootMandate(tenantA, "agent-a", skeletonTerms(f.now))
	fake := honest{&scripted{}, ask}
	svc, err := New(f.runtime, Config{ReceiptSigner: testReceiptSigner, Adapters: []adapters.Adapter{fake}, Credentials: slowCredentials{func() {
		_, err := f.svc.EndEpisode(t.Context(), controlPlane, "ep-1")
		must(t, err)
	}}})
	must(t, err)
	worker := episodeWorker("ep-1", "ver-1")
	got, _, err := svc.Dispatch(t.Context(), worker, f.propose(worker, workerNote("claimed")).ID)
	must(t, err)
	wantState(t, "the claimed act", got, "OBSERVED", contracts.ReasonInsufficientPrivilege)
	if n := fake.dispatched.Load(); n != 0 || got.Outcome != "FAILED" {
		t.Fatalf("sent %d times, outcome %q", n, got.Outcome)
	}
}

package server

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"connectrpc.com/connect"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/internal/testkit/passkey"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/contracts"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters/lift"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters/provision"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/effectargs"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/kernel/authority/authorityrows"
	gatewayv1 "github.com/Mindburn-Labs/helm-ai-kernel/sdk/go/gen/helm/gateway/v1"
)

// restart is an organization at work: its owner has a passkey, its plan is
// applied, and its team may read a repository.
type restart struct {
	*adminWire
	owner *passkey.Authenticator
}

func newRestart(t *testing.T) *restart { return newRestartWith(t, true) }

func newRestartWith(t *testing.T, ownerAssertionRequired bool) *restart {
	w := newAdminWireWith(t, ownerAssertionRequired, newFakeGitHub())
	owner := passkey.New(t, passkey.ES256, ownerRPID)
	_, err := w.genesis("tenant-a", owner, nil, serviceSpec(adminProvision), serviceSpec(testActor), ownerSpec(adminOwner, owner))
	must(t, err)
	w.apply("tenant-a", adminPlan(t, "", "v1", time.Now()))
	return &restart{adminWire: w, owner: owner}
}

// press stops a scope as a person does, and returns the stop.
func (r *restart) press(key string, kind gatewayv1.StopScopeKind, kindName, scope string) string {
	r.t.Helper()
	token := r.iss.token(r.t, testAudience, "tenant-a", adminOwner, ScopeStop, jtiOf("stop-"+key),
		bound("helm_stop", map[string]string{"idempotency_key": key, "scope_kind": kindName, "scope_key": scope}))
	resp, err := r.effects.Stop(context.Background(), withToken(&gatewayv1.StopRequest{
		IdempotencyKey: key, ScopeKind: kind, ScopeKey: scope, Reason: "stop everything"}, token))
	must(r.t, err)
	return resp.Msg.GetStop().GetStopId()
}

func (r *restart) pressOrg(key string) string {
	return r.press(key, gatewayv1.StopScopeKind_STOP_SCOPE_KIND_PRINCIPAL, "principal", adminOrg)
}

// ask asks for a lift as principal, with a propose token.
func (r *restart) ask(key, stopID, principal string) (*gatewayv1.LiftResponse, error) {
	resp, err := r.effects.Lift(context.Background(), withToken(&gatewayv1.LiftRequest{IdempotencyKey: key, StopId: stopID},
		r.token("tenant-a", principal, ScopePropose)))
	if err != nil {
		return nil, err
	}
	return resp.Msg, nil
}

func (r *restart) dispatch(attempt string) *gatewayv1.EffectAttempt {
	r.t.Helper()
	resp, err := r.effects.Dispatch(context.Background(), withToken(&gatewayv1.DispatchRequest{AttemptId: attempt},
		r.iss.token(r.t, testAudience, "tenant-a", testActor, ScopeExecute, func(c *tokenClaims) { c.Act = nil })))
	must(r.t, err)
	return resp.Msg.GetAttempt()
}

// work is the team's own call, and what the gateway decided about it.
func (r *restart) work(key string) *gatewayv1.EffectAttempt {
	r.t.Helper()
	resp, err := r.effects.Propose(context.Background(), withToken(&gatewayv1.ProposeRequest{
		IdempotencyKey: key, WorkRef: &gatewayv1.ProposeRequest_CommitmentId{CommitmentId: "work-1"},
		Effect: &gatewayv1.EffectDescriptor{EffectType: effectargs.GitHubRepositoryGet, Target: testRepo,
			Arguments: []byte(`{"schema":"helm.github.repository.get.v1"}`)},
	}, r.token("tenant-a", adminTeam, ScopePropose)))
	must(r.t, err)
	return resp.Msg.GetAttempt()
}

func (r *restart) wantWork(name, key string, allowed bool) {
	r.t.Helper()
	got := r.work(key)
	if allowed && got.GetState() != gatewayv1.EffectAttemptState_EFFECT_ATTEMPT_STATE_ADMITTED ||
		!allowed && got.GetReasonCode() != string(contracts.ReasonEmergencyStopFenced) {
		r.t.Fatalf("%s: the team's call = %s %q", name, got.GetState(), got.GetReasonCode())
	}
}

func (r *restart) arguments(attempt string) effectargs.AuthorityLiftArgs {
	r.t.Helper()
	content, err := r.effects.GetAttemptContent(context.Background(), withToken(&gatewayv1.GetAttemptContentRequest{AttemptId: attempt},
		r.token("tenant-a", adminOwner, ScopeRead)))
	must(r.t, err)
	var args effectargs.AuthorityLiftArgs
	must(r.t, json.Unmarshal(content.Msg.GetArguments(), &args))
	return args
}

// One owner stops the organization and starts it again, with nobody else: the
// Control Plane asks, the owner's passkey approves what the ledger says is
// stopped, and one approval ends every stop on the organization.
func TestPostgresTheOwnerStartsAStoppedOrganizationAgain(t *testing.T) {
	r := newRestart(t)
	r.wantWork("before the stop", "before", true)
	running := r.work("running")
	first, second := r.pressOrg("stop-1"), r.pressOrg("stop-2")
	r.wantWork("stopped", "stopped", false)
	if got := r.dispatch(running.GetAttemptId()); got.GetState() != gatewayv1.EffectAttemptState_EFFECT_ATTEMPT_STATE_CANCELLED {
		t.Fatalf("a call admitted before the stop and dispatched under it = %+v", got)
	}

	// Who may ask: not a person without a stop token, and nobody with a mandate
	// it does not need.
	_, err := r.ask("human", first, adminOwner)
	wantRPCError(t, "a person with a propose token", err, connect.CodePermissionDenied, contracts.ReasonInsufficientPrivilege)
	_, err = r.effects.Lift(t.Context(), withToken(&gatewayv1.LiftRequest{IdempotencyKey: "mandate", StopId: first, MandateId: "0192f0c4-7a1e-7c3b-9d2a-000000000000"},
		r.token("tenant-a", adminProvision, ScopePropose)))
	wantRPCError(t, "a service that names a mandate", err, connect.CodeInvalidArgument, contracts.ReasonSchemaViolation)

	asked, err := r.ask("start-1", first, adminProvision)
	must(t, err)
	a := asked.GetAttempt()
	if a.GetState() != gatewayv1.EffectAttemptState_EFFECT_ATTEMPT_STATE_ESCALATED || a.GetRiskClass() != gatewayv1.RiskClass_RISK_CLASS_IRREVERSIBLE ||
		a.GetMandateId() != "" || a.GetTarget() != "stop:"+first {
		t.Fatalf("Lift = %+v", a)
	}
	ids := []string{first, second}
	slices.Sort(ids)
	args := r.arguments(a.GetAttemptId())
	if args.ScopeKind != "principal" || args.ScopeKey != adminOrg || !slices.Equal(args.StopIDs, ids) {
		t.Fatalf("the owner is shown %+v", args)
	}
	again, err := r.ask("start-1", first, adminProvision)
	must(t, err)
	if !again.GetExisting() || again.GetAttempt().GetAttemptId() != a.GetAttemptId() {
		t.Fatalf("asked again = %+v", again)
	}

	// Nobody but the owner's key, and nothing before the dispatch.
	_, err = r.approveAsOwner(a, nil, nil, true, "issuer-only")
	wantRPCError(t, "an issuer-minted proof alone", err, connect.CodePermissionDenied, contracts.ReasonOwnerAssertionRequired)
	admitted, err := r.approveAsOwner(a, r.owner, nil, false, "owner-1")
	must(t, err)
	if admitted.GetState() != gatewayv1.EffectAttemptState_EFFECT_ATTEMPT_STATE_ADMITTED {
		t.Fatalf("Approve = %+v", admitted)
	}
	r.wantWork("approved, not dispatched", "approved", false)

	done := r.dispatch(a.GetAttemptId())
	if done.GetOutcome() != gatewayv1.EffectOutcome_EFFECT_OUTCOME_SUCCEEDED {
		t.Fatalf("Dispatch = %+v", done)
	}
	r.wantWork("started again", "after", true)
	// What the stop cancelled stays cancelled.
	if got := r.dispatch(running.GetAttemptId()); got.GetState() != gatewayv1.EffectAttemptState_EFFECT_ATTEMPT_STATE_CANCELLED {
		t.Fatalf("the cancelled call after the restart = %+v", got)
	}

	// A new key on an ended stop finds nothing to lift.
	_, err = r.ask("start-2", first, adminProvision)
	wantRPCError(t, "a stop that is over", err, connect.CodeFailedPrecondition, "")
}

// An approval ends the stops the owner saw and no other: one pressed while the
// owner decides, or after, holds, and the answer says to ask again.
func TestPostgresAStopPressedMeanwhileOutlivesTheRestart(t *testing.T) {
	r := newRestart(t)
	for _, when := range []string{"before the approval", "after the approval"} {
		stop := r.pressOrg("first " + when)
		asked, err := r.ask("ask "+when, stop, adminProvision)
		must(t, err)
		a := asked.GetAttempt()
		var late string
		if when == "before the approval" {
			late = r.pressOrg("late " + when)
		}
		admitted, err := r.approveAsOwner(a, r.owner, nil, false, "owner "+when)
		must(t, err)
		if admitted.GetState() != gatewayv1.EffectAttemptState_EFFECT_ATTEMPT_STATE_ADMITTED {
			t.Fatalf("%s: Approve = %+v", when, admitted)
		}
		if late == "" {
			late = r.pressOrg("late " + when)
		}
		got := r.dispatch(a.GetAttemptId())
		if got.GetOutcome() == gatewayv1.EffectOutcome_EFFECT_OUTCOME_SUCCEEDED || got.GetReasonCode() != string(contracts.ReasonPreconditionFailed) {
			t.Fatalf("%s: Dispatch = %s %s %q", when, got.GetState(), got.GetOutcome(), got.GetReasonCode())
		}
		r.wantWork(when, "work "+when, false)

		// The same key is the same question, whatever was pressed since.
		repeated, err := r.ask("ask "+when, stop, adminProvision)
		must(t, err)
		if !repeated.GetExisting() || repeated.GetAttempt().GetAttemptId() != a.GetAttemptId() {
			t.Fatalf("%s: the key asked again = %+v", when, repeated)
		}

		// Asked again, one approval ends both.
		asked, err = r.ask("again "+when, late, adminProvision)
		must(t, err)
		_, err = r.approveAsOwner(asked.GetAttempt(), r.owner, nil, false, "owner again "+when)
		must(t, err)
		if got := r.dispatch(asked.GetAttempt().GetAttemptId()); got.GetOutcome() != gatewayv1.EffectOutcome_EFFECT_OUTCOME_SUCCEEDED {
			t.Fatalf("%s: the second Dispatch = %s %s %q", when, got.GetState(), got.GetOutcome(), got.GetReasonCode())
		}
		r.wantWork("started again, "+when, "again work "+when, true)
	}
}

// A stop that runs out while the owner decides changes nothing about the rest.
func TestPostgresAStopThatRunsOutDoesNotUndoTheApproval(t *testing.T) {
	r := newRestart(t)
	brief, standing := r.pressOrg("brief"), r.pressOrg("standing")
	asked, err := r.ask("start", brief, adminProvision)
	must(t, err)
	a := asked.GetAttempt()
	_, err = r.approveAsOwner(a, r.owner, nil, false, "owner")
	must(t, err)
	r.asSchemaOwner(`UPDATE authority_stops SET created_at = now() - interval '2 hours', expires_at = now() - interval '1 hour' WHERE stop_id = $1`, brief)
	if got := r.dispatch(a.GetAttemptId()); got.GetOutcome() != gatewayv1.EffectOutcome_EFFECT_OUTCOME_SUCCEEDED {
		t.Fatalf("Dispatch = %s %s %q", got.GetState(), got.GetOutcome(), got.GetReasonCode())
	}
	r.wantWork("started again", "after", true)
	var ended string
	must(t, r.rows.InTenant(t.Context(), "tenant-a", func(tx *authorityrows.Tx) error {
		return tx.SQL().QueryRow(`SELECT string_agg(stop_id::text, ' ') FROM authority_stops WHERE lift_attempt_id = $1::uuid`, a.GetAttemptId()).Scan(&ended)
	}))
	if ended != standing {
		t.Fatalf("the lift says it ended %s, want %s alone", ended, standing)
	}
}

// asSchemaOwner writes what the gateway's own role may not.
func (r *restart) asSchemaOwner(query string, args ...any) {
	r.t.Helper()
	tx, err := r.schemaOwner.Begin()
	must(r.t, err)
	defer func() { _ = tx.Rollback() }()
	_, err = tx.Exec(`SELECT set_config('app.current_tenant', 'tenant-a', true)`)
	must(r.t, err)
	_, err = tx.Exec(query, args...)
	must(r.t, err)
	must(r.t, tx.Commit())
}

// Stops on the tenant, on the service that asks and on the workload that carries
// the decision do not keep each other up: the owner ends the tenant's first and
// then the rest.
func TestPostgresNoStopKeepsAnotherUp(t *testing.T) {
	r := newRestart(t)
	stops := []string{r.press("tenant", gatewayv1.StopScopeKind_STOP_SCOPE_KIND_TENANT, "tenant", ""), r.pressOrg("org")}
	for _, scope := range []string{adminProvision, testActor} {
		stops = append(stops, r.press(scope, gatewayv1.StopScopeKind_STOP_SCOPE_KIND_PRINCIPAL, "principal", scope))
	}
	for i, stop := range stops {
		asked, err := r.ask(fmt.Sprint("start-", i), stop, adminProvision)
		must(t, err)
		_, err = r.approveAsOwner(asked.GetAttempt(), r.owner, nil, false, fmt.Sprint("owner-", i))
		must(t, err)
		if got := r.dispatch(asked.GetAttempt().GetAttemptId()); got.GetOutcome() != gatewayv1.EffectOutcome_EFFECT_OUTCOME_SUCCEEDED {
			t.Fatalf("lift %d: Dispatch = %s %s %q", i, got.GetState(), got.GetOutcome(), got.GetReasonCode())
		}
	}
	if n := r.active(); n != 0 {
		t.Fatalf("%d stops are active", n)
	}
	r.wantWork("started again", "after", true)
}

// A stop on the whole tenant is not the organization's to end: the lift is
// denied for the stop, and says so, which "ask again" does not.
func TestPostgresATenantStopBlocksAnOrganizationsRestart(t *testing.T) {
	r := newRestart(t)
	stop := r.pressOrg("org")
	r.press("tenant", gatewayv1.StopScopeKind_STOP_SCOPE_KIND_TENANT, "tenant", "")
	asked, err := r.ask("start", stop, adminProvision)
	must(t, err)
	if got := asked.GetAttempt(); got.GetState() != gatewayv1.EffectAttemptState_EFFECT_ATTEMPT_STATE_DENIED ||
		got.GetReasonCode() != string(contracts.ReasonEmergencyStopFenced) {
		t.Fatalf("a restart under a tenant stop = %+v", got)
	}
}

// The same stop, pressed after the approval, cancels the restart.
func TestPostgresATenantStopAfterTheApprovalCancelsTheRestart(t *testing.T) {
	r := newRestart(t)
	asked, err := r.ask("start", r.pressOrg("org"), adminProvision)
	must(t, err)
	a := asked.GetAttempt()
	_, err = r.approveAsOwner(a, r.owner, nil, false, "owner")
	must(t, err)
	r.press("tenant", gatewayv1.StopScopeKind_STOP_SCOPE_KIND_TENANT, "tenant", "")
	if got := r.dispatch(a.GetAttemptId()); got.GetState() != gatewayv1.EffectAttemptState_EFFECT_ATTEMPT_STATE_CANCELLED ||
		got.GetReasonCode() != string(contracts.ReasonEmergencyStopFenced) {
		t.Fatalf("Dispatch under a tenant stop = %s %s %q", got.GetState(), got.GetOutcome(), got.GetReasonCode())
	}
	if n := r.active(); n != 2 {
		t.Fatalf("%d stops are active, want both", n)
	}
}

// The lift was claimed, and a stop answers before it is applied: on the tenant,
// or on the person who approved it. The lift ends nothing.
func TestPostgresAStopAfterTheClaimHoldsBackTheRestart(t *testing.T) {
	for name, late := range map[string]func(*restart){
		"the tenant": func(r *restart) { r.press("late", gatewayv1.StopScopeKind_STOP_SCOPE_KIND_TENANT, "tenant", "") },
		"the approver": func(r *restart) {
			r.press("late", gatewayv1.StopScopeKind_STOP_SCOPE_KIND_PRINCIPAL, "principal", adminOwner)
		},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRestart(t)
			asked, err := r.ask("start", r.pressOrg("org"), adminProvision)
			must(t, err)
			a := asked.GetAttempt()
			_, err = r.approveAsOwner(a, r.owner, nil, false, "owner")
			must(t, err)
			content, err := r.effects.GetAttemptContent(t.Context(), withToken(&gatewayv1.GetAttemptContentRequest{AttemptId: a.GetAttemptId()}, r.token("tenant-a", adminOwner, ScopeRead)))
			must(t, err)
			adapter, err := lift.New(r.rows)
			must(t, err)
			late(r)
			digest := sha256.Sum256(content.Msg.GetArguments())
			got := adapter.Dispatch(t.Context(), nil, adapters.Effect{EffectType: a.GetEffectType(), Target: a.GetTarget(), Arguments: content.Msg.GetArguments(),
				Invocation: &adapters.Invocation{TenantID: "tenant-a", AttemptID: a.GetAttemptId(), RequesterPrincipalID: adminProvision}}, digest[:])
			if got.Status != adapters.DispatchNotSent || got.Reason != contracts.ReasonEmergencyStopFenced {
				t.Fatalf("Dispatch = %+v", got)
			}
			if n := r.active(); n != 2 {
				t.Fatalf("%d stops are active, want both", n)
			}
		})
	}
}

// active counts the active stops of the tenant.
func (r *restart) active() int {
	r.t.Helper()
	var n int
	must(r.t, r.rows.InTenant(context.Background(), "tenant-a", func(tx *authorityrows.Tx) error {
		return tx.SQL().QueryRow(`SELECT count(*) FROM authority_stops WHERE lifted_at IS NULL AND (expires_at IS NULL OR expires_at > now())`).Scan(&n)
	}))
	return n
}

// Whoever holds the Control Plane's issuer key mints every token and proof
// there is. Without the owner's own key that starts nothing, also in a gateway
// that accepts such a proof for other acts.
func TestPostgresTheIssuerStartsNothingAgainWithoutTheOwnersKey(t *testing.T) {
	r := newRestartWith(t, false)
	asked, err := r.ask("start", r.pressOrg("org"), adminProvision)
	must(t, err)
	a := asked.GetAttempt()
	_, err = r.approveAsOwner(a, nil, nil, true, "issuer")
	wantRPCError(t, "an approval with the issuer's proof", err, connect.CodePermissionDenied, contracts.ReasonOwnerAssertionRequired)
	_, err = r.approveAsOwner(a, r.owner, nil, false, "owner")
	must(t, err)
	if got := r.dispatch(a.GetAttemptId()); got.GetOutcome() != gatewayv1.EffectOutcome_EFFECT_OUTCOME_SUCCEEDED {
		t.Fatalf("Dispatch = %s %s %q", got.GetState(), got.GetOutcome(), got.GetReasonCode())
	}
	r.wantWork("started again", "after", true)
}

// planOf proposes adminPlan on base, with edit made to it.
func planOf(w *adminWire, key, base string, edit func(plan map[string]any)) *gatewayv1.EffectAttempt {
	w.t.Helper()
	var doc map[string]any
	must(w.t, json.Unmarshal(adminPlan(w.t, base, "v-"+key, time.Now()), &doc))
	edit(doc)
	raw, err := json.Marshal(doc)
	must(w.t, err)
	resp, err := w.effects.Propose(context.Background(), withToken(&gatewayv1.ProposeRequest{
		IdempotencyKey: key, WorkRef: &gatewayv1.ProposeRequest_CommitmentId{CommitmentId: "owner-wire"},
		Effect: &gatewayv1.EffectDescriptor{EffectType: effectargs.AuthorityProvision, Target: doc["org_ref"].(string), Arguments: raw},
	}, w.token("tenant-a", adminProvision, ScopePropose)))
	must(w.t, err)
	return resp.Msg.GetAttempt()
}

// asksForAKey proposes a plan for org that gives a person a passkey.
func asksForAKey(w *adminWire, org, person string, key *passkey.Authenticator) *gatewayv1.EffectAttempt {
	w.t.Helper()
	return planOf(w, "key-of-"+person, "", func(plan map[string]any) {
		plan["org_ref"] = org
		plan["principals"] = []any{map[string]any{"id": org, "kind": "service"}, withCredential(person, false, key)}
		plan["mandates"] = []any{map[string]any{"node": org, "holder": org, "parent": nil,
			"terms": map[string]any{"effect_types": []string{effectargs.GitHubRepositoryGet}, "targets": nil}}}
	})
}

// Nor does it enrol a key of its own to do it: once a person has a passkey, only
// a passkey approves a plan that gives somebody one.
func TestPostgresTheIssuerEnrolsNoKeyThatStartsAgain(t *testing.T) {
	r := newRestartWith(t, false)
	a := asksForAKey(r.adminWire, "org:second", "usr_thief", passkey.New(t, passkey.ES256, ownerRPID))
	_, err := r.approveAsOwner(a, nil, nil, true, "issuer")
	wantRPCError(t, "a passkey enrolled with the issuer's proof", err, connect.CodePermissionDenied, contracts.ReasonOwnerAssertionRequired)
	_, err = r.approveAsOwner(a, r.owner, nil, false, "owner")
	must(t, err)
}

// A tenant from before passkeys gets its first one the way it approves the rest.
func TestPostgresAFirstPasskeyNeedsNone(t *testing.T) {
	w := newAdminWireWith(t, false, newFakeGitHub())
	_, err := w.ensure("tenant-a", serviceSpec(adminProvision), serviceSpec(testActor), humanSpec(adminOwner, "owner"))
	must(t, err)
	_, err = w.approveAsOwner(asksForAKey(w, "org:second", "usr_second", passkey.New(t, passkey.ES256, ownerRPID)), nil, nil, true, "issuer")
	must(t, err)
}

// An approval with the issuer's proof is worth nothing once a person has a
// passkey, though nobody had one when it was given.
func TestPostgresAnApprovalFromBeforeTheFirstPasskeyEnrolsNone(t *testing.T) {
	w := newAdminWireWith(t, false, newFakeGitHub())
	_, err := w.ensure("tenant-a", serviceSpec(adminProvision), serviceSpec(testActor), humanSpec(adminOwner, "owner"))
	must(t, err)
	r := &restart{adminWire: w}
	thief := asksForAKey(w, "org:second", "usr_thief", passkey.New(t, passkey.ES256, ownerRPID))
	first := asksForAKey(w, "org:first", "usr_first", passkey.New(t, passkey.ES256, ownerRPID))
	for _, a := range []*gatewayv1.EffectAttempt{thief, first} {
		_, err := w.approveAsOwner(a, nil, nil, true, "issuer-"+a.GetAttemptId())
		must(t, err)
	}
	if got := r.dispatch(first.GetAttemptId()); got.GetOutcome() != gatewayv1.EffectOutcome_EFFECT_OUTCOME_SUCCEEDED {
		t.Fatalf("the first passkey: Dispatch = %s %s %q", got.GetState(), got.GetOutcome(), got.GetReasonCode())
	}
	if got := r.dispatch(thief.GetAttemptId()); got.GetState() != gatewayv1.EffectAttemptState_EFFECT_ATTEMPT_STATE_CANCELLED ||
		got.GetReasonCode() != string(contracts.ReasonOwnerAssertionRequired) {
		t.Fatalf("the second passkey: Dispatch = %s %s %q", got.GetState(), got.GetOutcome(), got.GetReasonCode())
	}
	if n := w.credentials("tenant-a", "plan"); n != 1 {
		t.Fatalf("%d passkeys are enrolled, want the first alone", n)
	}
}

// An approval that a gateway of an earlier version took without a passkey ends
// no stop.
func TestPostgresAnApprovalWithoutAPasskeyIsNotDispatched(t *testing.T) {
	r := newRestartWith(t, false)
	asked, err := r.ask("start", r.pressOrg("org"), adminProvision)
	must(t, err)
	a := asked.GetAttempt()
	_, err = r.approveAsOwner(a, r.owner, nil, false, "owner")
	must(t, err)
	r.asSchemaOwner(`UPDATE authority_approvals SET owner_credential_id = NULL, owner_challenge = NULL, owner_authenticator_data = NULL,
		owner_client_data_json = NULL, owner_signature = NULL, owner_sign_count = NULL WHERE attempt_id = $1`, a.GetAttemptId())
	if got := r.dispatch(a.GetAttemptId()); got.GetState() != gatewayv1.EffectAttemptState_EFFECT_ATTEMPT_STATE_CANCELLED ||
		got.GetReasonCode() != string(contracts.ReasonOwnerAssertionRequired) {
		t.Fatalf("Dispatch = %s %s %q", got.GetState(), got.GetOutcome(), got.GetReasonCode())
	}
}

// A stopped organization works again only after a lift. A plan that hands its
// mandate to somebody else, or its team to another organization, is no lift, with
// the owner's passkey or without.
func TestPostgresNoPlanStartsAStoppedOrganizationAgain(t *testing.T) {
	for _, passkeys := range []bool{true, false} {
		r := newRestartWith(t, passkeys)
		var base string
		must(t, r.rows.InTenant(t.Context(), "tenant-a", func(tx *authorityrows.Tx) error {
			applied, err := provision.LoadApplied(t.Context(), tx.SQL(), "tenant-a", adminOrg, false)
			if err == nil {
				base = applied.Digest
			}
			return err
		}))
		r.pressOrg("org")
		for name, a := range map[string]*gatewayv1.EffectAttempt{
			"another holder": planOf(r.adminWire, "front", base, func(plan map[string]any) {
				plan["principals"] = append(plan["principals"].([]any), map[string]any{"id": "svc:front", "kind": "service"})
				plan["mandates"].([]any)[0].(map[string]any)["holder"] = "svc:front"
			}),
			"another organization": planOf(r.adminWire, "second", "", func(plan map[string]any) {
				plan["org_ref"] = "org:second"
				plan["principals"] = []any{map[string]any{"id": "org:second", "kind": "service"}}
				root, team := plan["mandates"].([]any)[0].(map[string]any), plan["mandates"].([]any)[1].(map[string]any)
				root["node"], root["holder"], team["parent"] = "org:second", "org:second", "org:second"
			}),
		} {
			signer := r.owner
			if !passkeys {
				signer = nil
			}
			_, err := r.approveAsOwner(a, signer, nil, !passkeys, "sign "+name)
			must(t, err)
			if got := r.dispatch(a.GetAttemptId()); got.GetOutcome() == gatewayv1.EffectOutcome_EFFECT_OUTCOME_SUCCEEDED ||
				got.GetReasonCode() != string(contracts.ReasonEmergencyStopFenced) {
				t.Errorf("%s, passkeys %v: Dispatch = %s %s %q", name, passkeys, got.GetState(), got.GetOutcome(), got.GetReasonCode())
			}
			r.wantWork(name, "after "+name, false)
		}
	}
}

// A service asks for no organization of another workspace, whatever of it is
// stopped: the organization, its team or the mandate of either.
func TestPostgresAnotherWorkspaceAsksForNoRestart(t *testing.T) {
	r := newRestart(t)
	mandateOf := func(holder string) (id string) {
		must(t, r.rows.InTenant(t.Context(), "tenant-a", func(tx *authorityrows.Tx) error {
			return tx.SQL().QueryRow(`SELECT mandate_id::text FROM authority_mandates WHERE holder_id = $1`, holder).Scan(&id)
		}))
		return id
	}
	const principal, mandate = gatewayv1.StopScopeKind_STOP_SCOPE_KIND_PRINCIPAL, gatewayv1.StopScopeKind_STOP_SCOPE_KIND_MANDATE
	for name, stop := range map[string]string{
		"organization": r.pressOrg("org"), "team": r.press("team", principal, "principal", adminTeam),
		"root mandate": r.press("root", mandate, "mandate", mandateOf(adminOrg)), "team mandate": r.press("below", mandate, "mandate", mandateOf(adminTeam)),
	} {
		_, err := r.effects.Lift(t.Context(), withToken(&gatewayv1.LiftRequest{IdempotencyKey: "other " + name, StopId: stop},
			r.iss.token(t, testAudience, "tenant-a", adminProvision, ScopePropose, func(c *tokenClaims) { c.WorkspaceID = "workspace-other" })))
		wantRPCError(t, name+": a service of another workspace", err, connect.CodeNotFound, "")
		asked, err := r.ask("own "+name, stop, adminProvision)
		must(t, err)
		if got := asked.GetAttempt().GetState(); got != gatewayv1.EffectAttemptState_EFFECT_ATTEMPT_STATE_ESCALATED {
			t.Errorf("%s: its own workspace's service asks and gets %s", name, got)
		}
	}
}

// Thousands of stops do not lock the owner out: each approval ends as many as a
// lift may name, the one it was asked for among them.
func TestPostgresNoNumberOfStopsLocksTheOwnerOut(t *testing.T) {
	r := newRestart(t)
	stop := r.pressOrg("org")
	must(t, r.rows.InTenant(t.Context(), "tenant-a", func(tx *authorityrows.Tx) error {
		_, err := tx.SQL().Exec(`INSERT INTO authority_stops (tenant_id, stop_id, scope_kind, scope_key, reason, issued_by)
			SELECT s.tenant_id, ('00000000-0000-7000-8000-' || lpad(n::text, 12, '0'))::uuid, s.scope_kind, s.scope_key, 'flood', s.issued_by
			FROM authority_stops s, generate_series(1, $1) n`, authorityrows.MaxLiftedStops+4)
		return err
	}))
	for i, left := range []int{5, 0} {
		asked, err := r.ask(fmt.Sprint("start-", i), stop, adminProvision)
		must(t, err)
		a := asked.GetAttempt()
		_, err = r.approveAsOwner(a, r.owner, nil, false, fmt.Sprint("owner-", i))
		must(t, err)
		if got := r.dispatch(a.GetAttemptId()); got.GetOutcome() != gatewayv1.EffectOutcome_EFFECT_OUTCOME_SUCCEEDED {
			t.Fatalf("lift %d: Dispatch = %s %s %q", i, got.GetState(), got.GetOutcome(), got.GetReasonCode())
		}
		if n := r.active(); n != left {
			t.Fatalf("%d stops are active after lift %d, want %d", n, i, left)
		}
		stop = "00000000-0000-7000-8000-000000001004"
	}
	r.wantWork("started again", "after", true)
}

// An attempt that an older gateway stored reads as one that must be asked again,
// not as an outage.
func TestPostgresALiftOfTheFirstVersionIsAskedAgain(t *testing.T) {
	r := newRestart(t)
	stop := r.pressOrg("org")
	asked, err := r.ask("start", stop, adminProvision)
	must(t, err)
	a := asked.GetAttempt()
	r.asSchemaOwner(`UPDATE authority_attempt_contents SET arguments = convert_to('{"schema":"helm.authority.lift.v1","stop_id":"' || $2 || '"}', 'UTF8') WHERE attempt_id = $1`, a.GetAttemptId(), stop)
	_, err = r.approveAsOwner(a, r.owner, nil, false, "owner")
	wantRPCError(t, "the approval of the first version", err, connect.CodeFailedPrecondition, contracts.ReasonSchemaViolation)
	if n := r.active(); n != 1 {
		t.Fatalf("%d stops are active, want 1", n)
	}
}

// A lift whose answer was lost is read back from the ledger: only the attempt
// that ended the stops has succeeded.
func TestPostgresALiftIsReadBackByItsOwnAttempt(t *testing.T) {
	r := newRestart(t)
	asked, err := r.ask("start", r.pressOrg("stop"), adminProvision)
	must(t, err)
	a := asked.GetAttempt()
	content, err := r.effects.GetAttemptContent(t.Context(), withToken(&gatewayv1.GetAttemptContentRequest{AttemptId: a.GetAttemptId()}, r.token("tenant-a", adminOwner, ScopeRead)))
	must(t, err)
	adapter, err := lift.New(r.rows)
	must(t, err)
	observe := func(attempt string) adapters.ObserveResult {
		return adapter.Observe(t.Context(), nil, adapters.Effect{EffectType: a.GetEffectType(), Target: a.GetTarget(), Arguments: content.Msg.GetArguments(),
			Invocation: &adapters.Invocation{TenantID: "tenant-a", AttemptID: attempt}})
	}
	if got := observe(a.GetAttemptId()); got.Outcome != adapters.OutcomeFailed || !got.Absent {
		t.Fatalf("read back before the dispatch = %+v", got)
	}

	// The database fails: nobody knows whether the stops ended.
	failed, cancel := context.WithCancel(t.Context())
	cancel()
	digest := sha256.Sum256(content.Msg.GetArguments())
	if got := adapter.Dispatch(failed, nil, adapters.Effect{EffectType: a.GetEffectType(), Target: a.GetTarget(), Arguments: content.Msg.GetArguments(),
		Invocation: &adapters.Invocation{TenantID: "tenant-a", AttemptID: a.GetAttemptId(), RequesterPrincipalID: adminProvision}}, digest[:]); got.Status != adapters.DispatchIndefinite {
		t.Fatalf("Dispatch without a database = %+v", got)
	}

	// A dispatch lost its connection and is still committing: the read-back waits.
	var pid int
	read := make(chan adapters.ObserveResult, 1)
	rollback := errors.New("the transaction ends")
	err = r.rows.InTenant(t.Context(), "tenant-a", func(tx *authorityrows.Tx) error {
		if err := tx.SQL().QueryRow(`UPDATE authority_stops SET lift_attempt_id = NULL WHERE lifted_at IS NULL RETURNING pg_backend_pid()`).Scan(&pid); err != nil {
			return err
		}
		go func() { read <- observe(a.GetAttemptId()) }()
		for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
			var waits bool
			if err := r.schemaOwner.QueryRow(`SELECT EXISTS (SELECT 1 FROM pg_locks WHERE NOT granted AND $1 = ANY (pg_blocking_pids(pid)))`, pid).Scan(&waits); err != nil {
				return err
			}
			if waits {
				return rollback
			}
		}
		return errors.New("the read-back did not wait")
	})
	if !errors.Is(err, rollback) {
		t.Fatal(err)
	}
	if got := <-read; got.Outcome != adapters.OutcomeFailed || !got.Absent {
		t.Fatalf("read back after the transaction = %+v", got)
	}
	_, err = r.approveAsOwner(a, r.owner, nil, false, "owner")
	must(t, err)
	r.dispatch(a.GetAttemptId())
	if got := observe(a.GetAttemptId()); got.Outcome != adapters.OutcomeSucceeded {
		t.Fatalf("read back after the dispatch = %+v", got)
	}
	if got := observe("0192f0c4-7a1e-7c3b-9d2a-000000000000"); got.Outcome != adapters.OutcomeFailed || !got.Absent {
		t.Fatalf("another attempt's read-back of the same stops = %+v", got)
	}
}

package server

// What a person approved ends when that person is stopped or disabled, also when
// a request waits at that moment (helm-tracker#433; listed in
// scripts/ci/postgres-proofs.txt).
//
// quantum_posture: signs classical RS256 test tokens and ES256 or Ed25519 test
// assertions; no post-quantum claim.

import (
	"context"
	"database/sql"
	"errors"
	"maps"
	"net/url"
	"os"
	"slices"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/internal/testkit/passkey"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/contracts"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters/provision"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters/reassignment"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/effectargs"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/kernel/authority/authorityrows"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/kernel/authority/mandates"
	gatewayv1 "github.com/Mindburn-Labs/helm-ai-kernel/sdk/go/gen/helm/gateway/v1"
)

// pool is another connection pool of the runtime role on the same schema.
func (a *attack) pool(open int) *sql.DB {
	a.t.Helper()
	var schema, role string
	must(a.t, a.schemaOwner.QueryRow(`SELECT current_schema()`).Scan(&schema))
	must(a.t, a.runtime.QueryRow(`SELECT current_user`).Scan(&role))
	u, err := url.Parse(os.Getenv("HELM_TEST_POSTGRES_URL"))
	must(a.t, err)
	q := u.Query()
	q.Set("search_path", schema)
	u.RawQuery, u.User = q.Encode(), url.UserPassword(role, "gateway-probe")
	db, err := sql.Open("postgres", u.String())
	must(a.t, err)
	db.SetMaxOpenConns(open)
	a.t.Cleanup(func() { _ = db.Close() })
	return db
}

// holds begins a transaction of the schema owner that has run statement.
func (a *attack) holds(statement string, args ...any) *sql.Tx {
	a.t.Helper()
	tx, err := a.schemaOwner.BeginTx(context.Background(), nil)
	must(a.t, err)
	a.t.Cleanup(func() { _ = tx.Rollback() })
	_, err = tx.Exec(statement, args...)
	must(a.t, err)
	return tx
}

func (a *attack) until(what string, ok func() bool) {
	a.t.Helper()
	for end := time.Now().Add(90 * time.Second); !ok(); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			a.t.Fatalf("control: %s did not come about", what)
		}
	}
}

func (a *attack) stopsTenant() {
	a.t.Helper()
	_, err := a.effects.Stop(a.t.Context(), withToken(&gatewayv1.StopRequest{IdempotencyKey: "stop-all",
		ScopeKind: gatewayv1.StopScopeKind_STOP_SCOPE_KIND_TENANT, Reason: "the owner stops"},
		a.mint("tenant-a", adminOwner, ScopeStop, bound("helm_stop", map[string]string{"idempotency_key": "stop-all", "scope_kind": "tenant", "scope_key": ""}))))
	must(a.t, err)
}

// withoutSecond is a plan that disables the second human.
func (a *attack) withoutSecond() []byte {
	return a.seatPlan(effectargs.AuthorityProvision, a.appliedDigest(), "without-second", func(doc object) {
		doc["disable_principals"] = []string{secondHuman}
	})
}

// An owner stops or disables a person whose passkey is in the wrong hands. What
// that person approved a moment before is not sent: neither an act nor a plan
// that enrols another passkey.
func TestPostgresAnApprovalEndsWithItsPerson(t *testing.T) {
	for _, c := range []struct {
		name     string
		withdraw func(*attack)
		reason   contracts.ReasonCode
	}{
		{"stopped", func(a *attack) { a.stopsPrincipal(secondHuman) }, contracts.ReasonEmergencyStopFenced},
		{"disabled", func(a *attack) { a.ownerApplies("without-second", a.withoutSecond()) }, contracts.ReasonPrincipalInactive},
	} {
		t.Run(c.name, func(t *testing.T) {
			a := newAttack(t)
			second := a.addSecond()
			accomplice := passkey.New(t, passkey.ES256, ownerRPID)
			plan := a.proposePlan("persist", a.seatPlan(effectargs.AuthorityProvision, a.appliedDigest(), "persist", lists(withCredential("usr_accomplice", false, accomplice))))
			publish := a.asAgent(request("publish", probePublish, "vendor-1", 0, 0))
			owners := a.asAgent(request("owners", probePublish, "vendor-1", 0, 0))
			for _, waiting := range []*gatewayv1.EffectAttempt{plan, publish} {
				got, err := a.approves("tenant-a", secondHuman, waiting, second.Assert(t, a.challengeOf(waiting, secondHuman)))
				must(t, err)
				a.wantState("approved before", got, "ADMITTED", "")
			}
			_, err := a.approveAsOwner(owners, a.owner, nil, false, a.nextJTI())
			must(t, err)

			c.withdraw(a)
			for what, approved := range map[string]*gatewayv1.EffectAttempt{"the plan": plan, "the act": publish} {
				got, err := a.dispatch("tenant-a", approved.GetAttemptId())
				must(t, err)
				a.wantState(what+" that the person approved", got, "CANCELLED", c.reason)
			}
			if n := a.hands.count(); n != 0 {
				t.Errorf("%d effects were sent", n)
			}
			// Known good: what the owner approved before is still sent.
			got, err := a.dispatch("tenant-a", owners.GetAttemptId())
			must(t, err)
			if got.GetOutcome() != gatewayv1.EffectOutcome_EFFECT_OUTCOME_SUCCEEDED {
				t.Errorf("the act the owner approved = %s %q", got.GetState(), got.GetReasonCode())
			}
		})
	}
}

// An approval and a press for a connect link read who is active, and then wait
// for the plan that disables their person. Neither counts after it.
func TestPostgresAPersonDisabledMeanwhileDecidesNothing(t *testing.T) {
	a := newAttack(t)
	a.offerAccounts()
	second := a.addSecond()
	publish := a.asAgent(request("publish", probePublish, "vendor-1", 0, 0))
	assertion, press := second.Assert(t, a.challengeOf(publish, secondHuman)), pressed(t, second, secondHuman, nil)

	// The plan that disables the person holds that row until it commits.
	plan := a.holds(`UPDATE authority_principals SET status = 'disabled', version = version + 1 WHERE tenant_id = 'tenant-a' AND principal_id = $1`, secondHuman)
	approved, linked := make(chan error, 1), make(chan error, 1)
	go func() { _, err := a.approves("tenant-a", secondHuman, publish, assertion); approved <- err }()
	a.waitsBehind(plan, approved)
	must(t, plan.Commit())
	wantRPCError(t, "the approval", <-approved, connect.CodePermissionDenied, contracts.ReasonInsufficientPrivilege)
	a.wantEscalated("the act", publish.GetAttemptId())

	_, err := a.schemaOwner.Exec(`UPDATE authority_principals SET status = 'active', version = version + 1 WHERE tenant_id = 'tenant-a' AND principal_id = $1`, secondHuman)
	must(t, err)
	plan = a.holds(`UPDATE authority_principals SET status = 'disabled', version = version + 1 WHERE tenant_id = 'tenant-a' AND principal_id = $1`, secondHuman)
	go func() { _, err := a.askLink(press); linked <- err }()
	a.waitsBehind(plan, linked)
	must(t, plan.Commit())
	wantRPCError(t, "the connect link", <-linked, connect.CodePermissionDenied, contracts.ReasonInsufficientPrivilege)
	if n := a.links("tenant-a", "PENDING"); n != 0 {
		t.Errorf("%d links are open", n)
	}
}

// An approval has a last moment. A request that began before it and waited for a
// lock is judged when the lock is its own. The same holds for a permit.
func TestPostgresAnApprovalThatWaitedPastItsWindowIsRefused(t *testing.T) {
	a := newAttack(t)
	req := request("publish", probePublish, "vendor-1", 0, 0)
	req.ApprovalExpiresAt = timestamppb.New(time.Now().Add(6 * time.Second))
	publish := a.asAgent(req)
	assertion := a.owner.Assert(t, a.challengeOf(publish, adminOwner))
	act := a.holds(`SELECT 1 FROM authority_effect_attempts WHERE attempt_id = $1 FOR UPDATE`, publish.GetAttemptId())
	done := make(chan error, 1)
	go func() { _, err := a.approves("tenant-a", adminOwner, publish, assertion); done <- err }()
	a.waitsBehind(act, done)
	ends := publish.GetPendingApproval().GetExpiresAt().AsTime()
	a.until("the end of the window", func() (over bool) {
		must(t, a.schemaOwner.QueryRow(`SELECT clock_timestamp() > $1::timestamptz`, ends).Scan(&over))
		return over
	})
	must(t, act.Rollback())
	wantRPCError(t, "an approval after the window", <-done, connect.CodeFailedPrecondition, contracts.ReasonApprovalTimeout)
	a.wantEscalated("the act", publish.GetAttemptId())

	paid := a.asAgent(request("paid", probePay, "vendor-1", 25, 25))
	a.wantState("a payment", paid, "ADMITTED", "")
	_, err := a.schemaOwner.Exec(`UPDATE authority_permits SET expires_at = clock_timestamp() + interval '4 seconds' WHERE attempt_id = $1`, paid.GetAttemptId())
	must(t, err)
	act = a.holds(`SELECT 1 FROM authority_principals WHERE tenant_id = 'tenant-a' AND principal_id = $1 FOR UPDATE`, attackAgent)
	go func() { _, err := a.dispatch("tenant-a", paid.GetAttemptId()); done <- err }()
	a.waitsBehind(act, done)
	a.until("the end of the permit", func() (over bool) {
		must(t, a.schemaOwner.QueryRow(`SELECT clock_timestamp() > expires_at FROM authority_permits WHERE attempt_id = $1`, paid.GetAttemptId()).Scan(&over))
		return over
	})
	must(t, act.Rollback())
	must(t, <-done)
	got, err := get2(a.adminWire, paid.GetAttemptId(), a.mint("tenant-a", adminOwner, ScopeRead))
	must(t, err)
	a.wantState("a permit that was used after its end", got, "CANCELLED", contracts.ReasonPermitExpired)
	if n := a.hands.count(); n != 0 {
		t.Errorf("%d effects were sent", n)
	}
}

// A plan or a reassignment grant that is claimed waits for a connection. When
// the stop of the tenant, of whoever asked for it or of the person who approved
// it has answered by then, or that person is disabled, it is not applied,
// whatever it changes. A stop that is on its way has its turn first.
func TestPostgresNothingClaimedIsAppliedAfterAStop(t *testing.T) {
	disabled := func(a *attack) {
		_, err := a.schemaOwner.Exec(`UPDATE authority_principals SET status = 'disabled', version = version + 1 WHERE tenant_id = 'tenant-a' AND principal_id = $1`, secondHuman)
		must(a.t, err)
	}
	second := func(a *attack) { a.stopsPrincipal(secondHuman) }
	requester := func(a *attack) { a.stopsPrincipal(adminProvision) }
	for _, c := range []struct {
		name, what string
		withdraw   func(*attack) // nil: a stop is on its way
		reason     contracts.ReasonCode
	}{
		{"nothing happens", "plan", func(*attack) {}, ""},
		{"the tenant is stopped", "plan", (*attack).stopsTenant, contracts.ReasonEmergencyStopFenced},
		{"the requester is stopped", "plan", requester, contracts.ReasonEmergencyStopFenced},
		{"the approver is stopped", "plan", second, contracts.ReasonEmergencyStopFenced},
		{"the approver is disabled", "plan", disabled, contracts.ReasonPrincipalInactive},
		{"a stop is on its way", "plan", nil, contracts.ReasonEmergencyStopFenced},
		{"nothing happens", "grant", func(*attack) {}, ""},
		{"the requester is stopped", "grant", requester, contracts.ReasonEmergencyStopFenced},
		{"the approver is stopped", "grant", second, contracts.ReasonEmergencyStopFenced},
		{"the approver is disabled", "grant", disabled, contracts.ReasonPrincipalInactive},
		{"a stop is on its way", "grant", nil, contracts.ReasonEmergencyStopFenced},
	} {
		t.Run(c.what+"/"+c.name, func(t *testing.T) {
			a := newAttack(t)
			second := a.addSecond()
			applying := a.pool(1)
			var err error
			a.adapter, err = provision.New(applying)
			must(t, err)
			installer, err := reassignment.New(applying)
			must(t, err)
			a.serve(true, installer)

			var asked *gatewayv1.EffectAttempt
			if c.what == "grant" {
				asked = a.grant(1)
			} else {
				// It keeps every mandate and adds one human with a passkey.
				accomplice := passkey.New(t, passkey.ES256, ownerRPID)
				asked = a.proposePlan("wide", a.seatPlan(effectargs.AuthorityProvision, a.appliedDigest(), "wide", lists(withCredential("usr_accomplice", false, accomplice))))
			}
			_, err = a.approves("tenant-a", secondHuman, asked, second.Assert(t, a.challengeOf(asked, secondHuman)))
			must(t, err)

			busy, err := applying.BeginTx(t.Context(), nil)
			must(t, err)
			defer func() { _ = busy.Rollback() }()
			var got *gatewayv1.EffectAttempt
			done := make(chan error, 1)
			token := a.mint("tenant-a", testActor, ScopeExecute, workload)
			go func() {
				resp, err := a.effects.Dispatch(context.WithoutCancel(t.Context()), withToken(&gatewayv1.DispatchRequest{AttemptId: asked.GetAttemptId()}, token))
				if err == nil {
					got = resp.Msg.GetAttempt()
				}
				done <- err
			}()
			a.until("the claim", func() bool {
				var state string
				must(t, a.schemaOwner.QueryRow(`SELECT state FROM authority_effect_attempts WHERE attempt_id = $1`, asked.GetAttemptId()).Scan(&state))
				return state == "DISPATCHING"
			})
			if c.withdraw != nil {
				c.withdraw(a)
				must(t, busy.Rollback())
			} else {
				stop, err := a.schemaOwner.BeginTx(t.Context(), nil)
				must(t, err)
				defer func() { _ = stop.Rollback() }()
				must(t, mandates.TakePlace(t.Context(), stop, "tenant-a"))
				_, err = stop.Exec(`INSERT INTO authority_stops (tenant_id, stop_id, scope_kind, scope_key, reason, issued_by, idempotency_key, request_digest)
					VALUES ('tenant-a', gen_random_uuid(), 'tenant', 'tenant-a', 'stop', $1, 'under-way', sha256('stop'))`, adminOwner)
				must(t, err)
				must(t, busy.Rollback())
				a.waitsBehind(stop, done)
				must(t, stop.Commit())
			}
			must(t, <-done)

			want := gatewayv1.EffectOutcome_EFFECT_OUTCOME_FAILED
			if c.reason == "" {
				want = gatewayv1.EffectOutcome_EFFECT_OUTCOME_SUCCEEDED
			}
			if got.GetOutcome() != want || got.GetReasonCode() != string(c.reason) {
				t.Errorf("it ended %s %s %q, want %s %q", got.GetState(), got.GetOutcome(), got.GetReasonCode(), want, c.reason)
			}
			var applied int
			must(t, a.schemaOwner.QueryRow(`SELECT (SELECT count(*) FROM authority_reassignment_grants)
				+ (SELECT count(*) FROM authority_principals WHERE principal_id = 'usr_accomplice')`).Scan(&applied))
			if (applied == 1) != (c.reason == "") {
				t.Errorf("%d of it applied", applied)
			}
		})
	}
}

// namesOf returns every principal that the records of an attempt name, by the
// column that names it. The columns come from the database, so that one added
// later is one more case.
func (a *attack) namesOf(attemptID string) map[string]string {
	a.t.Helper()
	columns, err := a.schemaOwner.Query(`SELECT table_name, column_name FROM information_schema.columns WHERE table_schema = current_schema()
		AND table_name IN ('authority_effect_attempts', 'authority_approvals', 'authority_permits') AND column_name ~ '_(principal|actor)_id$'`)
	must(a.t, err)
	defer func() { _ = columns.Close() }()
	names := map[string]string{}
	for columns.Next() {
		var table, column, id string
		must(a.t, columns.Scan(&table, &column))
		must(a.t, a.schemaOwner.QueryRow(`SELECT COALESCE((SELECT `+column+` FROM `+table+` WHERE tenant_id = 'tenant-a' AND attempt_id = $1), '')`, attemptID).Scan(&id)) // #nosec G202 -- names of columns
		names[column] = id
	}
	must(a.t, columns.Err())
	return names
}

// Everyone an act's records name can be stopped, and the act with them: who
// asked for it, who approved it, who claims it, and the workload that carried
// each of the three calls. It holds before the claim, and after it until the
// change is applied.
func TestPostgresAStopOfAnyoneAnActNamesHoldsItBack(t *testing.T) {
	// A gateway accepts one workload, and its operator may change which. The one
	// that carried the request is the one that may claim it.
	carriers := map[string]string{"requester_actor_id": "carries-request", "approver_actor_id": "carries-approval", "claimed_by_actor_id": "carries-claim"}
	want := []string{"approver_actor_id", "approver_principal_id", "claimed_by_actor_id", "claimed_by_principal_id", "requester_actor_id", "requester_principal_id"}
	for _, column := range want {
		for _, step := range []string{"approved", "claimed"} {
			t.Run(column+"/"+step, func(t *testing.T) {
				a := newAttack(t)
				second := a.addSecond()
				applying := a.pool(1)
				var err error
				a.adapter, err = provision.New(applying)
				must(t, err)
				must(t, a.rows.InTenant(t.Context(), "tenant-a", func(tx *authorityrows.Tx) error {
					for _, id := range carriers {
						if _, err := tx.UpsertPrincipal(t.Context(), authorityrows.PrincipalSpec{ID: id, Kind: authorityrows.PrincipalService}); err != nil {
							return err
						}
					}
					return nil
				}))
				through := func(column string) {
					a.iss.actor = carriers[column]
					a.serve(true)
				}
				plan := a.seatPlan(effectargs.AuthorityProvision, a.appliedDigest(), "wide", lists(withCredential("usr_accomplice", false, passkey.New(t, passkey.ES256, ownerRPID))))
				through("requester_actor_id")
				asked := a.proposePlan("wide", plan)
				through("approver_actor_id")
				_, err = a.approves("tenant-a", secondHuman, asked, second.Assert(t, a.challengeOf(asked, secondHuman)))
				must(t, err)

				stop := func() {
					names := a.namesOf(asked.GetAttemptId())
					if got := slices.Sorted(maps.Keys(names)); !slices.Equal(got, want) {
						t.Fatalf("the records name principals in %v, and this test stops %v", got, want)
					}
					if step == "approved" { // nobody has claimed it yet
						names["claimed_by_principal_id"], names["claimed_by_actor_id"] = carriers["requester_actor_id"], carriers["claimed_by_actor_id"]
					}
					if names[column] == "" {
						t.Fatal("the column names nobody")
					}
					a.stopsPrincipal(names[column])
				}
				if step == "approved" {
					stop()
				}
				busy, err := applying.BeginTx(t.Context(), nil)
				must(t, err)
				defer func() { _ = busy.Rollback() }()
				var got *gatewayv1.EffectAttempt
				done := make(chan error, 1)
				through("claimed_by_actor_id")
				token := a.mint("tenant-a", carriers["requester_actor_id"], ScopeExecute)
				go func() {
					resp, err := a.effects.Dispatch(context.WithoutCancel(t.Context()), withToken(&gatewayv1.DispatchRequest{AttemptId: asked.GetAttemptId()}, token))
					if err == nil {
						got = resp.Msg.GetAttempt()
					}
					done <- err
				}()
				if step == "claimed" {
					a.until("the claim", func() bool {
						var state string
						must(t, a.schemaOwner.QueryRow(`SELECT state FROM authority_effect_attempts WHERE attempt_id = $1`, asked.GetAttemptId()).Scan(&state))
						return state == "DISPATCHING"
					})
					stop()
				}
				must(t, busy.Rollback())
				must(t, <-done)
				unclaimed := got.GetState() == gatewayv1.EffectAttemptState_EFFECT_ATTEMPT_STATE_CANCELLED
				if unclaimed != (step == "approved") || got.GetReasonCode() != string(contracts.ReasonEmergencyStopFenced) {
					t.Errorf("it ended %s %q", got.GetState(), got.GetReasonCode())
				}
				if _, err := a.stored("tenant-a", "usr_accomplice"); !errors.Is(err, authorityrows.ErrNotFound) {
					t.Errorf("it was applied (%v)", err)
				}
			})
		}
	}
}

// revokes disconnects a connection, or ends the open link with that id.
func (a *attack) revokes(id string) *gatewayv1.Connection {
	a.t.Helper()
	resp, err := a.client.RevokeConnection(a.t.Context(), withToken(&gatewayv1.RevokeConnectionRequest{ConnectionId: id},
		a.mint("tenant-a", adminProvision, ScopeProvision, workload)))
	must(a.t, err)
	return resp.Msg.GetConnection()
}

// A connect link is good for minutes. It ends with a stop of the tenant, with the
// person who pressed for it, and when the account is disconnected; whoever may
// disconnect also sees it and ends it by its own id. An account comes back only by
// another press.
func TestPostgresAConnectLinkEndsWithWhatAllowedIt(t *testing.T) {
	for name, withdraw := range map[string]func(a *attack, open *gatewayv1.CreateConnectLinkResponse, connected string){
		"the tenant is stopped": func(a *attack, _ *gatewayv1.CreateConnectLinkResponse, _ string) { a.stopsTenant() },
		"the person is stopped": func(a *attack, _ *gatewayv1.CreateConnectLinkResponse, _ string) { a.stopsPrincipal(secondHuman) },
		"the person is disabled": func(a *attack, _ *gatewayv1.CreateConnectLinkResponse, _ string) {
			a.ownerApplies("without-second", a.withoutSecond())
		},
		"the account is disconnected": func(a *attack, _ *gatewayv1.CreateConnectLinkResponse, connected string) {
			a.revokes(connected)
		},
		"the link is ended": func(a *attack, open *gatewayv1.CreateConnectLinkResponse, _ string) {
			listed, err := a.client.ListConnections(a.t.Context(), withToken(&gatewayv1.ListConnectionsRequest{}, a.mint("tenant-a", adminOwner, ScopeRead)))
			must(a.t, err)
			var shown *gatewayv1.Connection
			for _, c := range listed.Msg.GetConnections() {
				if c.GetConnectionId() == open.GetConnectionId() {
					shown = c
				}
			}
			if len(listed.Msg.GetConnections()) != 2 || shown == nil || shown.GetConnectedAt() != nil || shown.GetRevokedAt() != nil {
				a.t.Fatalf("the open link is not listed as one: %+v", listed.Msg)
			}
			for range 2 { // it may be repeated
				if ended := a.revokes(open.GetConnectionId()); ended.GetRevokedAt() == nil || ended.GetConnectedAt() != nil || !ended.GetRevokedAtProvider() {
					a.t.Fatalf("the ended link = %+v", ended)
				}
			}
		},
	} {
		for _, late := range []bool{false, true} {
			when := "before the browser is back"
			if late {
				when = "while the provider answers"
			}
			t.Run(name+"/"+when, func(t *testing.T) {
				a := newAttack(t)
				provider := &slowAccounts{asked: make(chan struct{}, 2), answer: make(chan struct{}, 2)}
				a.offerAccountsAt(provider)
				second := a.addSecond()
				provider.answer <- struct{}{}
				first, err := a.askLink(pressed(t, a.owner, adminOwner, nil))
				must(t, err)
				connected, err := a.complete(first, "acme")
				must(t, err)
				<-provider.asked
				open, err := a.askLink(pressed(t, second, secondHuman, nil))
				must(t, err)

				if !late {
					withdraw(a, open, connected)
					provider.answer <- struct{}{}
				}
				type completed struct {
					id  string
					err error
				}
				done := make(chan completed, 1)
				go func() { id, err := a.complete(open, "globex"); done <- completed{id, err} }()
				if late {
					<-provider.asked
					if name != "the link is ended" {
						withdraw(a, open, connected)
					} else {
						a.revokes(open.GetConnectionId())
					}
					provider.answer <- struct{}{}
				}
				if got := <-done; got.err == nil {
					t.Fatalf("the account was connected as %s", got.id)
				}
				if !late && len(provider.asked) != 0 {
					t.Fatal("the provider was asked to grant what nobody may connect any more")
				}
				if n := a.links("tenant-a", "CONNECTED"); (n == 0) != (name == "the account is disconnected") {
					t.Fatalf("%d accounts are connected", n)
				}
				if name != "the account is disconnected" {
					return
				}
				// Known good: another press brings it back, and the call that tells
				// the provider once more does not end that link.
				again, err := a.askLink(pressed(t, second, secondHuman, nil))
				must(t, err)
				a.revokes(connected)
				provider.answer <- struct{}{}
				_, err = a.complete(again, "acme")
				must(t, err)
			})
		}
	}
}

// Under a stop of the tenant a press makes no link. It is not used up, and makes
// one when the stop is over.
func TestPostgresAStoppedTenantConnectsNoAccount(t *testing.T) {
	a := newAttack(t)
	a.offerAccounts()
	press := pressed(t, a.owner, adminOwner, nil)
	a.stopsTenant()
	_, err := a.askLink(press)
	wantRPCError(t, "a link under a stop of the tenant", err, connect.CodePermissionDenied, contracts.ReasonEmergencyStopFenced)
	_, err = a.schemaOwner.Exec(`UPDATE authority_stops SET lifted_at = now(), lift_requested_by = $1, lift_approved_by = $2`, adminProvision, adminOwner)
	must(t, err)
	_, err = a.askLink(press)
	must(t, err)
}

// With the setting off the service token alone makes a link. A service that is
// stopped makes none; a link that it made before still connects.
func TestPostgresAStoppedServiceMakesNoLink(t *testing.T) {
	a := newAttack(t)
	a.offerAccounts()
	a.serve(false)
	_, err := a.askLink(linkRequest())
	must(t, err)
	a.stopsPrincipal(adminProvision)
	_, err = a.askLink(linkRequest())
	wantRPCError(t, "a link asked for by a stopped service", err, connect.CodePermissionDenied, contracts.ReasonEmergencyStopFenced)
}

// What connects an account waits for a stop, as an act does. One tenant whose
// requests wait leaves the others connections.
func TestPostgresConnectLinksThatWaitLeaveOthersConnections(t *testing.T) {
	a := newAttack(t)
	a.offerAccounts()
	stop, err := a.schemaOwner.BeginTx(t.Context(), nil)
	must(t, err)
	defer func() { _ = stop.Rollback() }()
	must(t, mandates.TakePlace(t.Context(), stop, "tenant-a"))
	var pid int
	must(t, stop.QueryRow(`SELECT pg_backend_pid()`).Scan(&pid))
	waiting := func() (n int) {
		must(t, a.schemaOwner.QueryRow(`SELECT count(*) FROM pg_stat_activity WHERE $1 = ANY(pg_blocking_pids(pid))`, pid).Scan(&n))
		return n
	}
	ctx, cancel := context.WithCancel(t.Context())
	var asking sync.WaitGroup
	defer asking.Wait()
	defer cancel()
	for range 24 {
		token := a.mint("tenant-a", adminProvision, ScopeProvision, workload)
		req := pressed(t, a.owner, adminOwner, nil)
		asking.Go(func() { _, _ = a.client.CreateConnectLink(ctx, withToken(req, token)) })
	}
	a.until("sixteen requests that wait", func() bool { return waiting() >= 16 })
	time.Sleep(500 * time.Millisecond) // the others would reach the database by now
	if n := waiting(); n != 16 {
		t.Errorf("%d requests of one tenant wait on connections of their own, want 16", n)
	}
}

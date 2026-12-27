package server

// What the issuer key did before HELM_GATEWAY_OWNER_ASSERTION_REQUIRED was on,
// against the gateway that has it on, and a gateway without it beside one that
// has it (helm-tracker#433; listed in scripts/ci/postgres-proofs.txt).
//
// quantum_posture: signs classical RS256 test tokens and ES256 or Ed25519 test
// assertions; no post-quantum claim.

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"connectrpc.com/connect"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/internal/testkit/passkey"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/contracts"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters/provision"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/admission"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/effectargs"
	gatewayv1 "github.com/Mindburn-Labs/helm-ai-kernel/sdk/go/gen/helm/gateway/v1"
)

// lists adds an entry to a plan's principals.
func lists(entry object) func(object) {
	return func(doc object) { doc["principals"] = append(doc["principals"].([]object), entry) }
}

// budget sets what the engineer's seat may spend.
func budget(cents int) func(object) {
	return func(doc object) { doc["limits"].([]object)[0]["value"] = cents }
}

// issuerApplies applies a plan that the issuer alone approves, with a step-up
// proof it signed: possible only while the setting is off.
func (a *attack) issuerApplies(base, key string, edit ...func(object)) string {
	a.t.Helper()
	plan := a.proposePlan(key, a.seatPlan(effectargs.AuthorityProvision, base, key, edit...))
	_, err := a.approveAsOwner(plan, nil, nil, true, a.nextJTI())
	must(a.t, err)
	got, err := a.dispatch("tenant-a", plan.GetAttemptId())
	must(a.t, err)
	if got.GetOutcome() != gatewayv1.EffectOutcome_EFFECT_OUTCOME_SUCCEEDED {
		a.t.Fatalf("control: the issuer's plan %s = %s %q", key, got.GetState(), got.GetReasonCode())
	}
	return plan.GetAttemptId()
}

// leftByTheIssuer gives person the passkey as a gateway before this one let the
// issuer alone enrol it: under a plan the issuer approved with no passkey. This
// gateway refuses that plan where a person has a passkey already, but a database
// that it upgrades may hold such a row.
func (a *attack) leftByTheIssuer(person string, ensureOnly bool, key *passkey.Authenticator) {
	a.t.Helper()
	entry := object{"id": person, "kind": "human", "ensure_only": true}
	if !ensureOnly {
		entry = object{"id": person, "kind": "human", "external_subject": object{"system": "helm-control-plane", "id": person}}
	}
	a.plants(key, person, a.issuerApplies(a.appliedDigest(), "enrol", lists(entry)))
}

// A passkey that the issuer alone enrolled while the setting was off has no
// power once it is on: no person pressed anything for it. It approves no plan
// and no act, and connects no account. The same holds for a passkey that such a
// passkey enrolled.
func TestPostgresAPasskeyNoPersonEnrolledApprovesNothing(t *testing.T) {
	for _, c := range []struct {
		name, as string
		enrol    func(a *attack, mine *passkey.Authenticator)
	}{
		{"a second passkey for the owner", adminOwner, func(a *attack, mine *passkey.Authenticator) {
			a.leftByTheIssuer(adminOwner, true, mine)
		}},
		{"a human of the issuer's own", "usr_mallory", func(a *attack, mine *passkey.Authenticator) {
			a.leftByTheIssuer("usr_mallory", false, mine)
		}},
		{"a passkey that the issuer's own passkey enrolled", adminOwner, func(a *attack, mine *passkey.Authenticator) {
			first := passkey.New(a.t, passkey.ES256, ownerRPID)
			a.leftByTheIssuer("usr_mallory", false, first)
			plan := a.proposePlan("next", a.seatPlan(effectargs.AuthorityProvision, a.appliedDigest(), "next", lists(withCredential(adminOwner, true, mine))))
			_, err := a.approves("tenant-a", "usr_mallory", plan, first.Assert(a.t, a.challengeOf(plan, "usr_mallory")))
			must(a.t, err)
			_, err = a.dispatch("tenant-a", plan.GetAttemptId())
			must(a.t, err)
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			a := newAttack(t)
			mine := passkey.New(t, passkey.ES256, ownerRPID)
			a.serve(false)
			c.enrol(a, mine)
			if n := a.credentials("tenant-a", "plan"); n == 0 {
				t.Fatal("control: the passkey is not enrolled")
			}

			a.serve(true)
			applied := a.appliedDigest()
			wide := a.proposePlan("wide", a.seatPlan(effectargs.AuthorityProvision, applied, "wide", budget(1_000_000)))
			publish := a.asAgent(request("publish", probePublish, "vendor-1", 0, 0))
			for what, attempt := range map[string]*gatewayv1.EffectAttempt{"a wider plan": wide, "a high-risk act": publish} {
				_, err := a.approves("tenant-a", c.as, attempt, mine.Assert(t, a.challengeOf(attempt, c.as)))
				wantRPCError(t, what+" approved with it", err, connect.CodePermissionDenied, contracts.ReasonOwnerAssertionRequired)
				a.wantEscalated(what, attempt.GetAttemptId())
			}
			a.offerAccounts()
			_, err := a.askLink(pressed(t, mine, c.as, nil))
			wantRPCError(t, "an account connected with it", err, connect.CodePermissionDenied, contracts.ReasonOwnerAssertionRequired)

			// Known good: the owner's genesis passkey, and one that it enrolled.
			next := passkey.New(t, passkey.EdDSA, ownerRPID)
			got, err := a.approveAsOwner(publish, a.owner, nil, false, a.nextJTI())
			must(t, err)
			a.wantState("the act, approved by the owner", got, "ADMITTED", "")
			a.ownerApplies("owners-next", a.seatPlan(effectargs.AuthorityProvision, applied, "owners-next", lists(withCredential(adminOwner, true, next))))
			second := a.asAgent(request("publish-2", probePublish, "vendor-1", 0, 0))
			got, err = a.approves("tenant-a", adminOwner, second, next.Assert(t, a.challengeOf(second, adminOwner)))
			must(t, err)
			a.wantState("an act, approved with the passkey the owner enrolled", got, "ADMITTED", "")
		})
	}
}

// A tenant founded before a genesis enrolled a passkey has none that counts. The
// operator lists its passkeys and confirms the owner's by its id; from then on it
// counts, and so does one that it enrols. A passkey the operator did not confirm
// stays without power.
func TestPostgresTheOperatorConfirmsTheOwnersPasskey(t *testing.T) {
	h := &hands{}
	a := &attack{adminWire: newAdminWireWith(t, false, h), hands: h, owner: passkey.New(t, passkey.ES256, ownerRPID), opened: time.Now()}
	_, err := a.ensure("tenant-a", serviceSpec(adminProvision), serviceSpec(testActor), humanSpec(adminOwner, adminOwner))
	must(t, err)
	mine := passkey.New(t, passkey.ES256, ownerRPID)
	// One plan, while no person has a passkey: the only time the issuer may enrol.
	a.issuerApplies("", "v1", lists(withCredential(adminOwner, true, a.owner)), lists(withCredential("usr_mallory", false, mine)))

	a.serve(true)
	approve := func(key, as string, with *passkey.Authenticator) error {
		attempt := a.asAgent(request(key, probePublish, "vendor-1", 0, 0))
		_, err := a.approves("tenant-a", as, attempt, with.Assert(t, a.challengeOf(attempt, as)))
		return err
	}
	unconfirmed := func(want ...*passkey.Authenticator) {
		t.Helper()
		got, err := admission.UnconfirmedPasskeys(t.Context(), a.schemaOwner)
		must(t, err)
		ids := map[string]bool{}
		for _, p := range got {
			ids[string(p.CredentialID)] = p.TenantID == "tenant-a"
		}
		if len(got) != len(want) {
			t.Fatalf("%d unconfirmed passkeys, want %d: %+v", len(got), len(want), got)
		}
		for _, k := range want {
			if !ids[string(k.ID)] {
				t.Fatalf("the list does not name passkey %x of tenant-a: %+v", k.ID, got)
			}
		}
	}
	wantRPCError(t, "the owner's passkey before the operator confirms it", approve("before", adminOwner, a.owner), connect.CodePermissionDenied, contracts.ReasonOwnerAssertionRequired)
	unconfirmed(a.owner, mine)

	if _, err := admission.ConfirmPasskey(t.Context(), a.schemaOwner, "tenant-b", a.owner.ID); !errors.Is(err, provision.ErrNoCredential) {
		t.Fatalf("confirming the passkey in another tenant: %v", err)
	}
	for range 2 { // a step that is repeated changes nothing
		whose, err := admission.ConfirmPasskey(t.Context(), a.schemaOwner, "tenant-a", a.owner.ID)
		must(t, err)
		if whose != adminOwner {
			t.Fatalf("confirmed the passkey of %q", whose)
		}
	}
	must(t, approve("after", adminOwner, a.owner))
	next := passkey.New(t, passkey.EdDSA, ownerRPID)
	a.ownerApplies("v3", a.seatPlan(effectargs.AuthorityProvision, a.appliedDigest(), "v3", lists(withCredential(adminOwner, true, next))))
	must(t, approve("next", adminOwner, next))

	unconfirmed(mine)
	wantRPCError(t, "a passkey the operator did not confirm", approve("mallory", "usr_mallory", mine), connect.CodePermissionDenied, contracts.ReasonOwnerAssertionRequired)
}

// beside serves the effect and the admin API of another gateway on the same
// database, with the setting on or off, and returns its service. It has more
// adapters than the attack's own when more names them.
func (a *attack) beside(ownerRequired bool, more ...adapters.Adapter) *admission.Service {
	a.t.Helper()
	svc, err := admission.New(a.runtime, admission.Config{ReceiptSigner: testReceiptSigner, OwnerAssertionRequired: ownerRequired,
		Adapters: append([]adapters.Adapter{a.adapter, a.hands}, more...)})
	must(a.t, err)
	auth := &Authenticator{Validator: a.iss.validator(), Actor: a.iss.actor}
	mux := http.NewServeMux()
	mux.Handle((&Server{Admission: svc, Auth: auth}).Handler())
	mux.Handle((&AdminServer{Rows: a.adapter.Store(), Auth: auth, Admission: svc, Connections: a.connections, OwnerAssertionRequired: ownerRequired}).Handler())
	srv := httptest.NewUnstartedServer(mux)
	srv.EnableHTTP2 = true
	srv.StartTLS()
	a.t.Cleanup(srv.Close)
	a.effects = gatewayv1.NewEffectGatewayServiceClient(srv.Client(), srv.URL, connect.WithGRPC())
	a.client = gatewayv1.NewAuthorityAdminServiceClient(srv.Client(), srv.URL, connect.WithGRPC())
	return svc
}

// serve replaces the gateway by one with the setting on or off, as an operator
// does: turning it off takes the schema owner's step.
func (a *attack) serve(ownerRequired bool, more ...adapters.Adapter) {
	a.t.Helper()
	if !ownerRequired {
		must(a.t, admission.DropPasskeyRequirement(a.t.Context(), a.schemaOwner))
	}
	svc := a.beside(ownerRequired, more...)
	must(a.t, svc.RequireOwnerPasskeys(a.t.Context()))
	must(a.t, svc.CheckPolicy(a.t.Context()))
}

// One gateway with the setting on guards the whole database: another one
// without it, on the same database, is not ready, and proposes, approves, sends
// and connects nothing. What the first one admitted waits for it unharmed.
func TestPostgresAGatewayWithoutTheSettingDoesNothingBesideOneWithIt(t *testing.T) {
	a := newAttack(t)
	a.offerAccounts()
	guarded, admin := a.effects, a.client
	paid := a.asAgent(request("paid", probePay, "vendor-1", 25, 25))
	a.wantState("a payment the guarded gateway admits", paid, "ADMITTED", "")
	wide := a.proposePlan("wide", a.seatPlan(effectargs.AuthorityProvision, a.appliedDigest(), "wide", budget(1_000_000)))
	publish := a.asAgent(request("publish", probePublish, "vendor-1", 0, 0))

	refused := func(what string, err error) {
		t.Helper()
		if err == nil {
			t.Errorf("the gateway without the setting: %s", what)
			return
		}
		wantRPCError(t, what, err, connect.CodeFailedPrecondition, contracts.ReasonAuthorityChanged)
	}
	forgotten := a.beside(false)
	if forgotten.CheckPolicy(t.Context()) == nil {
		t.Error("the gateway without the setting is ready")
	}
	_, err := a.propose(request("more", probePay, "vendor-1", 25, 25), a.mint("tenant-a", attackAgent, ScopePropose))
	refused("admitted a payment", err)
	for what, attempt := range map[string]*gatewayv1.EffectAttempt{"approved a wider plan": wide, "approved a high-risk act": publish} {
		_, err := a.approveAsOwner(attempt, nil, nil, true, a.nextJTI())
		refused(what+" with the issuer's proof", err)
		challenge := admission.OwnerChallengeV1("tenant-a", adminOwner, attempt.GetAttemptId(), attempt.GetPendingApproval().GetApprovalDigest())
		_, err = a.approveAsOwner(attempt, a.owner, challenge, false, a.nextJTI())
		refused(what+" with the owner's passkey", err)
	}
	_, err = a.dispatch("tenant-a", paid.GetAttemptId())
	refused("sent a payment", err)
	for what, ask := range map[string]*gatewayv1.CreateConnectLinkRequest{
		"made a connect link for the issuer alone":     linkRequest(),
		"made a connect link with the owner's passkey": pressed(t, a.owner, adminOwner, nil),
	} {
		_, err = a.askLink(ask)
		refused(what, err)
	}
	// It founds no tenant either: a registrar alone would, and the owner could
	// not any more.
	_, err = a.client.EnsurePrincipals(t.Context(), withToken(&gatewayv1.EnsurePrincipalsRequest{
		Principals: []*gatewayv1.PrincipalSpec{serviceSpec(adminProvision), humanSpec(adminOwner, adminOwner)}}, a.token("tenant-new", adminRegistrar, ScopeProvision)))
	refused("founded a tenant", err)
	if n := a.hands.count(); n != 0 {
		t.Errorf("%d effects were sent", n)
	}

	a.effects, a.client = guarded, admin
	_, err = a.genesis("tenant-new", a.owner, nil, serviceSpec(adminProvision), ownerSpec(adminOwner, a.owner))
	must(t, err)
	got, err := a.dispatch("tenant-a", paid.GetAttemptId())
	must(t, err)
	if got.GetOutcome() != gatewayv1.EffectOutcome_EFFECT_OUTCOME_SUCCEEDED || a.hands.count() != 1 {
		t.Errorf("the payment at the guarded gateway: %s %q, %d sent", got.GetState(), got.GetReasonCode(), a.hands.count())
	}
	for what, attempt := range map[string]*gatewayv1.EffectAttempt{"the plan": wide, "the act": publish} {
		a.wantEscalated(what, attempt.GetAttemptId())
		got, err := a.approveAsOwner(attempt, a.owner, nil, false, a.nextJTI())
		must(t, err)
		a.wantState(what+", approved by the owner at the guarded gateway", got, "ADMITTED", "")
	}
}

// Attempts in flight when the setting is turned on. One that waits needs the
// press after it, and one that was approved without a passkey is not sent.
func TestPostgresAttemptsInFlightAtTheSwitchNeedThePasskey(t *testing.T) {
	a := newAttack(t)
	a.serve(false)
	peer := func(key string) *gatewayv1.EffectAttempt {
		got, err := a.propose(request(key, probeRead, "vendor-1", 0, 0), a.mint("tenant-a", attackPeer, ScopePropose))
		must(t, err)
		return got
	}
	waiting := map[string]*gatewayv1.EffectAttempt{"low": peer("w-low"),
		"medium": a.asAgent(request("w-medium", probePay, "vendor-1", 30, 30)), "high": a.asAgent(request("w-high", probePublish, "vendor-1", 0, 0))}
	approved := map[string]*gatewayv1.EffectAttempt{"low": peer("a-low"),
		"medium": a.asAgent(request("a-medium", probePay, "vendor-1", 30, 30)), "high": a.asAgent(request("a-high", probePublish, "vendor-1", 0, 0))}
	for risk, attempt := range approved {
		got, err := a.approveAsOwner(attempt, nil, nil, risk == "high", a.nextJTI())
		must(t, err)
		a.wantState("control: "+risk+", approved by the issuer with the setting off", got, "ADMITTED", "")
	}
	a.serve(true)
	for risk, attempt := range approved {
		got, err := a.dispatch("tenant-a", attempt.GetAttemptId())
		must(t, err)
		a.wantState(risk+", approved without a passkey before the switch", got, "CANCELLED", contracts.ReasonOwnerAssertionRequired)
	}
	for risk, attempt := range waiting {
		for _, proof := range []bool{false, true} {
			_, err := a.approveAsOwner(attempt, nil, nil, proof, a.nextJTI())
			wantRPCError(t, risk+", proposed before the switch", err, connect.CodePermissionDenied, contracts.ReasonOwnerAssertionRequired)
		}
		got, err := a.approveAsOwner(attempt, a.owner, nil, false, a.nextJTI())
		must(t, err)
		a.wantState("control: "+risk+", with the owner's passkey", got, "ADMITTED", "")
	}
	if n := a.hands.count(); n != 0 {
		t.Fatalf("%d effects were sent", n)
	}
}

// A link that no person pressed for connects nothing once the setting is on. One
// that a person pressed for before the switch still does.
func TestPostgresALinkWithoutAPressEndsWithTheSwitch(t *testing.T) {
	for _, press := range []bool{false, true} {
		t.Run(fmt.Sprintf("pressed=%t", press), func(t *testing.T) {
			a := newAttack(t)
			a.offerAccounts()
			a.serve(false)
			ask := func() *gatewayv1.CreateConnectLinkRequest {
				if press {
					return pressed(t, a.owner, adminOwner, nil)
				}
				return linkRequest()
			}
			control, err := a.askLink(ask())
			must(t, err)
			_, err = a.complete(control, "control")
			must(t, err)
			open, err := a.askLink(ask())
			must(t, err)
			a.serve(true)
			if id, err := a.complete(open, "acme"); (err == nil) != press {
				t.Errorf("connected %q, %v", id, err)
			}
		})
	}
}

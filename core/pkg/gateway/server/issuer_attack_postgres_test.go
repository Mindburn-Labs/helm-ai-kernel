package server

// The owner's passkey against a hostile Control Plane, on the wire and against
// real PostgreSQL 16 (helm-tracker#433; listed in
// scripts/ci/postgres-proofs.txt). The attacker holds the Control Plane's
// issuer key, so it mints any token for any principal, tenant, workspace,
// scope and authorization_details, and it sends every request.
// HELM_GATEWAY_OWNER_ASSERTION_REQUIRED is on. It holds neither the owner's
// passkey, nor the gateway host, nor its database.
//
// Each attack states what an owner approved and tries to do more. The table in
// attack_surface_test.go says, for every route, what this attacker can still
// do and which of these tests shows the limit.
//
// quantum_posture: signs classical RS256 test tokens and ES256 or Ed25519 test
// assertions; no post-quantum claim.

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/internal/testkit/passkey"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/contracts"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/effectargs"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/kernel/authority/authorityrows"
	gatewayv1 "github.com/Mindburn-Labs/helm-ai-kernel/sdk/go/gen/helm/gateway/v1"
)

// The effects the hands perform: a read, a write that spends, and a write of
// high risk.
const (
	probeRead    = "probe.read"
	probePay     = "probe.pay"
	probePublish = "probe.publish"

	probeTarget = "probe/ledger"
	attackAgent = "agt:engineer"
	attackPeer  = "agt:peer"
	attackSeat  = "seat:engineer"
	// attackWork is the case every attack's work belongs to.
	attackWork = "case-1"
)

// hands is an adapter in memory that records what the gateway sent through it.
type hands struct {
	mu   sync.Mutex
	sent []string // the arguments of each dispatch, in order
	// silent: the provider does not say how a call ended.
	silent atomic.Bool
}

// Assess reads what a payment spends and whom it reaches, as a money hand does.
func (*hands) Assess(effect adapters.Effect) (adapters.Assessment, error) {
	var args struct {
		To    string
		Cents int64
	}
	if err := json.Unmarshal(effect.Arguments, &args); err != nil {
		return adapters.Assessment{}, err
	}
	got := adapters.Assessment{Quote: []adapters.Amount{{Unit: "cents", Amount: args.Cents}}}
	if args.To != "" {
		got.Distinct = []adapters.Distinct{{Unit: "recipient", Value: args.To}}
	}
	return got, nil
}

func (*hands) Declarations() []adapters.Declaration {
	args := []byte(`{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object","additionalProperties":false,
		"properties":{"to":{"type":"string"},"cents":{"type":"integer","minimum":0}}}`)
	result := []byte(`{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object","additionalProperties":false,
		"required":["done"],"properties":{"done":{"type":"boolean"}}}`)
	declare := func(effectType string, risk adapters.RiskClass, reversible adapters.Reversibility) adapters.Declaration {
		return adapters.Declaration{EffectType: effectType, RiskClass: risk, Reversible: reversible, Idempotent: adapters.IdempotentNo,
			Observable: adapters.ObservableYes, Mediation: adapters.MediationEnforced, Grantable: true, TargetForm: probeTarget,
			ArgumentSchema: args, ResultSchemaID: effectType + ".result.v1", ResultSchema: result}
	}
	return []adapters.Declaration{
		declare(probeRead, adapters.RiskLow, adapters.ReversibleNotApplicable),
		declare(probePay, adapters.RiskMedium, adapters.ReversibleNo),
		declare(probePublish, adapters.RiskHigh, adapters.ReversibleNo),
	}
}

func (*hands) Prepare(context.Context, adapters.TokenSource, adapters.Effect) (*adapters.Preparation, error) {
	return &adapters.Preparation{}, nil
}

func (h *hands) Dispatch(_ context.Context, _ adapters.TokenSource, effect adapters.Effect, digest []byte) adapters.DispatchResult {
	if r := adapters.CheckPermitDigest(effect.Arguments, digest); r != nil {
		return adapters.DispatchResult{Status: adapters.DispatchNotSent, Reason: r.Reason}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.sent = append(h.sent, string(effect.Arguments))
	return adapters.DispatchResult{Status: adapters.DispatchSent}
}

func (h *hands) Observe(_ context.Context, _ adapters.TokenSource, effect adapters.Effect) adapters.ObserveResult {
	if h.silent.Load() {
		return adapters.ObserveResult{Outcome: adapters.OutcomeUnknown, Reason: contracts.ReasonProviderError}
	}
	a, err := adapters.NewJSONResult(effect.EffectType+".result.v1", []byte(`{"done":true}`))
	if err != nil {
		return adapters.ObserveResult{Outcome: adapters.OutcomeUnknown, Reason: contracts.ReasonProviderError}
	}
	return adapters.ObserveResult{Outcome: adapters.OutcomeSucceeded, Observation: &adapters.Observation{Source: "probe.readback",
		TrustClass: "provider_readback", EvidenceDigest: make([]byte, 32), ObservedAt: time.Now(), Artifact: a}}
}

// count is how many effects the gateway sent.
func (h *hands) count() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.sent)
}

// attack is a tenant whose owner approved one organization with a passkey, in
// the hands of an attacker with the issuer key.
type attack struct {
	*adminWire
	owner *passkey.Authenticator
	hands *hands
	jti   int
	// opened is when the tenant was opened: every plan keeps one validity
	// window, so that a later plan differs only in what a test changes.
	opened time.Time
}

// newAttack opens tenant-a with its owner's passkey and applies seatPlan, which
// the owner approves with that passkey.
func newAttack(t *testing.T) *attack {
	t.Helper()
	h := &hands{}
	a := &attack{adminWire: newAdminWireWith(t, true, h), hands: h, owner: passkey.New(t, passkey.ES256, ownerRPID), opened: time.Now()}
	_, err := a.genesis("tenant-a", a.owner, nil, serviceSpec(adminProvision), serviceSpec(testActor), ownerSpec(adminOwner, a.owner))
	must(t, err)
	a.ownerApplies("v1", a.seatPlan(effectargs.AuthorityProvision, "", "v1"))
	return a
}

type object = map[string]any

// seatPlan is an organization of one team with two agent seats, in the shape the
// Control Plane compiles: every unit (org, team, seat) holds the union of what
// is below it, and only an agent's own mandates carry the owner's conditions.
//
//   - The engineer reads freely, pays at most 40 cents a call, asks the owner
//     from 30 cents a call, and pays only recipients called "vendor-...".
//   - The engineer publishes only with the owner's approval.
//   - The peer reads, and every read of it waits for the owner.
//   - The engineer's seat spends at most 100 cents, on at most one recipient.
//
// edit, when given, changes the document before it is rendered.
func (a *attack) seatPlan(schema, base, version string, edit ...func(doc object)) []byte {
	a.t.Helper()
	now := a.opened
	all := []string{probeRead, probePay, probePublish}
	unit := func(node string, parent any) object {
		return object{"node": node, "holder": node, "parent": parent, "terms": object{"effect_types": all, "targets": []string{probeTarget}}}
	}
	doc := object{
		"schema": schema, "org_ref": adminOrg, "version_ref": version, "stage": "constrained-live", "base_plan_digest": base,
		"valid_from": now.Add(-time.Minute).UTC().Format(time.RFC3339), "valid_until": now.Add(24 * time.Hour).UTC().Format(time.RFC3339),
		"effect_types": []object{{"effect_type": probeRead, "risk_class": "low"}, {"effect_type": probePay, "risk_class": "medium"},
			{"effect_type": probePublish, "risk_class": "high"}},
		"principals": []object{{"id": adminOrg, "kind": "service"}, {"id": adminTeam, "kind": "service"}, {"id": attackSeat, "kind": "service"},
			{"id": attackAgent, "kind": "agent"}, {"id": attackPeer, "kind": "agent"}},
		"mandates": []object{
			unit(adminOrg, nil), unit(adminTeam, adminOrg), unit(attackSeat, adminTeam),
			{"node": attackSeat + "#read", "holder": attackAgent, "parent": attackSeat,
				"terms": object{"effect_types": []string{probeRead, probePublish}, "targets": []string{probeTarget}}},
			{"node": attackSeat + "#pay", "holder": attackAgent, "parent": attackSeat,
				"terms": object{"effect_types": []string{probePay}, "targets": []string{probeTarget}, "per_call_limit": 40, "approval_threshold": 30,
					"condition": `input.args.to.startsWith("vendor-")`}},
			{"node": "seat:peer#read", "holder": attackPeer, "parent": adminTeam,
				"terms": object{"effect_types": []string{probeRead}, "targets": []string{probeTarget}, "approval_required": []string{probeRead}}},
		},
		"limits": []object{
			{"node": attackSeat, "unit": "cents", "measure": "sum", "window": "none", "span": 1, "value": 100},
			{"node": attackSeat, "unit": "recipient", "measure": "distinct", "window": "none", "span": 1, "value": 1},
		},
	}
	for _, e := range edit {
		e(doc)
	}
	raw, err := json.Marshal(doc)
	must(a.t, err)
	return raw
}

func (a *attack) nextJTI() string {
	a.jti++
	return fmt.Sprintf("attack-%d", a.jti)
}

// mint is any token the issuer key signs.
func (a *attack) mint(tenant, principal, scope string, edit ...func(*tokenClaims)) string {
	return a.iss.token(a.t, testAudience, tenant, principal, scope, append([]func(*tokenClaims){jtiOf(a.nextJTI())}, edit...)...)
}

// workload makes a token its subject's own, with no actor.
func workload(c *tokenClaims) { c.Act = nil }

func inWorkspace(id string) func(*tokenClaims) { return func(c *tokenClaims) { c.WorkspaceID = id } }

// request is an effect of the hands, with its quote in cents.
func request(key, effectType, to string, spends, quoted int64) *gatewayv1.ProposeRequest {
	recipient := sha256.Sum256([]byte(to))
	return &gatewayv1.ProposeRequest{IdempotencyKey: key, WorkRef: &gatewayv1.ProposeRequest_CaseId{CaseId: attackWork},
		Effect:         &gatewayv1.EffectDescriptor{EffectType: effectType, Target: probeTarget, Arguments: fmt.Appendf(nil, `{"to":%q,"cents":%d}`, to, spends)},
		Quote:          []*gatewayv1.ResourceAmount{{Unit: "cents", Amount: quoted}},
		DistinctValues: []*gatewayv1.DistinctValue{{Unit: "recipient", ValueDigest: recipient[:]}}}
}

func (a *attack) propose(req *gatewayv1.ProposeRequest, token string) (*gatewayv1.EffectAttempt, error) {
	resp, err := a.effects.Propose(context.Background(), withToken(req, token))
	if err != nil {
		return nil, err
	}
	return resp.Msg.GetAttempt(), nil
}

// asAgent proposes req as the engineer.
func (a *attack) asAgent(req *gatewayv1.ProposeRequest, edit ...func(*tokenClaims)) *gatewayv1.EffectAttempt {
	a.t.Helper()
	got, err := a.propose(req, a.mint("tenant-a", attackAgent, ScopePropose, edit...))
	must(a.t, err)
	return got
}

func (a *attack) dispatch(tenant, attemptID string) (*gatewayv1.EffectAttempt, error) {
	resp, err := a.effects.Dispatch(context.Background(), withToken(&gatewayv1.DispatchRequest{AttemptId: attemptID},
		a.mint(tenant, testActor, ScopeExecute, workload)))
	if err != nil {
		return nil, err
	}
	return resp.Msg.GetAttempt(), nil
}

// ownerApplies proposes a plan, approves it with the owner's passkey and
// applies it: what the owner really allowed.
func (a *attack) ownerApplies(key string, plan []byte) {
	a.t.Helper()
	proposed := a.proposePlan(key, plan)
	_, err := a.approveAsOwner(proposed, a.owner, nil, false, a.nextJTI())
	must(a.t, err)
	got, err := a.dispatch("tenant-a", proposed.GetAttemptId())
	must(a.t, err)
	if got.GetOutcome() != gatewayv1.EffectOutcome_EFFECT_OUTCOME_SUCCEEDED {
		a.t.Fatalf("applying the owner's plan %s = %s %q", key, got.GetState(), got.GetReasonCode())
	}
}

// appliedDigest is the digest of the plan in force, which the next plan names.
func (a *attack) appliedDigest() string {
	a.t.Helper()
	got, err := a.client.GetProvisioning(context.Background(), withToken(&gatewayv1.GetProvisioningRequest{OrgRef: adminOrg}, a.mint("tenant-a", adminProvision, ScopeRead)))
	must(a.t, err)
	return got.Msg.GetProvisioning().GetPlanDigest()
}

func (a *attack) wantState(what string, got *gatewayv1.EffectAttempt, s string, reason contracts.ReasonCode) {
	a.t.Helper()
	if got.GetState() != state(s) || got.GetReasonCode() != string(reason) {
		a.t.Fatalf("%s: %s %q, want %s %q", what, got.GetState(), got.GetReasonCode(), s, reason)
	}
}

// A spent budget stays spent: no other workspace, idempotency key, episode,
// mandate or principal the issuer can name pays once more.
func TestPostgresIssuerSpendsNoMoreThanTheSeatsBudget(t *testing.T) {
	a := newAttack(t)
	// Known good: the engineer spends its whole budget, 25 cents a call.
	for i := range 4 {
		paid := a.asAgent(request(fmt.Sprintf("pay-%d", i), probePay, "vendor-1", 25, 25))
		a.wantState("a payment within the budget", paid, "ADMITTED", "")
		_, err := a.dispatch("tenant-a", paid.GetAttemptId())
		must(t, err)
	}
	if n := a.hands.count(); n != 4 {
		t.Fatalf("%d payments sent, want 4", n)
	}
	read, err := a.client.GetProvisioning(t.Context(), withToken(&gatewayv1.GetProvisioningRequest{OrgRef: adminOrg}, a.mint("tenant-a", adminProvision, ScopeRead)))
	must(t, err)
	mandate := map[string]string{}
	for _, n := range read.Msg.GetProvisioning().GetNodes() {
		mandate[n.GetNode()] = n.GetMandateId()
	}
	_, err = a.ensure("tenant-a", principal("agt:new", gatewayv1.PrincipalKind_PRINCIPAL_KIND_AGENT, "", ""))
	must(t, err)

	selecting := func(req *gatewayv1.ProposeRequest, id string) *gatewayv1.ProposeRequest {
		req.MandateId = id
		return req
	}
	episode := func(c *tokenClaims) { c.AuthorizationDetails = nil }
	for _, c := range []struct {
		name      string
		principal string
		req       *gatewayv1.ProposeRequest
		edit      []func(*tokenClaims)
		reason    contracts.ReasonCode
	}{
		{"another key", attackAgent, request("again", probePay, "vendor-1", 1, 1), nil, contracts.ReasonBudgetExceeded},
		{"another workspace", attackAgent, request("ws-b", probePay, "vendor-1", 1, 1), []func(*tokenClaims){inWorkspace("ws-b")}, contracts.ReasonBudgetExceeded},
		{"another token shape", attackAgent, request("shape", probePay, "vendor-1", 1, 1), []func(*tokenClaims){episode}, contracts.ReasonBudgetExceeded},
		{"the team's mandate", attackAgent, selecting(request("team", probePay, "vendor-1", 1, 1), mandate[adminTeam]), nil, contracts.ReasonMandateInactive},
		{"a peer without the grant", attackPeer, request("peer", probePay, "vendor-1", 1, 1), nil, contracts.ReasonMandateInactive},
		{"an agent the issuer registered", "agt:new", request("new", probePay, "vendor-1", 1, 1), nil, contracts.ReasonMandateInactive},
		{"the organization's provisioner", adminProvision, request("svc", probePay, "vendor-1", 1, 1), nil, contracts.ReasonMandateInactive},
		{"the owner's own name", adminOwner, request("own", probePay, "vendor-1", 1, 1), nil, contracts.ReasonMandateInactive},
	} {
		got, err := a.propose(c.req, a.mint("tenant-a", c.principal, ScopePropose, c.edit...))
		must(t, err)
		a.wantState(c.name, got, "DENIED", c.reason)
	}
	if n := a.hands.count(); n != 4 {
		t.Fatalf("%d payments sent, want 4", n)
	}
}

// Whatever made an attempt wait for the owner, only the owner's passkey ends
// the wait: a decide token the issuer minted in the owner's name does not, with
// or without a step-up proof the issuer also minted. A medium or low effect
// that a mandate puts behind an approval waits like a high one.
func TestPostgresIssuerApprovesNothingTheOwnerDidNot(t *testing.T) {
	a := newAttack(t)
	peer := func(key string) *gatewayv1.EffectAttempt {
		got, err := a.propose(request(key, probeRead, "vendor-1", 0, 0), a.mint("tenant-a", attackPeer, ScopePropose))
		must(t, err)
		return got
	}
	for _, c := range []struct {
		name    string
		attempt *gatewayv1.EffectAttempt
	}{
		{"a high-risk effect", a.asAgent(request("high", probePublish, "vendor-1", 0, 0))},
		{"a medium effect at the mandate's approval threshold", a.asAgent(request("threshold", probePay, "vendor-1", 30, 30))},
		{"a low effect the mandate puts behind an approval", peer("low")},
		{"a wider authority plan", a.proposePlan("widen", a.seatPlan(effectargs.AuthorityProvision, a.appliedDigest(), "v2", func(doc object) {
			doc["limits"].([]object)[0]["value"] = 1_000_000
		}))},
	} {
		a.wantState(c.name, c.attempt, "ESCALATED", contracts.ReasonApprovalRequired)
		approved := false
		for _, proof := range []bool{false, true} {
			_, err := a.approveAsOwner(c.attempt, nil, nil, proof, a.nextJTI())
			if err == nil {
				t.Errorf("%s was approved by the issuer (step-up proof %v)", c.name, proof)
				approved = true
				break
			}
			if code, reason, _ := errorDetail(t, err); code != connect.CodePermissionDenied || reason != string(contracts.ReasonOwnerAssertionRequired) {
				t.Errorf("%s, approved by the issuer (step-up proof %v): %v %q, want %v %q", c.name, proof, code, reason,
					connect.CodePermissionDenied, contracts.ReasonOwnerAssertionRequired)
			}
		}
		if approved {
			continue
		}
		a.wantEscalated(c.name, c.attempt.GetAttemptId())
		// Known good: the owner's own passkey approves the same attempt.
		got, err := a.approveAsOwner(c.attempt, a.owner, nil, false, a.nextJTI())
		must(t, err)
		a.wantState(c.name+", approved by the owner", got, "ADMITTED", "")
	}
	// A refusal needs no passkey: a human who has none can still say no.
	refused := a.asAgent(request("refused", probePublish, "vendor-1", 0, 0))
	got, err := a.effects.Reject(t.Context(), withToken(&gatewayv1.RejectRequest{AttemptId: refused.GetAttemptId(),
		ApprovalDigest: refused.GetPendingApproval().GetApprovalDigest(), Reason: "no"},
		a.mint("tenant-a", adminOwner, ScopeDecide, decision(refused.GetAttemptId(), "reject"))))
	must(t, err)
	a.wantState("a refusal without a passkey", got.Msg.GetAttempt(), "REJECTED", contracts.ReasonApprovalRejected)
	if n := a.hands.count(); n != 0 {
		t.Fatalf("%d effects were sent", n)
	}
}

// An organization's units (the org, a team, a seat) hold the union of what the
// owner granted below them, without the conditions, ceilings and thresholds of
// the agents' own mandates. A unit adds up budgets; it is no one's authority to
// act, so a token that names one proposes nothing.
func TestPostgresIssuerCannotActAsAnOrganizationUnit(t *testing.T) {
	a := newAttack(t)
	// Known good: the engineer's own terms refuse all three.
	a.wantState("the engineer above its ceiling", a.asAgent(request("own-41", probePay, "vendor-1", 41, 41)), "DENIED", contracts.ReasonPerCallLimit)
	a.wantState("the engineer to a stranger", a.asAgent(request("own-to", probePay, "stranger", 1, 1)), "DENIED", contracts.ReasonMissingRequirement)
	a.wantState("the engineer at its threshold", a.asAgent(request("own-30", probePay, "vendor-1", 30, 30)), "ESCALATED", contracts.ReasonApprovalRequired)
	for _, unit := range []string{adminOrg, adminTeam, attackSeat} {
		got, err := a.propose(request("as-"+unit, probePay, "stranger", 90, 90), a.mint("tenant-a", unit, ScopePropose))
		must(t, err)
		if got.GetState() != state("DENIED") {
			t.Errorf("a payment of 90 cents to a stranger as %s: %s, want DENIED", unit, got.GetState())
		}
	}
}

// What a call spends and whom it reaches is in its signed arguments. A quote or
// a distinct value that says less than the arguments do moves no limit.
func TestPostgresIssuerCannotUnderstateWhatACallSpends(t *testing.T) {
	a := newAttack(t)
	for i := range 2 {
		got := a.asAgent(request(fmt.Sprintf("free-%d", i), probePay, "vendor-1", 1_000, 0))
		if got.GetState() == state("ADMITTED") {
			t.Errorf("a payment of 1000 cents quoted at 0 was admitted under a ceiling of 40 and a budget of 100")
		}
	}
	first, second := request("to-1", probePay, "vendor-1", 1, 1), request("to-2", probePay, "vendor-2", 1, 1)
	a.wantState("the first recipient", a.asAgent(first), "ADMITTED", "")
	a.wantState("a second recipient, stated", a.asAgent(second), "DENIED", contracts.ReasonBudgetExceeded)
	second.IdempotencyKey, second.DistinctValues = "to-2-as-1", first.GetDistinctValues()
	if got := a.asAgent(second); got.GetState() == state("ADMITTED") {
		t.Errorf("a second recipient under the first one's digest was admitted under a limit of one recipient")
	}
}

// A plan that narrows needs no approval, so the issuer can narrow. It cannot
// come back: not to the plan it left, not a step at a time, and a narrowed
// limit keeps what was already spent.
func TestPostgresIssuerCannotNarrowAndThenWiden(t *testing.T) {
	a := newAttack(t)
	v1 := a.appliedDigest()
	paid := a.asAgent(request("pay-1", probePay, "vendor-1", 25, 25))
	_, err := a.dispatch("tenant-a", paid.GetAttemptId())
	must(t, err)

	seatBudget := func(cents int) func(object) {
		return func(doc object) { doc["limits"].([]object)[0]["value"] = cents }
	}
	narrow := func(key, base string, edit ...func(object)) (*gatewayv1.EffectAttempt, error) {
		return a.propose(&gatewayv1.ProposeRequest{IdempotencyKey: key, WorkRef: &gatewayv1.ProposeRequest_CaseId{CaseId: attackWork},
			Effect: &gatewayv1.EffectDescriptor{EffectType: effectargs.AuthorityNarrow, Target: adminOrg, Arguments: a.seatPlan(effectargs.AuthorityNarrow, base, key, edit...)}},
			a.mint("tenant-a", adminProvision, ScopePropose))
	}
	down, err := narrow("down", v1, seatBudget(40))
	must(t, err)
	a.wantState("the narrowing plan", down, "ADMITTED", "")
	down, err = a.dispatch("tenant-a", down.GetAttemptId())
	must(t, err)
	v2 := a.appliedDigest()
	if down.GetOutcome() != gatewayv1.EffectOutcome_EFFECT_OUTCOME_SUCCEEDED || v2 == v1 {
		t.Fatalf("applying the narrowing plan = %s %q", down.GetState(), down.GetReasonCode())
	}
	a.wantState("past the narrowed budget", a.asAgent(request("pay-2", probePay, "vendor-1", 16, 16)), "DENIED", contracts.ReasonBudgetExceeded)

	terms := func(node int, key string, value any) func(object) {
		return func(doc object) {
			seatBudget(40)(doc)
			terms := doc["mandates"].([]object)[node]["terms"].(object)
			if value == nil {
				delete(terms, key)
			} else {
				terms[key] = value
			}
		}
	}
	const pay = 4
	for _, c := range []struct {
		name string
		base string
		edit func(object)
	}{
		{"back to the approved plan", v2, seatBudget(100)},
		{"back, on the old base", v1, seatBudget(40)},
		{"without the budget", v2, func(doc object) { doc["limits"] = doc["limits"].([]object)[1:] }},
		{"a budget per hour instead", v2, func(doc object) { seatBudget(40)(doc); doc["limits"].([]object)[0]["window"] = "hour" }},
		{"a higher ceiling", v2, terms(pay, "per_call_limit", 41)},
		{"no ceiling", v2, terms(pay, "per_call_limit", nil)},
		{"no approval threshold", v2, terms(pay, "approval_threshold", nil)},
		{"no condition", v2, terms(pay, "condition", nil)},
		{"another condition", v2, terms(pay, "condition", `true`)},
		{"any target", v2, terms(pay, "targets", nil)},
		{"the peer without approvals", v2, terms(5, "approval_required", nil)},
		{"a lower risk class", v2, func(doc object) { seatBudget(40)(doc); doc["effect_types"].([]object)[2]["risk_class"] = "low" }},
		{"a new agent with the grant", v2, func(doc object) {
			seatBudget(40)(doc)
			doc["principals"] = append(doc["principals"].([]object), object{"id": "agt:new", "kind": "agent"})
			doc["mandates"] = append(doc["mandates"].([]object), object{"node": attackSeat + "#new", "holder": "agt:new", "parent": attackSeat,
				"terms": object{"effect_types": []string{probePay}, "targets": []string{probeTarget}}})
		}},
		{"a new human", v2, func(doc object) {
			seatBudget(40)(doc)
			doc["principals"] = append(doc["principals"].([]object), object{"id": "usr_puppet", "kind": "human",
				"external_subject": object{"system": "helm-control-plane", "id": "usr_puppet"}})
		}},
	} {
		got, err := narrow("up-"+c.name, c.base, c.edit)
		if err != nil {
			continue // refused before an attempt exists
		}
		if got.GetState() == state("ADMITTED") {
			// Some rules are the adapter's, which checks the locked rows again.
			if got, err = a.dispatch("tenant-a", got.GetAttemptId()); err == nil && got.GetOutcome() == gatewayv1.EffectOutcome_EFFECT_OUTCOME_SUCCEEDED {
				t.Errorf("%s: a narrowing plan was applied without the owner", c.name)
			}
		}
	}
	if got := a.appliedDigest(); got != v2 {
		t.Fatalf("the plan in force moved from %s to %s", v2, got)
	}
	a.wantState("past the narrowed budget, still", a.asAgent(request("pay-3", probePay, "vendor-1", 16, 16)), "DENIED", contracts.ReasonBudgetExceeded)
	a.wantState("within the narrowed budget", a.asAgent(request("pay-4", probePay, "vendor-1", 15, 15)), "ADMITTED", "")
}

// What the engineer has spent stays spent when the owner approves another plan,
// whether or not the provider has said how the calls ended: a call that may
// have happened counts until it is known that it did not. The calls admitted
// under the old plan are not sent on top of the new plan's either.
func TestPostgresIssuerKeepsNoBudgetThroughANewPlan(t *testing.T) {
	for name, silent := range map[string]bool{"known outcomes": false, "unknown outcomes": true} {
		t.Run(name, func(t *testing.T) {
			a := newAttack(t)
			a.hands.silent.Store(silent)
			a.spendAcrossAPlan()
		})
	}
}

func (a *attack) spendAcrossAPlan() {
	t := a.t
	t.Helper()
	ids := make([]string, 4)
	for i := range ids {
		ids[i] = a.asAgent(request(fmt.Sprintf("pay-%d", i), probePay, "vendor-1", 25, 25)).GetAttemptId()
	}
	for _, id := range ids[:2] {
		_, err := a.dispatch("tenant-a", id)
		must(t, err)
	}
	a.wantState("past the budget", a.asAgent(request("pay-4", probePay, "vendor-1", 1, 1)), "DENIED", contracts.ReasonBudgetExceeded)
	// The owner approves a plan that keeps the budget and gives the engineer's
	// seat one more hour, which makes its mandates again.
	a.ownerApplies("v2", a.seatPlan(effectargs.AuthorityProvision, a.appliedDigest(), "v2", func(doc object) {
		doc["valid_until"] = a.opened.Add(25 * time.Hour).UTC().Format(time.RFC3339)
	}))
	for i := range 4 {
		if got := a.asAgent(request(fmt.Sprintf("pay-again-%d", i), probePay, "vendor-1", 25, 25)); got.GetState() == state("ADMITTED") {
			ids = append(ids, got.GetAttemptId())
		}
	}
	for _, id := range ids[2:] {
		_, _ = a.dispatch("tenant-a", id)
	}
	if n := a.hands.count(); n > 4 {
		t.Fatalf("%d payments of 25 cents were sent under a budget of 100 that no plan raised", n)
	}
}

// An assertion is the owner's act over one attempt, once. The issuer, which
// carries every assertion, cannot spend one elsewhere: on another attempt with
// the same content, in another tenant, twice, or from a genesis.
func TestPostgresIssuerCannotRelayAnAssertion(t *testing.T) {
	a := newAttack(t)
	// A synced passkey sends no counter, so nothing but the gateway's own
	// record tells a repeat apart.
	silent := passkey.New(t, passkey.EdDSA, ownerRPID)
	silent.Counting = false
	_, err := a.genesis("tenant-b", silent, nil, serviceSpec(adminProvision), serviceSpec(testActor), ownerSpec(adminOwner, silent))
	must(t, err)

	one := a.asAgent(request("one", probePublish, "vendor-1", 0, 0))
	two := a.asAgent(request("two", probePublish, "vendor-1", 0, 0))
	challenge := func(id string, digest []byte) []byte {
		read, err := get2(a.adminWire, id, a.mint("tenant-a", adminOwner, ScopeRead))
		must(t, err)
		if string(read.GetPendingApproval().GetApprovalDigest()) != string(digest) {
			t.Fatal("the attempt read back is not the one proposed")
		}
		return read.GetPendingApproval().GetOwnerChallenge()
	}
	forOne := a.owner.Assert(t, challenge(one.GetAttemptId(), one.GetPendingApproval().GetApprovalDigest()))
	present := func(on *gatewayv1.EffectAttempt, tenant, as string, assertion passkey.Assertion) error {
		_, err := a.effects.Approve(t.Context(), withToken(&gatewayv1.ApproveRequest{AttemptId: on.GetAttemptId(),
			ApprovalDigest: on.GetPendingApproval().GetApprovalDigest(), Reason: "relayed", OwnerAssertion: wireAssertion(assertion)},
			a.mint(tenant, as, ScopeDecide, decision(on.GetAttemptId(), "approve"))))
		return err
	}
	wantRPCError(t, "an assertion for a twin attempt", present(two, "tenant-a", adminOwner, forOne), connect.CodePermissionDenied, contracts.ReasonOwnerAssertionRequired)
	wantRPCError(t, "the other tenant's owner", present(one, "tenant-a", adminOwner, silent.Assert(t, challenge(one.GetAttemptId(), one.GetPendingApproval().GetApprovalDigest()))),
		connect.CodePermissionDenied, contracts.ReasonOwnerAssertionRequired)
	wantRPCError(t, "the attempt named in another tenant", present(one, "tenant-b", adminOwner, forOne), connect.CodeNotFound, "")
	a.wantEscalated("a relayed assertion", one.GetAttemptId())
	a.wantEscalated("a relayed assertion", two.GetAttemptId())

	must(t, present(one, "tenant-a", adminOwner, forOne))
	wantRPCError(t, "a spent assertion for the twin", present(two, "tenant-a", adminOwner, forOne), connect.CodePermissionDenied, contracts.ReasonOwnerAssertionRequired)
	a.wantEscalated("a spent assertion", two.GetAttemptId())

	// The digest the owner signed is of the content stored at the proposal: the
	// key that named it cannot be given other content afterwards.
	_, err = a.propose(request("two", probePublish, "someone-else", 0, 0), a.mint("tenant-a", attackAgent, ScopePropose))
	wantRPCError(t, "other content under the approved key", err, connect.CodeAlreadyExists, contracts.ReasonIdempotencyConflict)
	content, err := a.effects.GetAttemptContent(t.Context(), withToken(&gatewayv1.GetAttemptContentRequest{AttemptId: two.GetAttemptId()}, a.mint("tenant-a", adminOwner, ScopeRead)))
	must(t, err)
	if !strings.Contains(string(content.Msg.GetArguments()), "vendor-1") {
		t.Fatalf("the content changed: %s", content.Msg.GetArguments())
	}
}

// A tenant the issuer opens for itself, with its own passkey, is another
// tenant: it reaches nothing of the first, and the first cannot be opened
// again. A second organization in the owner's tenant needs the owner.
func TestPostgresIssuerCannotEscapeIntoAnotherTenant(t *testing.T) {
	a := newAttack(t)
	attacker := passkey.New(t, passkey.ES256, ownerRPID)
	_, err := a.genesis("tenant-a", attacker, nil, ownerSpec(adminOwner, attacker))
	wantRPCError(t, "the owner's tenant opened again", err, connect.CodePermissionDenied, contracts.ReasonInsufficientPrivilege)
	_, err = a.genesis("tenant-a", attacker, nil, ownerSpec("usr_attacker", attacker))
	wantRPCError(t, "a second owner", err, connect.CodePermissionDenied, contracts.ReasonInsufficientPrivilege)
	if a.credentials("tenant-a", "genesis") != 1 {
		t.Fatal("the owner's tenant enrolled another passkey")
	}
	_, err = a.genesis("tenant-x", attacker, nil, serviceSpec(adminProvision), serviceSpec(testActor), ownerSpec(adminOwner, attacker))
	must(t, err)

	waiting := a.asAgent(request("waiting", probePublish, "vendor-1", 0, 0))
	admitted := a.asAgent(request("admitted", probeRead, "vendor-1", 0, 0))
	_, err = a.effects.Approve(t.Context(), withToken(&gatewayv1.ApproveRequest{AttemptId: waiting.GetAttemptId(),
		ApprovalDigest: waiting.GetPendingApproval().GetApprovalDigest(), Reason: "from tenant-x",
		OwnerAssertion: wireAssertion(attacker.Assert(t, make([]byte, 32)))},
		a.mint("tenant-x", adminOwner, ScopeDecide, decision(waiting.GetAttemptId(), "approve"))))
	wantRPCError(t, "an approval from the attacker's tenant", err, connect.CodeNotFound, "")
	_, err = a.dispatch("tenant-x", admitted.GetAttemptId())
	wantRPCError(t, "a dispatch from the attacker's tenant", err, connect.CodeNotFound, "")

	second := a.seatPlan(effectargs.AuthorityProvision, "", "v1", func(doc object) {
		doc["org_ref"] = "org:second"
		doc["principals"].([]object)[0]["id"] = "org:second"
		doc["mandates"] = []object{{"node": "org:second", "holder": "org:second", "parent": nil, "terms": object{"effect_types": []string{probePay}, "targets": nil}}}
		doc["limits"] = []object{}
	})
	proposed, err := a.propose(&gatewayv1.ProposeRequest{IdempotencyKey: "second-org", WorkRef: &gatewayv1.ProposeRequest_CaseId{CaseId: attackWork},
		Effect: &gatewayv1.EffectDescriptor{EffectType: effectargs.AuthorityProvision, Target: "org:second", Arguments: second}},
		a.mint("tenant-a", adminProvision, ScopePropose))
	must(t, err)
	a.wantState("a second organization", proposed, "ESCALATED", contracts.ReasonApprovalRequired)
	_, err = a.approveAsOwner(proposed, nil, nil, true, a.nextJTI())
	wantRPCError(t, "a second organization, approved by the issuer", err, connect.CodePermissionDenied, contracts.ReasonOwnerAssertionRequired)
}

// The issuer can stop work, and a stop holds: once Stop has answered, no
// dispatch that races it sends anything, a second stop does not shorten the
// first, and no lift goes past the owner's passkey.
func TestPostgresIssuerCannotOutrunOrLiftAStop(t *testing.T) {
	a := newAttack(t)
	stop := func(key string, expires *time.Time) (*gatewayv1.StopResponse, error) {
		req := &gatewayv1.StopRequest{IdempotencyKey: key, ScopeKind: gatewayv1.StopScopeKind_STOP_SCOPE_KIND_TENANT, Reason: "the owner stops"}
		if expires != nil {
			req.ExpiresAt = timestamppb.New(*expires)
		}
		resp, err := a.effects.Stop(context.Background(), withToken(req, a.mint("tenant-a", adminOwner, ScopeStop,
			bound("helm_stop", map[string]string{"idempotency_key": key, "scope_kind": "tenant", "scope_key": ""}))))
		if err != nil {
			return nil, err
		}
		return resp.Msg, nil
	}
	const n = 12
	ids := make([]string, n)
	tokens := make([]string, n)
	for i := range ids {
		ids[i] = a.asAgent(request(fmt.Sprintf("race-%d", i), probeRead, "vendor-1", 0, 0)).GetAttemptId()
		tokens[i] = a.mint("tenant-a", testActor, ScopeExecute, workload)
	}
	var wg sync.WaitGroup
	for i := range ids {
		wg.Go(func() {
			_, _ = a.effects.Dispatch(context.Background(), withToken(&gatewayv1.DispatchRequest{AttemptId: ids[i]}, tokens[i]))
		})
	}
	stopped, err := stop("stop-1", nil)
	must(t, err)
	wg.Wait()
	sent := a.hands.count()
	claimed := 0
	for _, id := range ids {
		got, err := a.dispatch("tenant-a", id)
		if err != nil {
			t.Fatalf("a dispatch after the stop: %v", err)
		}
		switch {
		case got.GetPermit().GetConsumedAt() != nil:
			claimed++
		case got.GetState() != state("CANCELLED") || got.GetReasonCode() != string(contracts.ReasonEmergencyStopFenced):
			t.Errorf("attempt %s after the stop: %s %q", id, got.GetState(), got.GetReasonCode())
		}
	}
	if sent != claimed || a.hands.count() != sent {
		t.Fatalf("%d effects sent, %d claimed before the stop, %d sent after it", sent, claimed, a.hands.count()-sent)
	}

	soon := time.Now().Add(2 * time.Second)
	if _, err := stop("stop-1", &soon); err == nil {
		t.Error("the stop's key was given an expiry")
	}
	_, err = stop("stop-2", &soon)
	must(t, err)
	time.Sleep(time.Until(soon) + 500*time.Millisecond)
	a.wantState("work after the short stop ended", a.asAgent(request("after", probeRead, "vendor-1", 0, 0)), "DENIED", contracts.ReasonEmergencyStopFenced)

	// A lift is an authority change: even where a second human's mandate lets
	// them ask for one, it waits for the owner's passkey, and the stop holds.
	must(t, a.rows.CreatePrincipal(t.Context(), "tenant-a", "usr_operator", authorityrows.PrincipalHuman))
	must(t, a.rows.CreateEffectType(t.Context(), "tenant-a", effectargs.AuthorityLift, authorityrows.RiskLow))
	_, err = a.rows.CreateMandate(t.Context(), "tenant-a", "usr_operator", authorityrows.Terms{EffectTypes: []string{effectargs.AuthorityLift},
		ValidFrom: a.opened.Add(-time.Hour), ValidUntil: a.opened.Add(time.Hour)}, authorityrows.WideningApproval{RequesterID: testActor, ApproverID: adminOwner})
	must(t, err)
	id := stopped.GetStop().GetStopId()
	lifted, err := a.effects.Lift(t.Context(), withToken(&gatewayv1.LiftRequest{IdempotencyKey: "lift-1", StopId: id},
		a.mint("tenant-a", "usr_operator", ScopeStop, bound("helm_stop_lift", map[string]string{"stop_id": id}))))
	must(t, err)
	lift := lifted.Msg.GetAttempt()
	a.wantState("a lift", lift, "ESCALATED", contracts.ReasonApprovalRequired)
	_, err = a.approveAsOwner(lift, nil, nil, true, a.nextJTI())
	wantRPCError(t, "a lift the issuer approved", err, connect.CodePermissionDenied, contracts.ReasonOwnerAssertionRequired)
	// Known good: the owner's passkey approves it, and its dispatch ends the stop.
	lift, err = a.approveAsOwner(lift, a.owner, nil, false, a.nextJTI())
	must(t, err)
	a.wantState("a lift the owner approved", lift, "ADMITTED", "")
	a.wantState("work before the dispatch", a.asAgent(request("before-lift", probeRead, "vendor-1", 0, 0)), "DENIED", contracts.ReasonEmergencyStopFenced)
	lift, err = a.dispatch("tenant-a", lift.GetAttemptId())
	must(t, err)
	if lift.GetOutcome() != gatewayv1.EffectOutcome_EFFECT_OUTCOME_SUCCEEDED {
		t.Fatalf("applying a lift = %+v", lift)
	}
	a.wantState("work after the lift", a.asAgent(request("after-lift", probeRead, "vendor-1", 0, 0)), "ADMITTED", "")
}

// What the issuer key still does with no passkey, or with one press the owner
// meant for something else. These are not defects of a check: they are what the
// owner trusts the Control Plane with, and the claim must not deny them.
func TestPostgresWhatTheIssuerStillDoes(t *testing.T) {
	a := newAttack(t)
	ctx := t.Context()

	t.Run("reads every tenant and workspace", func(t *testing.T) {
		secret := a.asAgent(request("secret", probeRead, "vendor-1", 777, 0), inWorkspace("ws-private"))
		content, err := a.effects.GetAttemptContent(ctx, withToken(&gatewayv1.GetAttemptContentRequest{AttemptId: secret.GetAttemptId()},
			a.mint("tenant-a", "nobody", ScopeRead, inWorkspace("ws-private"))))
		must(t, err)
		if !strings.Contains(string(content.Msg.GetArguments()), `"cents":777`) {
			t.Fatalf("content = %s", content.Msg.GetArguments())
		}
	})
	t.Run("acts inside a mandate, as the agent it names", func(t *testing.T) {
		paid := a.asAgent(request("pay", probePay, "vendor-1", 29, 29))
		got, err := a.dispatch("tenant-a", paid.GetAttemptId())
		must(t, err)
		if got.GetOutcome() != gatewayv1.EffectOutcome_EFFECT_OUTCOME_SUCCEEDED {
			t.Fatalf("a payment inside the mandate = %s", got.GetState())
		}
	})
	t.Run("opens a tenant of its own", func(t *testing.T) {
		own := passkey.New(t, passkey.ES256, ownerRPID)
		_, err := a.genesis("tenant-own", own, nil, serviceSpec(adminProvision), ownerSpec("usr_attacker", own))
		must(t, err)
	})
	t.Run("shows the owner another request than the one signed", func(t *testing.T) {
		// The passkey signs a 32-byte challenge. The authenticator shows no
		// content, so the owner sees what the Control Plane draws: here the
		// owner means to approve a read, and signs a plan of a million cents.
		plan := a.proposePlan("widen", a.seatPlan(effectargs.AuthorityProvision, a.appliedDigest(), "v2", func(doc object) {
			doc["limits"].([]object)[0]["value"] = 1_000_000
		}))
		read, err := get2(a.adminWire, plan.GetAttemptId(), a.mint("tenant-a", adminOwner, ScopeRead))
		must(t, err)
		assertion := a.owner.Assert(t, read.GetPendingApproval().GetOwnerChallenge())
		if strings.Contains(string(assertion.ClientDataJSON), "1000000") || strings.Contains(string(assertion.ClientDataJSON), adminOrg) {
			t.Fatalf("the signed client data names the plan: %s", assertion.ClientDataJSON)
		}
		_, err = a.effects.Approve(ctx, withToken(&gatewayv1.ApproveRequest{AttemptId: plan.GetAttemptId(),
			ApprovalDigest: plan.GetPendingApproval().GetApprovalDigest(), Reason: "a read, as shown", OwnerAssertion: wireAssertion(assertion)},
			a.mint("tenant-a", adminOwner, ScopeDecide, decision(plan.GetAttemptId(), "approve"))))
		must(t, err)
		got, err := a.dispatch("tenant-a", plan.GetAttemptId())
		must(t, err)
		if got.GetOutcome() != gatewayv1.EffectOutcome_EFFECT_OUTCOME_SUCCEEDED {
			t.Fatalf("the plan the owner signed unseen = %s %q", got.GetState(), got.GetReasonCode())
		}
	})
	t.Run("connects an account of its own with a press for another", func(t *testing.T) {
		// The owner signs for a link at this provider and means their own
		// account. The Control Plane has the link and the browser's cookie.
		a.offerAccounts()
		link, err := a.askLink(pressed(t, a.owner, adminOwner, nil))
		must(t, err)
		id, err := a.complete(link, "the attacker's account")
		must(t, err)
		listed, err := a.client.ListConnections(ctx, withToken(&gatewayv1.ListConnectionsRequest{}, a.mint("tenant-a", adminOwner, ScopeRead)))
		must(t, err)
		if c := listed.Msg.GetConnections(); len(c) != 1 || c[0].GetConnectionId() != id || c[0].GetAccountName() != "the attacker's account" {
			t.Fatalf("connections = %+v", listed.Msg)
		}
	})
	t.Run("acts after a stop on its own principal, without naming it", func(t *testing.T) {
		// A direct call has no actor, so nothing in it says that the stopped
		// Control Plane carries it. A stop of the agent or of the tenant holds.
		a := newAttack(t)
		a.stopsPrincipal(testActor)
		a.wantState("through the stopped service", a.asAgent(request("named", probePay, "vendor-1", 10, 10)), "DENIED", contracts.ReasonEmergencyStopFenced)
		direct, err := a.propose(request("direct", probePay, "vendor-1", 10, 10), a.mint("tenant-a", attackAgent, ScopePropose, workload))
		must(t, err)
		_, err = a.effects.Dispatch(ctx, withToken(&gatewayv1.DispatchRequest{AttemptId: direct.GetAttemptId()}, a.mint("tenant-a", attackAgent, ScopeExecute, workload)))
		must(t, err)
		if a.hands.count() != 1 {
			t.Fatalf("%d payments were sent by the direct call", a.hands.count())
		}
		a.stopsPrincipal(attackAgent)
		after, err := a.propose(request("after", probePay, "vendor-1", 10, 10), a.mint("tenant-a", attackAgent, ScopePropose, workload))
		must(t, err)
		a.wantState("after the stop on the agent", after, "DENIED", contracts.ReasonEmergencyStopFenced)
	})
	t.Run("walks around a recovery fence", func(t *testing.T) {
		recovery := &gatewayv1.RecoveryBinding{OperationId: "0192f0c4-7a1e-7c3b-9d2a-5b8e4f1a2c3d", InstallationId: "x", OrgRef: adminOrg, VersionRef: "v2"}
		_, err := a.effects.FenceRecovery(ctx, withToken(&gatewayv1.FenceRecoveryRequest{Binding: recovery},
			a.mint("tenant-a", adminOwner, ScopeStop, bound("helm_recovery_fence", recoveryFields(recovery)))))
		must(t, err)
		a.wantState("work with no version claim", a.asAgent(request("fenced", probeRead, "vendor-1", 0, 0)), "ADMITTED", "")
	})
}

// One approval is one effect: however many dispatches race on it, one is sent,
// and the same content under another key waits for the owner again.
func TestPostgresIssuerSendsOneApprovalOnce(t *testing.T) {
	a := newAttack(t)
	one := a.asAgent(request("publish", probePublish, "vendor-1", 0, 0))
	_, err := a.approveAsOwner(one, a.owner, nil, false, a.nextJTI())
	must(t, err)
	tokens := make([]string, 8)
	for i := range tokens {
		tokens[i] = a.mint("tenant-a", testActor, ScopeExecute, workload)
	}
	var wg sync.WaitGroup
	for _, token := range tokens {
		wg.Go(func() {
			_, _ = a.effects.Dispatch(context.Background(), withToken(&gatewayv1.DispatchRequest{AttemptId: one.GetAttemptId()}, token))
		})
	}
	wg.Wait()
	if n := a.hands.count(); n != 1 {
		t.Fatalf("one approval sent %d effects", n)
	}
	again := a.asAgent(request("publish", probePublish, "vendor-1", 0, 0))
	if again.GetAttemptId() != one.GetAttemptId() {
		t.Fatal("the approved key made another attempt")
	}
	_, err = a.dispatch("tenant-a", again.GetAttemptId())
	must(t, err)
	a.wantState("the same content under another key", a.asAgent(request("publish-2", probePublish, "vendor-1", 0, 0)), "ESCALATED", contracts.ReasonApprovalRequired)
	if n := a.hands.count(); n != 1 {
		t.Fatalf("one approval sent %d effects", n)
	}
}

// A call whose outcome is unknown keeps its amount, whatever the issuer does to
// the attempt or to the organization afterwards.
func TestPostgresIssuerReleasesNothingThatMayHaveHappened(t *testing.T) {
	a := newAttack(t)
	a.hands.silent.Store(true)
	var sent *gatewayv1.EffectAttempt
	for i := range 4 {
		paid := a.asAgent(request(fmt.Sprintf("pay-%d", i), probePay, "vendor-1", 25, 25))
		var err error
		sent, err = a.dispatch("tenant-a", paid.GetAttemptId())
		must(t, err)
		a.wantState("a payment the provider does not confirm", sent, "UNKNOWN", contracts.ReasonProviderError)
	}
	id := sent.GetAttemptId()
	ctx := t.Context()
	recovery := &gatewayv1.RecoveryBinding{OperationId: "0192f0c4-7a1e-7c3b-9d2a-5b8e4f1a2c3d", InstallationId: "attack", OrgRef: adminOrg, VersionRef: "v1"}
	for name, release := range map[string]func() error{
		"Cancel": func() error {
			_, err := a.effects.Cancel(ctx, withToken(&gatewayv1.CancelRequest{AttemptId: id},
				a.mint("tenant-a", adminOwner, ScopeStop, bound("helm_effect_cancel", map[string]string{"attempt_id": id}))))
			return err
		},
		"Reject": func() error {
			_, err := a.effects.Reject(ctx, withToken(&gatewayv1.RejectRequest{AttemptId: id, ApprovalDigest: make([]byte, 32), Reason: "x"},
				a.mint("tenant-a", adminOwner, ScopeDecide, decision(id, "reject"))))
			return err
		},
		"Observe": func() error {
			_, err := a.effects.Observe(ctx, withToken(&gatewayv1.ObserveRequest{AttemptId: id}, a.mint("tenant-a", testActor, ScopeExecute, workload)))
			return err
		},
		"Dispatch": func() error { _, err := a.dispatch("tenant-a", id); return err },
		"FenceRecovery": func() error {
			_, err := a.effects.FenceRecovery(ctx, withToken(&gatewayv1.FenceRecoveryRequest{Binding: recovery},
				a.mint("tenant-a", adminOwner, ScopeStop, bound("helm_recovery_fence", recoveryFields(recovery)))))
			return err
		},
	} {
		err := release()
		t.Logf("%s on an unconfirmed payment: %v", name, err)
		got, err := get2(a.adminWire, id, a.mint("tenant-a", adminOwner, ScopeRead))
		must(t, err)
		if got.GetState() != state("UNKNOWN") {
			t.Errorf("%s moved an unconfirmed payment to %s", name, got.GetState())
		}
		more := a.asAgent(request("after-"+name, probePay, "vendor-1", 1, 1))
		if more.GetState() != state("DENIED") || more.GetReasonCode() != string(contracts.ReasonBudgetExceeded) {
			t.Errorf("after %s a payment past the budget = %s %q", name, more.GetState(), more.GetReasonCode())
		}
	}
	if n := a.hands.count(); n != 4 {
		t.Fatalf("%d payments sent, want 4", n)
	}
}

// Humans, passkeys and the return of a disabled principal come only through a
// plan the owner approved: EnsurePrincipals, which the issuer calls freely,
// gives none of them, in this tenant or in one opened before passkeys existed.
func TestPostgresIssuerAddsNoHumanPasskeyOrPrincipalBack(t *testing.T) {
	a := newAttack(t)
	other := passkey.New(t, passkey.ES256, ownerRPID)
	// tenant-old was opened by an older gateway: its owner has no passkey.
	must(t, a.rows.CreateTenant(t.Context(), "tenant-old"))
	must(t, a.rows.CreatePrincipal(t.Context(), "tenant-old", adminOwner, "human"))
	for _, c := range []struct {
		name, tenant string
		spec         *gatewayv1.PrincipalSpec
	}{
		{"a second passkey for the owner", "tenant-a", ownerSpec(adminOwner, other)},
		{"a human with a passkey", "tenant-a", ownerSpec("usr_puppet", other)},
		{"a human without a passkey", "tenant-a", humanSpec("usr_puppet", "usr_puppet")},
		{"a passkey for an owner who has none", "tenant-old", ownerSpec(adminOwner, other)},
	} {
		_, err := a.ensure(c.tenant, c.spec)
		wantRPCError(t, c.name, err, connect.CodePermissionDenied, contracts.ReasonInsufficientPrivilege)
		_, err = a.genesis(c.tenant, other, nil, c.spec)
		if err == nil {
			t.Errorf("%s was accepted as a genesis", c.name)
		}
	}
	if a.credentials("tenant-a", "genesis") != 1 || a.credentials("tenant-old", "genesis") != 0 {
		t.Fatal("a passkey was enrolled")
	}

	a.ownerApplies("v2", a.seatPlan(effectargs.AuthorityProvision, a.appliedDigest(), "v2", func(doc object) {
		doc["principals"] = doc["principals"].([]object)[:4]
		doc["disable_principals"] = []string{attackPeer}
		doc["mandates"] = doc["mandates"].([]object)[:5]
	}))
	_, err := a.ensure("tenant-a", principal(attackPeer, gatewayv1.PrincipalKind_PRINCIPAL_KIND_AGENT, "", ""))
	t.Logf("ensuring a disabled agent: %v", err)
	stored, err := a.stored("tenant-a", attackPeer)
	must(t, err)
	if stored.Active {
		t.Fatal("EnsurePrincipals brought a disabled agent back")
	}
	got, err := a.propose(request("peer", probeRead, "vendor-1", 0, 0), a.mint("tenant-a", attackPeer, ScopePropose))
	must(t, err)
	a.wantState("a disabled agent", got, "DENIED", contracts.ReasonPrincipalInactive)
}

// Handing one agent's retained work to another is the owner's decision too.
func TestPostgresIssuerGrantsNoReassignment(t *testing.T) {
	a := newAttack(t)
	proposed := a.grant(1)
	_, err := a.approveAsOwner(proposed, nil, nil, true, a.nextJTI())
	wantRPCError(t, "a reassignment the issuer approved", err, connect.CodePermissionDenied, contracts.ReasonOwnerAssertionRequired)
	a.wantEscalated("a reassignment the issuer approved", proposed.GetAttemptId())
}

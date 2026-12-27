package server

// What the owner's passkey signs, against what the gateway does with it, on the
// wire and against real PostgreSQL 16 (to be listed in
// scripts/ci/postgres-proofs.txt). An approval is compared with the effect the
// adapter was handed, a connect link with the row the gateway stored, and every
// field of the two requests is changed under a good signature. The last tests
// present one accepted signature again.
//
// quantum_posture: signs classical RS256 test tokens and ES256 or Ed25519 test
// assertions; no post-quantum claim.

import (
	"bytes"
	"context"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/internal/testkit/fieldwalk"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/internal/testkit/passkey"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/contracts"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/admission"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/effectargs"
	gatewayv1 "github.com/Mindburn-Labs/helm-ai-kernel/sdk/go/gen/helm/gateway/v1"
)

// recorder is hands that keep the whole effect they were handed.
type recorder struct {
	*hands
	mu      sync.Mutex
	effects []adapters.Effect
}

func (r *recorder) Dispatch(ctx context.Context, creds adapters.TokenSource, effect adapters.Effect, digest []byte) adapters.DispatchResult {
	result := r.hands.Dispatch(ctx, creds, effect, digest)
	if result.Status == adapters.DispatchSent {
		r.mu.Lock()
		defer r.mu.Unlock()
		r.effects = append(r.effects, effect)
	}
	return result
}

func (r *recorder) last(t *testing.T) adapters.Effect {
	t.Helper()
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.effects) == 0 {
		t.Fatal("no effect reached the adapter")
	}
	return r.effects[len(r.effects)-1]
}

// secondTarget is probeTarget with the change the field walk makes.
const secondTarget = probeTarget + "x"

// newRecorded is newAttack with a recorder, and a plan under which the engineer
// reads and publishes on two targets, always with the owner's approval, by
// either of two mandates.
func newRecorded(t *testing.T) (*attack, *recorder) {
	t.Helper()
	r := &recorder{hands: &hands{}}
	a := &attack{adminWire: newAdminWireWith(t, true, r), hands: r.hands, owner: passkey.New(t, passkey.ES256, ownerRPID), opened: time.Now()}
	_, err := a.genesis("tenant-a", a.owner, nil, serviceSpec(adminProvision), serviceSpec(testActor), ownerSpec(adminOwner, a.owner))
	must(t, err)
	a.ownerApplies("v1", a.seatPlan(effectargs.AuthorityProvision, "", "v1", func(doc object) {
		mandates := doc["mandates"].([]object)
		for _, m := range mandates {
			m["terms"].(object)["targets"] = []string{probeTarget, secondTarget}
		}
		waits := func(node string) object {
			return object{"node": node, "holder": attackAgent, "parent": attackSeat, "terms": object{"effect_types": []string{probeRead, probePublish},
				"targets": []string{probeTarget, secondTarget}, "approval_required": []string{probeRead, probePublish}}}
		}
		mandates[3] = waits(attackSeat + "#read")
		doc["mandates"] = append(mandates, waits(attackSeat+"#read2"))
	}))
	return a, r
}

// mandate is the mandate a node of the applied plan became.
func (a *attack) mandate(node string) string {
	a.t.Helper()
	read, err := a.client.GetProvisioning(a.t.Context(), withToken(&gatewayv1.GetProvisioningRequest{OrgRef: adminOrg}, a.mint("tenant-a", adminProvision, ScopeRead)))
	must(a.t, err)
	for _, n := range read.Msg.GetProvisioning().GetNodes() {
		if n.GetNode() == node {
			return n.GetMandateId()
		}
	}
	a.t.Fatalf("the plan has no node %s", node)
	return ""
}

func amounts(in []*gatewayv1.ResourceAmount) []admission.Amount {
	out := make([]admission.Amount, len(in))
	for i, q := range in {
		out[i] = admission.Amount{Unit: q.GetUnit(), Amount: q.GetAmount()}
	}
	return out
}

// The loop closed: the effect an adapter is handed, put through the published
// construction, gives the challenge the owner's passkey signed. What an adapter
// is handed and the signature does not hold is listed with its reason in
// admission.TestApprovalSignsWhatAnAdapterActsOn.
func TestPostgresTheAdapterGetsWhatTheOwnerSigned(t *testing.T) {
	a, r := newRecorded(t)
	req := request("publish", probePublish, "vendor-1", 7, 0)
	req.Quote = append(req.Quote, &gatewayv1.ResourceAmount{Unit: "points", Amount: 5})
	waiting := a.asAgent(req)
	a.wantState("a publication", waiting, "ESCALATED", contracts.ReasonApprovalRequired)
	approved, err := a.approveAsOwner(waiting, a.owner, nil, false, a.nextJTI())
	must(t, err)
	if approved.GetMandateId() != waiting.GetMandateId() || waiting.GetMandateId() == "" {
		t.Fatalf("the approval moved the attempt from mandate %q to %q", waiting.GetMandateId(), approved.GetMandateId())
	}
	_, err = a.dispatch("tenant-a", waiting.GetAttemptId())
	must(t, err)

	got := r.last(t)
	target, arguments := sha256.Sum256([]byte(got.Target)), sha256.Sum256(got.Arguments)
	quote := make([]admission.Amount, len(got.Invocation.Quote))
	for i, q := range got.Invocation.Quote {
		quote[i] = admission.Amount{Unit: q.Unit, Amount: q.Amount}
	}
	// The amount in cents is the adapter's own reading, not the caller's 0.
	if len(quote) != 2 || got.Target != probeTarget || got.EffectType != probePublish {
		t.Fatalf("the adapter was handed %+v with the quote %+v", got, quote)
	}
	digest := admission.ApprovalDigestV1(got.Invocation.AttemptID, target[:], arguments[:], quote, waiting.GetPendingApproval().GetExpiresAt().AsTime())
	want := admission.OwnerChallengeV1(got.Invocation.TenantID, adminOwner, got.Invocation.AttemptID, digest)
	var kept, clientData []byte
	must(t, a.schemaOwner.QueryRow(`SELECT owner_challenge, owner_client_data_json FROM authority_approvals WHERE attempt_id = $1`, waiting.GetAttemptId()).Scan(&kept, &clientData))
	var signed struct{ Challenge string }
	must(t, json.Unmarshal(clientData, &signed))
	if !bytes.Equal(kept, want) || signed.Challenge != base64.RawURLEncoding.EncodeToString(want) {
		t.Fatalf("the owner signed %s, the gateway kept %x, and the effect sent gives %x", signed.Challenge, kept, want)
	}
}

// Every field of a proposal, one change at a time, by what the approver then
// signs. The attempt id is left out of the comparison, because every proposal
// has another: what differs is what the proposal says.
func TestPostgresApprovalSignsWhatAProposalSays(t *testing.T) {
	a, _ := newRecorded(t)
	visitor := sha256.Sum256([]byte("a visitor"))
	sample := &gatewayv1.ProposeRequest{IdempotencyKey: "cover", MandateId: a.mandate(attackSeat + "#read"),
		WorkRef:        &gatewayv1.ProposeRequest_CaseId{CaseId: attackWork},
		Effect:         &gatewayv1.EffectDescriptor{EffectType: probePublish, Target: probeTarget, Arguments: []byte(`{"to":"vendor-1","cents":0}`)},
		Quote:          []*gatewayv1.ResourceAmount{{Unit: "points", Amount: 5}},
		DistinctValues: []*gatewayv1.DistinctValue{{Unit: "visitor", ValueDigest: visitor[:]}},
		// Before the end of the approval window, so that it is the expiry.
		ApprovalExpiresAt: timestamppb.New(time.Now().Add(10 * time.Minute).Truncate(time.Second))}
	proposals := 0
	signed := func(what string, req *gatewayv1.ProposeRequest) []byte {
		t.Helper()
		proposals++
		req = proto.CloneOf(req)
		req.IdempotencyKey += fmt.Sprintf("-%d", proposals) // a key names one proposal
		got := a.asAgent(req)
		a.wantState(what, got, "ESCALATED", contracts.ReasonApprovalRequired)
		target, arguments := sha256.Sum256([]byte(req.GetEffect().GetTarget())), sha256.Sum256(req.GetEffect().GetArguments())
		digest := func(id string) []byte {
			return admission.ApprovalDigestV1(id, target[:], arguments[:], amounts(got.GetQuote()), got.GetPendingApproval().GetExpiresAt().AsTime())
		}
		if !bytes.Equal(got.GetPendingApproval().GetApprovalDigest(), digest(got.GetAttemptId())) {
			t.Fatalf("%s: the approval digest is not the published construction over what was proposed", what)
		}
		return digest("any attempt")
	}
	base := signed("the sample", sample)
	if !bytes.Equal(base, signed("the sample again", sample)) {
		t.Fatal("two equal proposals say two things")
	}
	noticed := map[string]bool{}
	for path, changed := range fieldwalk.Message(t, sample, map[string]any{
		"effect.effect_type": probeRead,
		"effect.arguments":   []byte(`{"to":"vendor-2","cents":0}`),
		"mandate_id":         a.mandate(attackSeat + "#read2"),
	}) {
		noticed[path] = !bytes.Equal(base, signed(path, changed))
	}
	const row = "only the attempt id stands for it: "
	fieldwalk.Decided(t, "a proposal", noticed, map[string]string{
		"idempotency_key": "names the proposal, which the attempt id does too",
		"mandate_id":      row + "whose authority and which budget the act uses",
		"commitment_id":   row + "what the work is for",
		"case_id":         row + "what the work is for",
		"effect.effect_type": row + "WHAT the act is. The arguments of every effect type in this repository name it too " +
			"(runtime.TestEveryEffectTypeIsNamedInItsSignedArguments); probe.read and probe.publish here do not",
		"distinct_values[0].unit":         row + "what a distinct-value limit counts",
		"distinct_values[0].value_digest": row + "what a distinct-value limit counts",
	})
}

// Every field of a request to approve, one change at a time under a good press
// for it: only the reason and a step-up proof may change. The issuer mints the
// decide token for whatever the changed request names.
func TestPostgresAPressSignsEveryFieldOfAnApproval(t *testing.T) {
	a := newAttack(t)
	other := a.asAgent(request("other", probePublish, "vendor-1", 0, 0))
	attempts := 0
	sample := func() map[string]*gatewayv1.ApproveRequest {
		attempts++
		waiting := a.asAgent(request(fmt.Sprintf("approve-%d", attempts), probePublish, "vendor-1", 0, 0))
		return fieldwalk.Message(t, &gatewayv1.ApproveRequest{AttemptId: waiting.GetAttemptId(), ApprovalDigest: waiting.GetPendingApproval().GetApprovalDigest(),
			Reason: "as the owner wrote it", StepUpProof: "a proof", OwnerAssertion: wireAssertion(a.owner.Assert(t, a.challengeOf(waiting, adminOwner)))},
			map[string]any{"attempt_id": other.GetAttemptId()})
	}
	noticed := map[string]bool{}
	for path := range sample() {
		changed := sample()[path]
		_, err := a.effects.Approve(t.Context(), withToken(changed, a.mint("tenant-a", adminOwner, ScopeDecide, decision(changed.GetAttemptId(), "approve"))))
		noticed[path] = err != nil
	}
	fieldwalk.Decided(t, "an approval", noticed, map[string]string{
		"reason":        "words for the record, which change nothing that is done; whoever carries the press can write others beside the owner's signature",
		"step_up_proof": "the issuer's proof, not read beside a verified press",
	})
}

// The gateway trusts an attempt's row between the signature and the act: the
// claim compares the arguments with the permit and the locked authority rows
// with their versions, and never the row with the digest that was signed. Only
// the gateway's own database role can write the row, and it is inside the
// boundary (TestPostgresRuntimeRoleIsInsideThePasskeyBoundary), so this is the
// exact list of what such a write turns the owner's signature into.
func TestPostgresWhatARewrittenRowDoesWithASignature(t *testing.T) {
	a, r := newRecorded(t)
	for i, c := range []struct {
		name, set, workspace string
		// reached is whether the adapter was handed the rewritten value; nil
		// where nothing is sent.
		reached func(adapters.Effect) bool
	}{
		{"nothing", `version = version`, "ws-a", func(e adapters.Effect) bool { return e.Target == probeTarget && e.Invocation.WorkspaceID == "ws-a" }},
		{"another target", `target = '` + secondTarget + `'`, "ws-a", func(e adapters.Effect) bool { return e.Target == secondTarget }},
		{"another amount", `quote = '[{"unit":"cents","amount":9000}]'`, "ws-a", func(e adapters.Effect) bool { return e.Invocation.Quote[0].Amount == 9000 }},
		{"another workspace, whose accounts it then uses", `workspace_id = 'ws-b'`, "ws-b", func(e adapters.Effect) bool { return e.Invocation.WorkspaceID == "ws-b" }},
		{"another effect type", `effect_type = 'probe.read'`, "ws-a", nil},
		{"another requester", `requester_principal_id = '` + attackPeer + `'`, "ws-a", nil},
	} {
		waiting := a.asAgent(request(fmt.Sprintf("rewritten-%d", i), probePublish, "vendor-1", 0, 0))
		_, err := a.approveAsOwner(waiting, a.owner, nil, false, a.nextJTI())
		must(t, err)
		n, err := a.asRuntime("tenant-a", `UPDATE authority_effect_attempts SET `+c.set+` WHERE attempt_id = '`+waiting.GetAttemptId()+`'`, true)
		must(t, err)
		if n != 1 {
			t.Fatalf("%s: %d rows were rewritten", c.name, n)
		}
		before := a.hands.count()
		_, err = a.effects.Dispatch(t.Context(), withToken(&gatewayv1.DispatchRequest{AttemptId: waiting.GetAttemptId()},
			a.mint("tenant-a", testActor, ScopeExecute, workload, inWorkspace(c.workspace))))
		must(t, err)
		switch sent := a.hands.count() > before; {
		case sent != (c.reached != nil):
			t.Errorf("%s: sent %v", c.name, sent)
		case sent && !c.reached(r.last(t)):
			t.Errorf("%s did not reach the adapter: %+v", c.name, r.last(t))
		}
	}
	// The arguments are the exception: their digest is in the permit.
	waiting := a.asAgent(request("rewritten-arguments", probePublish, "vendor-1", 0, 0))
	_, err := a.approveAsOwner(waiting, a.owner, nil, false, a.nextJTI())
	must(t, err)
	_, err = a.asRuntime("tenant-a", `UPDATE authority_attempt_contents SET arguments = '{"to":"vendor-2","cents":0}' WHERE attempt_id = '`+waiting.GetAttemptId()+`'`, true)
	must(t, err)
	before := a.hands.count()
	got, err := a.dispatch("tenant-a", waiting.GetAttemptId())
	must(t, err)
	if a.hands.count() != before || got.GetReasonCode() != string(contracts.ReasonPermitArgumentMismatch) {
		t.Errorf("other arguments: %s %q", got.GetState(), got.GetReasonCode())
	}
}

// Every field of a request for a connect link, one change at a time under one
// good press: each is refused, and the press is then still good for the link it
// was signed for, so nothing but the change refused it. The row the link then
// stores holds what was signed; a column of it that the signature does not
// cover is listed with its reason.
func TestPostgresAPressSignsEveryFieldOfAConnectLink(t *testing.T) {
	a := newAttack(t)
	a.offerAccounts()
	press := pressed(t, a.owner, adminOwner, nil)
	noticed := map[string]bool{}
	for path, changed := range fieldwalk.Message(t, press, map[string]any{"provider": "mail"}) {
		_, err := a.askLink(changed)
		if noticed[path] = err != nil; err != nil {
			wantRPCError(t, "a press with another "+path, err, connect.CodePermissionDenied, contracts.ReasonOwnerAssertionRequired)
		}
	}
	fieldwalk.Decided(t, "a connect link", noticed, nil)
	_, err := a.askLink(press)
	must(t, err)

	columns, err := a.schemaOwner.Query(`SELECT column_name FROM information_schema.columns
		WHERE table_schema = current_schema() AND table_name = 'authority_connections'`)
	must(t, err)
	defer func() { _ = columns.Close() }()
	signed := map[string]any{"tenant_id": "tenant-a", "workspace_id": "ws-a", "provider": press.GetProvider(),
		"return_url": press.GetReturnUrl(), "browser_digest": press.GetBrowserBinding(), "linked_by": adminOwner}
	const (
		gateways  = "made by the gateway for this link"
		providers = "what the provider answers: WHICH account is connected is not signed, because nobody knows it yet (TestPostgresWhatTheIssuerStillDoes)"
		later     = "set by the gateway when the account is connected or taken away"
	)
	leftOut := map[string]string{"connection_id": gateways, "link_digest": gateways, "sealed": gateways, "link_expires_at": gateways,
		"account": providers, "account_name": providers, "token_expires_at": providers,
		"state": later, "connected_at": later, "revoked_at": later, "provider_revoked_at": later}
	held := map[string]bool{}
	var names []string
	for columns.Next() {
		var name string
		must(t, columns.Scan(&name))
		names = append(names, name)
	}
	must(t, columns.Err())
	for _, name := range names {
		want, ok := signed[name]
		if held[name] = ok; !ok {
			continue
		}
		var same bool
		must(t, a.schemaOwner.QueryRow(`SELECT `+name+` = $1 FROM authority_connections`, want).Scan(&same)) // #nosec G202 -- a column name of this schema
		if !same {
			t.Errorf("the link stores another %s than the press signed", name)
		}
	}
	fieldwalk.Decided(t, "the row of a connect link", held, leftOut)
}

// One accepted signature admits its attempt once: racing requests, a later one,
// and an attempt of equal content get nothing more from it. The passkey keeps no
// counter, so only the gateway's own record can tell a repeat.
func TestPostgresOneSignatureApprovesOneAttemptOnce(t *testing.T) {
	a := newAttack(t)
	key := a.addSecond()
	one := a.asAgent(request("one", probePublish, "vendor-1", 0, 0))
	twin := a.asAgent(request("twin", probePublish, "vendor-1", 0, 0))
	assertion := key.Assert(t, a.challengeOf(one, secondHuman))
	present := func(on *gatewayv1.EffectAttempt, token string) (*gatewayv1.ApproveResponse, error) {
		resp, err := a.effects.Approve(context.Background(), withToken(&gatewayv1.ApproveRequest{AttemptId: on.GetAttemptId(),
			ApprovalDigest: on.GetPendingApproval().GetApprovalDigest(), Reason: "once", OwnerAssertion: wireAssertion(assertion)}, token))
		if err != nil {
			return nil, err
		}
		return resp.Msg, nil
	}
	token := func(on *gatewayv1.EffectAttempt) string {
		return a.mint("tenant-a", secondHuman, ScopeDecide, decision(on.GetAttemptId(), "approve"))
	}
	tokens := make([]string, 8)
	for i := range tokens {
		tokens[i] = token(one)
	}
	var first atomic.Int64
	var wg sync.WaitGroup
	for _, token := range tokens {
		wg.Go(func() {
			switch got, err := present(one, token); {
			case err != nil:
				t.Errorf("a racing approval: %v", err)
			case !got.GetExisting():
				first.Add(1)
			}
		})
	}
	wg.Wait()
	if first.Load() != 1 {
		t.Fatalf("%d requests with one signature approved the attempt", first.Load())
	}
	again, err := present(one, token(one))
	must(t, err)
	if !again.GetExisting() {
		t.Error("the signature approved the attempt again")
	}
	_, err = present(twin, token(twin))
	wantRPCError(t, "the signature on an attempt of equal content", err, connect.CodePermissionDenied, contracts.ReasonOwnerAssertionRequired)
	a.wantEscalated("a used signature", twin.GetAttemptId())
	var approvals, permits, uses int
	must(t, a.schemaOwner.QueryRow(`SELECT (SELECT count(*) FROM authority_approvals WHERE owner_signature = $1),
		(SELECT count(*) FROM authority_permits WHERE attempt_id IN ($2, $3)),
		(SELECT count(*) FROM authority_token_replay WHERE issuer = 'helm.gateway.owner-assertion' AND jti = $4)`,
		assertion.Signature, one.GetAttemptId(), twin.GetAttemptId(), signedPayload(assertion)).Scan(&approvals, &permits, &uses))
	if approvals != 1 || permits != 1 || uses != 1 {
		t.Fatalf("one signature left %d approvals, %d permits and %d records of its use", approvals, permits, uses)
	}
}

// signedPayload is what a passkey signed, as the record of its use names it.
func signedPayload(a passkey.Assertion) string {
	clientData := sha256.Sum256(a.ClientDataJSON)
	return fmt.Sprintf("%x", sha256.Sum256(append(bytes.Clone(a.AuthenticatorData), clientData[:]...)))
}

// Anyone turns an ES256 signature into a second one that also verifies (r, n-s),
// so the record of a used press names what was signed and not the signature.
func TestPostgresAReencodedPressMakesNoSecondLink(t *testing.T) {
	a := newAttack(t)
	a.offerAccounts()
	key := passkey.New(t, passkey.ES256, ownerRPID)
	key.Counting = false
	a.ownerApplies("second-human", a.seatPlan(effectargs.AuthorityProvision, a.appliedDigest(), "second-human", func(doc object) {
		doc["principals"] = append(doc["principals"].([]object), withCredential(secondHuman, false, key))
	}))
	press := pressed(t, key, secondHuman, nil)
	other := proto.CloneOf(press)
	var signature struct{ R, S *big.Int }
	_, err := asn1.Unmarshal(press.GetOwnerAssertion().GetSignature(), &signature)
	must(t, err)
	signature.S.Sub(elliptic.P256().Params().N, signature.S)
	other.OwnerAssertion.Signature, err = asn1.Marshal(signature)
	must(t, err)

	// Known good: the other form is a valid signature, and makes the link.
	_, err = a.askLink(other)
	must(t, err)
	for name, req := range map[string]*gatewayv1.CreateConnectLinkRequest{"the first form of a used press": press, "the used press": other} {
		_, err = a.askLink(req)
		wantRPCError(t, name, err, connect.CodePermissionDenied, contracts.ReasonOwnerAssertionRequired)
	}
}

// One founding opens one tenant once: the same signed request again, at once or
// later, enrols nothing more, and its signature opens no second tenant with the
// same people. No record of its use is kept: that the tenant exists is what ends
// it.
func TestPostgresOneFoundingOpensOneTenantOnce(t *testing.T) {
	w := newAdminWireWith(t, true)
	owner := passkey.New(t, passkey.EdDSA, ownerRPID)
	owner.Counting = false
	req := &gatewayv1.EnsurePrincipalsRequest{Principals: []*gatewayv1.PrincipalSpec{serviceSpec(adminProvision), ownerSpec(adminOwner, owner)},
		GenesisAssertion: wireAssertion(owner.Assert(t, admission.GenesisChallengeV1("tenant-g", adminOwner, owner.ID)))}
	tokens := make([]string, 8)
	for i := range tokens {
		tokens[i] = w.token("tenant-g", adminRegistrar, ScopeProvision)
	}
	var created atomic.Int64
	var wg sync.WaitGroup
	for _, token := range tokens {
		wg.Go(func() {
			switch got, err := w.client.EnsurePrincipals(context.Background(), withToken(proto.CloneOf(req), token)); {
			case err != nil:
				t.Errorf("a racing founding: %v", err)
			case got.Msg.GetTenantCreated():
				created.Add(1)
			}
		})
	}
	wg.Wait()
	again, err := w.client.EnsurePrincipals(t.Context(), withToken(proto.CloneOf(req), w.token("tenant-g", adminRegistrar, ScopeProvision)))
	must(t, err)
	if created.Load() != 1 || again.Msg.GetTenantCreated() || w.credentials("tenant-g", "genesis") != 1 {
		t.Fatalf("one founding created the tenant %d times and enrolled %d passkeys", created.Load(), w.credentials("tenant-g", "genesis"))
	}
	_, err = w.client.EnsurePrincipals(t.Context(), withToken(proto.CloneOf(req), w.token("tenant-h", adminRegistrar, ScopeProvision)))
	wantRPCError(t, "the same founding for another tenant", err, connect.CodePermissionDenied, contracts.ReasonOwnerAssertionRequired)
	if w.tenantExists("tenant-h") {
		t.Fatal("a used founding opened another tenant")
	}
}

package server

// The issuer key against the passkey itself, what one press of it carries, a
// reassignment grant and the runtime role (helm-tracker#433; listed in
// scripts/ci/postgres-proofs.txt).
//
// quantum_posture: signs classical RS256 test tokens and ES256 test assertions;
// no post-quantum claim.

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/internal/testkit/passkey"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/canonicalize"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/contracts"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters/reassignment"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/admission"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/effectargs"
	gatewayv1 "github.com/Mindburn-Labs/helm-ai-kernel/sdk/go/gen/helm/gateway/v1"
)

// approves carries assertion as principal's approval of attempt.
func (a *attack) approves(tenant, as string, attempt *gatewayv1.EffectAttempt, assertion passkey.Assertion) (*gatewayv1.EffectAttempt, error) {
	resp, err := a.effects.Approve(a.t.Context(), withToken(&gatewayv1.ApproveRequest{AttemptId: attempt.GetAttemptId(),
		ApprovalDigest: attempt.GetPendingApproval().GetApprovalDigest(), Reason: "review", OwnerAssertion: wireAssertion(assertion)},
		a.mint(tenant, as, ScopeDecide, decision(attempt.GetAttemptId(), "approve"))))
	if err != nil {
		return nil, err
	}
	return resp.Msg.GetAttempt(), nil
}

// challengeOf is the owner_challenge the gateway gives a reader named principal.
func (a *attack) challengeOf(attempt *gatewayv1.EffectAttempt, principal string) []byte {
	a.t.Helper()
	read, err := get2(a.adminWire, attempt.GetAttemptId(), a.mint("tenant-a", principal, ScopeRead))
	must(a.t, err)
	return read.GetPendingApproval().GetOwnerChallenge()
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// withCredential lists the human in the plan with key as a passkey.
func withCredential(id string, ensureOnly bool, key *passkey.Authenticator) object {
	p := object{"id": id, "kind": "human", "credentials": []object{{"credential_id": b64(key.ID), "alg": key.Alg, "public_key_spki": b64(key.SPKI), "rp_id": key.RPID}}}
	if ensureOnly {
		p["ensure_only"] = true
	} else {
		p["external_subject"] = object{"system": "helm-control-plane", "id": id}
	}
	return p
}

// A credential belongs to one tenant and one human. The issuer enrols the
// owner's credential id over its own key in a tenant it opens, and carries one
// human's assertion under another's name.
func TestPostgresAPasskeyIsOneHumansInOneTenant(t *testing.T) {
	a := newAttack(t)
	twin := passkey.New(t, passkey.ES256, ownerRPID)
	twin.ID = bytes.Clone(a.owner.ID)
	_, err := a.genesis("tenant-x", twin, nil, serviceSpec(adminProvision), serviceSpec(testActor), ownerSpec(adminOwner, twin))
	must(t, err)
	second := passkey.New(t, passkey.EdDSA, ownerRPID)
	a.ownerApplies("second-human", a.seatPlan(effectargs.AuthorityProvision, a.appliedDigest(), "second-human", func(doc object) {
		doc["principals"] = append(doc["principals"].([]object), withCredential("usr_second", false, second))
	}))

	one := a.asAgent(request("one", probePublish, "vendor-1", 0, 0))
	owners := a.challengeOf(one, adminOwner)
	refused := func(what string, err error) {
		t.Helper()
		wantRPCError(t, what, err, connect.CodePermissionDenied, contracts.ReasonOwnerAssertionRequired)
		a.wantEscalated(what, one.GetAttemptId())
	}
	_, err = a.approves("tenant-a", adminOwner, one, twin.Assert(t, owners))
	refused("the owner's credential id over the issuer's key", err)
	_, err = a.approves("tenant-a", adminOwner, one, second.Assert(t, owners))
	refused("the second human's passkey in the owner's name", err)
	_, err = a.approves("tenant-a", "usr_second", one, a.owner.Assert(t, owners))
	refused("the owner's assertion in the second human's name", err)
	_, err = a.approves("tenant-a", "usr_second", one, second.Assert(t, owners))
	refused("the second human's passkey over the owner's challenge", err)
	// A genesis challenge, which another ceremony signs, approves nothing.
	_, err = a.approves("tenant-a", adminOwner, one, a.owner.Assert(t, admission.GenesisChallengeV1("tenant-a", adminOwner, a.owner.ID)))
	refused("a genesis assertion", err)
	// The counter goes back by one.
	stale := a.owner.AssertWith(t, owners, func(p *passkey.Parts) { p.Counter = 1 })
	_, err = a.approves("tenant-a", adminOwner, one, stale)
	refused("a counter that was used", err)
	// Known good: the second human over their own challenge.
	got, err := a.approves("tenant-a", "usr_second", one, second.Assert(t, a.challengeOf(one, "usr_second")))
	must(t, err)
	a.wantState("the second human", got, "ADMITTED", "")
}

// A limit of the claim, not a defect of a check: a plan may enrol one more
// passkey for the owner. If a hostile Control Plane gets one press for such a
// plan under a false screen, it needs the owner no more.
func TestPostgresOnePressEnrolsAnotherPasskeyForTheOwner(t *testing.T) {
	a := newAttack(t)
	issuers := passkey.New(t, passkey.ES256, ownerRPID)
	wide := a.asAgent(request("before", probePublish, "vendor-1", 0, 0))
	_, err := a.approves("tenant-a", adminOwner, wide, issuers.Assert(t, a.challengeOf(wide, adminOwner)))
	wantRPCError(t, "known good: the issuer's own passkey", err, connect.CodePermissionDenied, contracts.ReasonOwnerAssertionRequired)

	a.ownerApplies("one-press", a.seatPlan(effectargs.AuthorityProvision, a.appliedDigest(), "one-press", func(doc object) {
		doc["principals"] = append(doc["principals"].([]object), withCredential(adminOwner, true, issuers))
	}))
	plan := a.proposePlan("wider", a.seatPlan(effectargs.AuthorityProvision, a.appliedDigest(), "wider", func(doc object) {
		doc["limits"].([]object)[0]["value"] = 1_000_000
	}))
	got, err := a.approves("tenant-a", adminOwner, plan, issuers.Assert(t, a.challengeOf(plan, adminOwner)))
	must(t, err)
	a.wantState("a plan approved with the passkey one press enrolled", got, "ADMITTED", "")
}

// withReassignment serves the gateway again with the reassignment adapter that
// helm-gateway serve composes.
func (a *attack) withReassignment(ownerRequired bool) {
	a.t.Helper()
	installer, err := reassignment.New(a.runtime)
	must(a.t, err)
	a.serve(ownerRequired, installer)
}

func (a *attack) grant(n int) *gatewayv1.EffectAttempt {
	a.t.Helper()
	var revision int
	var version string
	must(a.t, a.schemaOwner.QueryRow(`SELECT revision, version_ref FROM authority_provisions WHERE tenant_id = 'tenant-a'`).Scan(&revision, &version))
	grant := object{
		"schema": effectargs.WorkReassignmentManifest, "reassignment_id": fmt.Sprintf("11111111-1111-7111-8111-11111111111%d", n),
		"drain_digest": "sha256:" + strings.Repeat("a", 64), "org_ref": adminOrg, "work_item_id": fmt.Sprintf("work:%d", n), "organization_version_id": version,
		"commitment_id": "commitment:one", "terms_digest": "sha256:" + strings.Repeat("b", 64), "plan_digest": a.appliedDigest(),
		"authority_revision": revision, "expected_generation": 0, "generation": 1, "expires_at": time.Now().UTC().Add(time.Hour).Format(time.RFC3339),
		"recipient": object{"episode_id": "episode:new", "seat_id": "peer", "principal_id": attackPeer, "actor_id": testActor, "profile": "executor", "client": "codex"},
		"sources": []any{object{"episode_id": "episode:old", "seat_id": "engineer", "principal_id": attackAgent, "actor_id": "", "profile": "executor",
			"attempt_ids": []string{}}},
	}
	raw, err := json.Marshal(grant)
	must(a.t, err)
	canonical, err := canonicalize.JCS(raw)
	must(a.t, err)
	grant["manifest_digest"] = fmt.Sprintf("sha256:%x", sha256.Sum256(canonical))
	raw, err = json.Marshal(grant)
	must(a.t, err)
	proposed, err := a.propose(&gatewayv1.ProposeRequest{IdempotencyKey: fmt.Sprintf("grant-%d", n), Effect: &gatewayv1.EffectDescriptor{
		EffectType: effectargs.AuthorityWorkReassignmentGrant, Target: adminOrg, Arguments: raw}}, a.mint("tenant-a", adminProvision, ScopePropose))
	must(a.t, err)
	a.wantState("a reassignment grant", proposed, "ESCALATED", contracts.ReasonApprovalRequired)
	return proposed
}

// With the flag on, the owner's passkey installs a reassignment grant, with or
// without a step-up proof beside it.
func TestPostgresTheOwnersPasskeyInstallsAReassignment(t *testing.T) {
	a := newAttack(t)
	apply := func(n int, signer *passkey.Authenticator, proof bool) *gatewayv1.EffectAttempt {
		t.Helper()
		proposed := a.grant(n)
		got, err := a.approveAsOwner(proposed, signer, nil, proof, a.nextJTI())
		must(t, err)
		a.wantState("the approved grant", got, "ADMITTED", "")
		got, err = a.dispatch("tenant-a", proposed.GetAttemptId())
		must(t, err)
		return got
	}
	// Known good, flag off: a proof the issuer signs installs the grant.
	a.withReassignment(false)
	if got := apply(1, nil, true); got.GetOutcome() != gatewayv1.EffectOutcome_EFFECT_OUTCOME_SUCCEEDED {
		t.Fatalf("control: %s %s %q", got.GetState(), got.GetOutcome(), got.GetReasonCode())
	}
	a.withReassignment(true)
	for n, proof := range map[int]bool{2: false, 3: true} {
		if got := apply(n, a.owner, proof); got.GetOutcome() != gatewayv1.EffectOutcome_EFFECT_OUTCOME_SUCCEEDED {
			t.Errorf("a grant the owner approved with the passkey (issuer's proof too: %v) = %s %q", proof, got.GetOutcome(), got.GetReasonCode())
		}
	}
}

// The schema asks for a receipt row, not for a receipt the gateway signed: the
// runtime role writes one, admits a waiting high-risk effect and gives it a
// permit, with no approval and no passkey. The role is inside the boundary; the
// forged row stays in the chain, where an offline check finds it.
func TestPostgresRuntimeRoleForgesAnAdmission(t *testing.T) {
	a := newAttack(t)
	a.chartGrants()
	donor := a.asAgent(request("donor", probeRead, "vendor-1", 0, 0))
	a.wantState("a read", donor, "ADMITTED", "")
	waiting := a.asAgent(request("publish", probePublish, "vendor-1", 0, 0))
	a.wantState("a high-risk effect", waiting, "ESCALATED", contracts.ReasonApprovalRequired)
	id := waiting.GetAttemptId()
	admit := `UPDATE authority_effect_attempts SET state = 'ADMITTED', reason_code = '', version = version + 1, updated_at = now() WHERE attempt_id = '` + id + `';`
	// Known good: without a receipt row the fence refuses.
	if _, err := a.asRuntime("tenant-a", admit, false); err == nil {
		t.Fatal("control: the attempt was admitted with no receipt row")
	}
	forged := `SELECT set_config('helm_gateway.policy_binding', gateway_lock_policy_binding(), true);
		INSERT INTO authority_receipts (tenant_id, chain_id, seq, receipt_id, format, prev_digest, digest, attempt_id, attempt_version, workspace_id, state, key_id, envelope, binding)
		SELECT c.tenant_id, c.chain_id, c.seq + 1, gen_random_uuid(), 'forged', c.head_digest, repeat('0', 64), a.attempt_id, a.version + 1, a.workspace_id, 'ADMITTED', 'none', '\x00', '\x00'
		FROM authority_receipt_chains c, authority_effect_attempts a WHERE a.attempt_id = '` + id + `';
		UPDATE authority_receipt_chains SET seq = seq + 1, head_digest = repeat('0', 64);` + admit + `
		INSERT INTO authority_permits (tenant_id, permit_id, attempt_id, argument_digest, authority_versions, expires_at)
		SELECT a.tenant_id, gen_random_uuid(), a.attempt_id, a.argument_digest,
			(SELECT jsonb_agg(CASE WHEN v->>'kind' = 'effect_type' THEN jsonb_set(v, '{key}', '"` + probePublish + `"') ELSE v END)
			 FROM authority_permits p, jsonb_array_elements(p.authority_versions) v WHERE p.attempt_id = '` + donor.GetAttemptId() + `'), now() + interval '5 minutes'
		FROM authority_effect_attempts a WHERE a.attempt_id = '` + id + `';`
	if _, err := a.asRuntime("tenant-a", forged, true); err != nil {
		t.Fatal(err)
	}
	_, err := a.dispatch("tenant-a", id)
	must(t, err)
	if n := a.hands.count(); n != 1 {
		t.Fatalf("%d effects sent: the boundary of the claim moved, so change what CTL-068 says about this role", n)
	}
}

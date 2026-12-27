package admission

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/internal/testkit/passkey"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/canonicalize"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/contracts"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/disclosure"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/effectargs"
)

func installProjection(t *testing.T, dir string, p projectionManifest, raw []byte) (projectionManifest, string) {
	t.Helper()
	h := sha256.Sum256(raw)
	p.Snapshot = hex.EncodeToString(h[:])
	data, err := canonicalize.JCS(p)
	must(t, err)
	h = sha256.Sum256(data)
	id := hex.EncodeToString(h[:])
	for file, b := range map[string][]byte{"plans/" + id + ".json": data, "datasets/" + p.Dataset + "/" + p.Snapshot + ".tsv": raw} {
		path := filepath.Join(dir, file)
		must(t, os.MkdirAll(filepath.Dir(path), 0700))
		must(t, os.WriteFile(path, b, 0600))
	}
	return p, id
}

type projectionReceiver struct{ scripted }

func (*projectionReceiver) Declarations() []adapters.Declaration {
	return []adapters.Declaration{{EffectType: noteType, ProjectionTextField: "text", Idempotent: adapters.IdempotentConditional, Observable: adapters.ObservableYes}}
}

func TestPostgresOwnerProjectedEffect(t *testing.T) {
	for _, test := range []struct {
		name, input, expected string
		approval              bool
	}{
		{"at-threshold", "item\trows\tunits\nlilac\t2\t8\n", "Threshold reached.", false},
		{"same-answer-other-private-data", "item\trows\tunits\napple\t1\t3\nplum\t7\t99\n", "Threshold reached.", false},
		{"other-answer-and-required-approval", "item\trows\tunits\nolives\t3\t7\n", "Threshold not reached.", true},
	} {
		t.Run(test.name, func(t *testing.T) { checkOwnerProjection(t, []byte(test.input), test.expected, test.approval, true) })
	}
}

func TestPostgresProjectionRequiresTenantOwner(t *testing.T) {
	checkOwnerProjection(t, []byte("item\trows\tunits\nlilac\t2\t8\n"), "", false, false)
}

func enrollProjectionOwner(t *testing.T, f *planFixture, provisionByOwner bool) *passkey.Authenticator {
	t.Helper()
	key := passkey.New(t, passkey.ES256, testRPID)
	ownerID, ownerKey := approverB.PrincipalID, key
	if !provisionByOwner {
		f.enrollPasskey(tenantA, approverB.PrincipalID, key)
		f.confirmPasskey(tenantA, key)
		ownerID, ownerKey = "human-c", passkey.New(t, passkey.ES256, testRPID)
	}
	challenge := GenesisChallengeV1(tenantA, ownerID, ownerKey.ID)
	assertion := assertionOf(ownerKey.Assert(t, challenge))
	counter, err := VerifyAssertion(effectargs.Credential{ID: ownerKey.ID, Alg: ownerKey.Alg, PublicKeySPKI: ownerKey.SPKI, RPID: ownerKey.RPID}, 0, assertion, challenge)
	must(t, err)
	// The fixture founded the tenant without its owner, and the schema lets a
	// genesis passkey in only with the founding (migration 29): the schema owner
	// sets that aside for this one row.
	late := func(state string) {
		_, err := f.owner.Exec(`ALTER TABLE authority_principal_credentials ` + state + ` TRIGGER authority_genesis_with_its_tenant`)
		must(t, err)
	}
	late("DISABLE")
	defer late("ENABLE")
	f.exec(tenantA, `INSERT INTO authority_principal_credentials
		(tenant_id,credential_id,principal_id,alg,public_key_spki,rp_id,enrolled_by,sign_count,
		genesis_authenticator_data,genesis_client_data_json,genesis_signature)
		VALUES ($1,$2,$3,$4,$5,$6,'genesis',$7,$8,$9,$10)`,
		tenantA, ownerKey.ID, ownerID, ownerKey.Alg, ownerKey.SPKI, ownerKey.RPID, counter,
		assertion.AuthenticatorData, assertion.ClientDataJSON, assertion.Signature)
	return key
}

func checkOwnerProjection(t *testing.T, input []byte, expected string, approvalRequired, provisionByOwner bool) {
	t.Helper()
	f := newPlanFixture(t)
	ctx := context.Background()
	key := enrollProjectionOwner(t, f, provisionByOwner)
	dir := t.TempDir()
	receiver := &projectionReceiver{}
	var received []byte
	receiver.set(func(e adapters.Effect) adapters.DispatchResult {
		received = bytes.Clone(e.Arguments)
		return adapters.DispatchResult{Status: adapters.DispatchSent}
	}, nil)
	svc, err := New(f.runtime, Config{ProjectionDirectory: dir, OwnerAssertionRequired: true, ReceiptSigner: testReceiptSigner, Credentials: fakeCredentials{}, Adapters: []adapters.Adapter{f.adapter, receiver}})
	must(t, err)
	must(t, svc.RequireOwnerPasskeys(ctx))
	p := projectionManifest{Schema: "helm.projection.v1", Tenant: tenantA, Workspace: workspace, Actor: actor, Organization: planOrg, Dataset: "inventory", Catalog: disclosure.CatalogID, Task: disclosure.TaskID, Computation: disclosure.ComputationID, Threshold: 8, Case: "threshold-report", Effect: noteType, Target: "ops", Field: "text", Arguments: map[string]json.RawMessage{}, Quote: []Amount{}}
	p, id := installProjection(t, dir, p, input)
	p.Threshold++
	_, second := installProjection(t, dir, p, input)
	p.Dataset = "renamed"
	_, alias := installProjection(t, dir, p, input)
	caller := Caller{TenantID: tenantA, WorkspaceID: workspace, PrincipalID: projectionPrincipal, ActorID: actor}
	in := ProposeInput{IdempotencyKey: projectionPrefix + id, Target: "ops", EffectType: noteType, Arguments: []byte("{}")}
	_, _, err = svc.Propose(ctx, caller, in)
	wantRefusal(t, "before owner issuance", err, CodePermissionDenied, contracts.ReasonInformationFlowDenied)
	raw := f.plan(effectargs.AuthorityProvision, "", "release", func(d map[string]any) {
		d["effect_types"] = []any{map[string]any{"effect_type": noteType, "risk_class": "low"}}
		d["principals"] = []any{map[string]any{"id": planOrg, "kind": "service"}, map[string]any{"id": projectionPrincipal, "kind": "service"}}
		parentTerms := map[string]any{"effect_types": []string{noteType}, "targets": []string{"ops"}}
		if approvalRequired {
			parentTerms["approval_required"] = []string{noteType}
		}
		m := []any{map[string]any{"node": planOrg, "holder": planOrg, "parent": nil, "terms": parentTerms}}
		for _, digest := range []string{id, second, alias} {
			terms := map[string]any{
				"effect_types": []string{noteType}, "targets": []string{"ops"},
				"condition": "input.projection == '" + digest + "'",
			}
			if approvalRequired {
				terms["approval_required"] = []string{noteType}
			}
			m = append(m, map[string]any{"node": projectionPrefix + digest, "holder": projectionPrincipal, "parent": planOrg, "terms": terms})
		}
		d["mandates"] = m
		d["limits"] = []any{}
	})
	grant, _, err := svc.Propose(ctx, organization, planProposal("projection-provision", effectargs.AuthorityProvision, raw))
	must(t, err)
	wantState(t, "awaiting owner", grant, "ESCALATED", contracts.ReasonApprovalRequired)
	approved, _, err := svc.Approve(ctx, approverB, decideToken("helm.gateway.decide"), withOwner(t, approval(grant, "authorize computations"), approverB, grant, key))
	must(t, err)
	wantState(t, "owner assertion", approved, "ADMITTED", "")
	applied, _, err := svc.Dispatch(ctx, organization, grant.ID)
	must(t, err)
	wantOutcome(t, "applied", applied, "OBSERVED", "SUCCEEDED", "")
	if !provisionByOwner {
		_, _, err = svc.Propose(ctx, caller, in)
		wantRefusal(t, "delegated human signed ordinary provision", err, CodePermissionDenied, contracts.ReasonInformationFlowDenied)
		if receiver.dispatched.Load() != 0 || f.count(tenantA, "SELECT count(*) FROM authority_projection_scopes") != 0 {
			t.Fatal("unapproved release changed state")
		}
		return
	}
	for _, bad := range []Caller{
		{TenantID: tenantA, WorkspaceID: workspace, PrincipalID: projectionPrincipal, ActorID: "other"},
		{TenantID: tenantB, WorkspaceID: workspace, PrincipalID: projectionPrincipal, ActorID: actor},
	} {
		_, _, err = svc.Propose(ctx, bad, in)
		wantRefusal(t, "identity", err, CodePermissionDenied, contracts.ReasonInformationFlowDenied)
	}
	for _, mutant := range []ProposeInput{
		{IdempotencyKey: in.IdempotencyKey, Target: "other", EffectType: noteType, Arguments: []byte("{}")},
		{IdempotencyKey: in.IdempotencyKey, Target: "ops", EffectType: noteType, Arguments: []byte(`{"text":"private paraphrase"}`)},
		note("unscheduled"),
	} {
		_, _, err = svc.Propose(ctx, caller, mutant)
		wantRefusal(t, "altered envelope", err, CodePermissionDenied, contracts.ReasonInformationFlowDenied)
	}
	a, dup, err := svc.Propose(ctx, caller, in)
	must(t, err)
	if approvalRequired {
		wantState(t, "ordinary mandate policy applies", a, "ESCALATED", contracts.ReasonApprovalRequired)
		a, _, err = svc.Approve(ctx, approverB, decideToken("helm.gateway.decide"), withOwner(t, approval(a, "ordinary effect approval"), approverB, a, key))
		must(t, err)
	}
	wantState(t, "computed proposal", a, "ADMITTED", "")
	if dup {
		t.Fatal("first admission was a duplicate")
	}
	done, _, err := svc.Dispatch(ctx, caller, a.ID)
	must(t, err)
	wantOutcome(t, "receiver", done, "OBSERVED", "SUCCEEDED", "")
	h := sha256.Sum256(received)
	if string(received) != `{"text":"`+expected+`"}` || !bytes.Equal(done.ArgumentDigest, h[:]) {
		t.Fatalf("receiver bytes %q differ from the permitted bytes", received)
	}
	if f.count(tenantA, `SELECT count(*) FROM authority_projection_bindings b
		JOIN authority_approvals a ON a.tenant_id=b.tenant_id AND a.attempt_id=b.provision_attempt_id
		WHERE a.owner_signature IS NOT NULL AND b.attempt_id=$1 AND b.provision_attempt_id=$2 AND b.descriptor_digest=$3
		AND b.descriptor_payload=$4`, done.ID, grant.ID, id, mustReadProjection(t, dir, id)) != 1 {
		t.Fatal("effect has no retained descriptor linked to the signed provision")
	}
	replay, dup, err := svc.Propose(ctx, caller, in)
	must(t, err)
	if !dup || replay.ID != a.ID {
		t.Fatal("retry changed the effect")
	}
	_, _, err = svc.Dispatch(ctx, caller, replay.ID)
	must(t, err)
	for _, digest := range []string{second, alias} {
		in.IdempotencyKey = projectionPrefix + digest
		_, _, err = svc.Propose(ctx, caller, in)
		wantRefusal(t, "cumulative disclosure", err, CodePermissionDenied, contracts.ReasonInformationFlowDenied)
	}
	if receiver.dispatched.Load() != 1 || f.count(tenantA, "SELECT count(*) FROM authority_projection_scopes") != 1 {
		t.Fatal("expected exactly one ledger reservation and one receiver call")
	}
}

func mustReadProjection(t *testing.T, dir, id string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, "plans", id+".json"))
	must(t, err)
	return b
}

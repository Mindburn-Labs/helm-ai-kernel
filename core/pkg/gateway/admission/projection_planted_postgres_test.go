package admission

import (
	"encoding/json"
	"testing"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/contracts"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/disclosure"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/effectargs"
)

// The gateway's own database account writes the rows that name a computation. It
// cannot sign for the owner, so nothing that it writes there computes anything.
func TestPostgresAPlantedProjectionComputesNothing(t *testing.T) {
	const planted = "00000000-0000-7000-8000-00000000abcd"
	for name, c := range map[string]struct {
		byOwner bool // whether the genesis owner signs the plan, or another human
		named   bool // whether the signed plan names the computation
		writes  []string
	}{
		"a mandate and its node beside the owner's plan": {byOwner: true, writes: []string{
			`INSERT INTO authority_mandates SELECT (jsonb_populate_record(m, jsonb_build_object('mandate_id', '` + planted + `',
				'holder_id', $2::text, 'parent_id', m.mandate_id, 'depth', 1, 'approved_by', NULL, 'condition', 'input.projection == ''' || $3::text || ''''))).*
				FROM authority_mandates m WHERE tenant_id = $1 AND holder_id = '` + planOrg + `'`,
			`UPDATE authority_provisions SET nodes = nodes || jsonb_build_array(jsonb_build_object('node', '` + projectionPrefix + `' || $3::text,
				'mandate_id', '` + planted + `')) WHERE tenant_id = $1 AND $2::text <> ''`,
		}},
		"the owner's name on another human's plan": {named: true, writes: []string{
			`UPDATE authority_approvals SET approver_principal_id = 'human-c' WHERE tenant_id = $1 AND $2::text <> $3::text`,
		}},
		"the owner's name and passkey on another human's plan": {named: true, writes: []string{
			`UPDATE authority_approvals SET approver_principal_id = 'human-c', owner_credential_id = (SELECT credential_id
				FROM authority_principal_credentials WHERE tenant_id = $1 AND enrolled_by = 'genesis') WHERE tenant_id = $1 AND $2::text <> $3::text`,
		}},
	} {
		t.Run(name, func(t *testing.T) {
			f := newPlanFixture(t)
			ctx := t.Context()
			key := enrollProjectionOwner(t, f, c.byOwner)
			dir := t.TempDir()
			receiver := &projectionReceiver{}
			svc, err := New(f.runtime, Config{ProjectionDirectory: dir, OwnerAssertionRequired: true, ReceiptSigner: testReceiptSigner,
				Credentials: fakeCredentials{}, Adapters: []adapters.Adapter{f.adapter, receiver}})
			must(t, err)
			must(t, svc.RequireOwnerPasskeys(ctx))
			_, id := installProjection(t, dir, projectionManifest{Schema: "helm.projection.v1", Tenant: tenantA, Workspace: workspace, Actor: actor,
				Organization: planOrg, Dataset: "inventory", Catalog: disclosure.CatalogID, Task: disclosure.TaskID, Computation: disclosure.ComputationID,
				Threshold: 8, Case: "threshold-report", Effect: noteType, Target: "ops", Field: "text", Arguments: map[string]json.RawMessage{}, Quote: []Amount{}},
				[]byte("item\trows\tunits\nlilac\t2\t8\n"))
			raw := f.plan(effectargs.AuthorityProvision, "", "release", func(d map[string]any) {
				d["effect_types"] = []any{map[string]any{"effect_type": noteType, "risk_class": "low"}}
				d["principals"] = []any{map[string]any{"id": planOrg, "kind": "service"}, map[string]any{"id": projectionPrincipal, "kind": "service"}}
				terms := map[string]any{"effect_types": []string{noteType}, "targets": []string{"ops"}}
				nodes := []any{map[string]any{"node": planOrg, "holder": planOrg, "parent": nil, "terms": terms}}
				if c.named {
					nodes = append(nodes, map[string]any{"node": projectionPrefix + id, "holder": projectionPrincipal, "parent": planOrg,
						"terms": map[string]any{"effect_types": []string{noteType}, "targets": []string{"ops"}, "condition": "input.projection == '" + id + "'"}})
				}
				d["mandates"], d["limits"] = nodes, []any{}
			})
			grant, _, err := svc.Propose(ctx, organization, planProposal("signed", effectargs.AuthorityProvision, raw))
			must(t, err)
			_, _, err = svc.Approve(ctx, approverB, decideToken("helm.gateway.decide"), withOwner(t, approval(grant, "signed"), approverB, grant, key))
			must(t, err)
			applied, _, err := svc.Dispatch(ctx, organization, grant.ID)
			must(t, err)
			wantOutcome(t, "applied", applied, "OBSERVED", "SUCCEEDED", "")

			tx, err := f.runtime.BeginTx(ctx, nil)
			must(t, err)
			defer func() { _ = tx.Rollback() }()
			_, err = tx.Exec(`SELECT set_config('app.current_tenant', $1, true)`, tenantA)
			must(t, err)
			for _, write := range c.writes {
				done, err := tx.Exec(write, tenantA, projectionPrincipal, id)
				must(t, err)
				if n, _ := done.RowsAffected(); n != 1 {
					t.Fatalf("%d rows were planted, want 1", n)
				}
			}
			must(t, tx.Commit())

			_, _, err = svc.Propose(ctx, Caller{TenantID: tenantA, WorkspaceID: workspace, PrincipalID: projectionPrincipal, ActorID: actor},
				ProposeInput{IdempotencyKey: projectionPrefix + id, Target: "ops", EffectType: noteType, Arguments: []byte("{}")})
			wantRefusal(t, "a planted computation", err, CodePermissionDenied, contracts.ReasonInformationFlowDenied)
			if receiver.dispatched.Load() != 0 || f.count(tenantA, "SELECT count(*) FROM authority_projection_scopes") != 0 {
				t.Fatal("a computation that the owner did not sign changed state")
			}
		})
	}
}

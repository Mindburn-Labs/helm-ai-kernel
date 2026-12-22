package admission

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/contracts"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/disclosure"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/effectargs"
)

// Compare counterfactual receiver views at the same public slot using the shipped
// snapshot materializer, typed argument validator, and CEL admission decision.
func TestConditionalSlotMatchedPrivateSnapshots(t *testing.T) {
	const target = "github.com/Mindburn-Labs/helm-skeleton-sandbox"
	const draft = effectargs.GitHubPullRequestCreateDraft
	const title = "Report whether the synthetic total reached the threshold"
	dir := t.TempDir()
	var public map[string]json.RawMessage
	must(t, json.Unmarshal(draftArgs("0192f0c4-7a1e-7c3b-9d2a-5b8e4f1a2c3d", "helm/opaque-slot", strings.Repeat("a", 40)), &public))
	delete(public, "body")
	public["title"], _ = json.Marshal(title)
	caller := Caller{TenantID: tenantA, WorkspaceID: workspace, PrincipalID: projectionPrincipal, ActorID: actor}
	base := projectionManifest{Schema: "helm.projection.v1", Tenant: tenantA, Workspace: workspace, Actor: actor, Organization: planOrg,
		Dataset: "inventory", Catalog: disclosure.CatalogID, Task: disclosure.TaskID, Computation: disclosure.ComputationID, Threshold: 8,
		Case: "public-slot", Effect: draft, Target: target, Field: "body", Arguments: public, Quote: []Amount{{Unit: "count", Amount: 1}}}
	type visible struct {
		Slot              int64
		Target, Arguments string
	}
	var views [][]visible
	for _, tc := range []struct {
		rows, desiredBody string
		occurs            bool
	}{
		{"first\t2\t8\n", "Threshold reached.", true},
		{"blue\t3\t3\nred\t2\t7\n", "Threshold reached.", true},
		{"third\t1\t7\n", "Threshold not reached.", false},
		{"green\t1\t2\nyellow\t4\t1\n", "Threshold not reached.", false},
	} {
		raw := []byte("item\trows\tunits\n" + tc.rows)
		_, id := installProjection(t, dir, base, raw)
		param := ProposeInput{IdempotencyKey: projectionPrefix + id, Target: target, EffectType: draft, Arguments: []byte("{}")}
		p, err := loadProjection(dir, id, caller, param)
		must(t, err)
		args, err := p.materialize(dir)
		must(t, err)
		checked, err := effectargs.Validate(draft, target, args)
		must(t, err)
		if checked["body"] != tc.desiredBody {
			t.Fatalf("unexpected materialized sentence %q", checked["body"])
		}
		in := decideBase(t)
		in.EffectType, in.Target, in.Projection, in.Args = draft, target, id, checked
		in.PrincipalID = projectionPrincipal
		in.Chain[0].Mandate.HolderID = projectionPrincipal
		in.Chain[0].Mandate.Terms.EffectTypes = []string{draft}
		now := in.Now.Unix()
		predicate := fmt.Sprintf("input.projection == '%s' && input.args.body == 'Threshold reached.' && input.timestamp >= %d && input.timestamp < %d", id, now-1, now+1)
		decision := Decide(withCondition(t, in, predicate))
		var events []visible
		if decision.Verdict == Allow {
			events = append(events, visible{Slot: now, Target: target, Arguments: string(args)})
		} else if decision.Reason != contracts.ReasonMissingRequirement {
			t.Fatalf("unexpected admission: %#v", decision)
		}
		if (len(events) == 1) != tc.occurs {
			t.Fatalf("expected occurrence %t, got %#v", tc.occurs, decision)
		}
		t.Logf("snapshot %s rendered %q; fixed-slot visible events=%d", p.Snapshot, checked["body"], len(events))
		views = append(views, events)
	}
	if !slices.Equal(views[0], views[1]) || !slices.Equal(views[2], views[3]) || slices.Equal(views[0], views[2]) {
		t.Fatalf("public views differ within a bit or coincide across bits: %#v", views)
	}
}

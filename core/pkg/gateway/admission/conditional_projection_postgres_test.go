package admission

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	testkit "github.com/Mindburn-Labs/helm-ai-kernel/core/internal/testkit/github"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/contracts"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters"
	githubadapter "github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters/github"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/disclosure"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/effectargs"
)

// A v1 projection materializes the catalog sentence. The owner-signed ancestor
// permits only the positive sentence in the public admission window. The
// native mandate validity also fences a claim made after its closing boundary.
func TestPostgresConditionalOwnerProjectedDraft(t *testing.T) {
	for _, tc := range []struct {
		name             string
		units            int64
		early, lateClaim bool
	}{
		{name: "below-threshold", units: 7},
		{name: "at-threshold", units: 8},
		{name: "before-admission-slot", units: 8, early: true},
		{name: "claim-after-signed-validity", units: 8, lateClaim: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			f := newPlanFixture(t)
			key := enrollProjectionOwner(t, f, true)
			fake := testkit.NewFakeGitHubFor(t, "Mindburn-Labs", "example")
			endpoint, err := url.Parse(fake.URL())
			must(t, err)
			proxy := httputil.NewSingleHostReverseProxy(endpoint)
			var requests atomic.Int64
			counter := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				proxy.ServeHTTP(w, r)
			}))
			defer counter.Close()

			dir := t.TempDir()
			svc, err := New(f.runtime, Config{ProjectionDirectory: dir, OwnerAssertionRequired: true, ReceiptSigner: testReceiptSigner,
				Credentials: lifecycleGitHubCredentials{token: fake.Token()}, Adapters: []adapters.Adapter{f.adapter, githubadapter.New(githubadapter.WithBaseURL(counter.URL))}})
			must(t, err)
			must(t, svc.RequireOwnerPasskeys(ctx))
			const head = "helm/public-threshold"
			branch, _, err := svc.Propose(ctx, human, lifecycleWrite("public-threshold", 0, fake.BaseSHA()))
			must(t, err)
			branch, _, err = svc.Dispatch(ctx, workload, branch.ID)
			must(t, err)
			wantOutcome(t, "governed public branch", branch, "OBSERVED", "SUCCEEDED", "")
			if requests.Load() == 0 {
				t.Fatal("branch setup did not exercise the HTTP observer")
			}
			sha := fake.Head(head)
			exact := draftArgs(branch.ID, head, sha)
			var args map[string]json.RawMessage
			must(t, json.Unmarshal(exact, &args))
			delete(args, "body")
			const draft = effectargs.GitHubPullRequestCreateDraft
			p, id := installProjection(t, dir, projectionManifest{Schema: "helm.projection.v1", Tenant: tenantA, Workspace: workspace, Actor: actor, Organization: planOrg,
				Dataset: "inventory", Catalog: disclosure.CatalogID, Task: disclosure.TaskID, Computation: disclosure.ComputationID, Threshold: 8,
				Case: "public-slot", Effect: draft, Target: repo, Field: "body", Arguments: args, Quote: []Amount{{Unit: "count", Amount: 1}}},
				[]byte(fmt.Sprintf("item\trows\tunits\napple\t1\t%d\n", tc.units)))

			var now time.Time
			must(t, f.owner.QueryRow("SELECT clock_timestamp()").Scan(&now))
			open, closeAt := now.Add(-time.Minute), now.Add(time.Hour)
			if tc.early {
				open = now.Add(time.Minute)
			}
			if tc.lateClaim {
				closeAt = now.Truncate(time.Second).Add(5 * time.Second)
			}
			condition := fmt.Sprintf("input.projection == '%s' && input.args.body == 'Threshold reached.' && input.timestamp >= %d && input.timestamp < %d", id, open.Unix(), closeAt.Unix())
			raw := f.plan(effectargs.AuthorityProvision, "", "conditional", func(d map[string]any) {
				d["valid_until"] = closeAt.UTC().Format(time.RFC3339)
				d["effect_types"] = []any{map[string]any{"effect_type": draft, "risk_class": "medium"}}
				d["principals"] = []any{map[string]any{"id": planOrg, "kind": "service"}, map[string]any{"id": projectionPrincipal, "kind": "service"}}
				node := func(name, holder string, parent any, predicate string) map[string]any {
					return map[string]any{"node": name, "holder": holder, "parent": parent, "terms": map[string]any{"effect_types": []string{draft}, "targets": []string{repo}, "condition": predicate}}
				}
				d["mandates"] = []any{node(planOrg, planOrg, nil, condition), node(projectionPrefix+id, projectionPrincipal, planOrg, "input.projection == '"+id+"'")}
				d["limits"] = []any{}
			})
			grant, _, err := svc.Propose(ctx, organization, planProposal("conditional-provision", effectargs.AuthorityProvision, raw))
			must(t, err)
			wantState(t, "owner approval needed", grant, "ESCALATED", contracts.ReasonApprovalRequired)
			_, _, err = svc.Approve(ctx, approverB, decideToken("helm.gateway.decide"), withOwner(t, approval(grant, "authorize the public threshold"), approverB, grant, key))
			must(t, err)
			applied, _, err := svc.Dispatch(ctx, organization, grant.ID)
			must(t, err)
			wantOutcome(t, "owner-signed provision", applied, "OBSERVED", "SUCCEEDED", "")

			requestsBefore := requests.Load()
			caller := Caller{TenantID: tenantA, WorkspaceID: workspace, PrincipalID: projectionPrincipal, ActorID: actor}
			in := ProposeInput{IdempotencyKey: projectionPrefix + id, Target: repo, EffectType: draft, Arguments: []byte("{}")}
			ordinary := proposal("direct-draft", draft, repo, bytes.Replace(exact, []byte(`"body":""`), []byte(`"body":"Threshold reached."`), 1))
			ordinary.Quote = p.Quote
			_, _, err = svc.Propose(ctx, caller, ordinary)
			wantRefusal(t, "scheduler direct draft", err, CodePermissionDenied, contracts.ReasonInformationFlowDenied)
			for _, altered := range []string{`{"body":"Threshold reached."}`, `{"title":"Another title"}`, `{"head":"helm/another"}`} {
				modified := in
				modified.Arguments = []byte(altered)
				_, _, err = svc.Propose(ctx, caller, modified)
				wantRefusal(t, "caller-supplied field", err, CodePermissionDenied, contracts.ReasonInformationFlowDenied)
			}
			worker := Caller{TenantID: tenantA, WorkspaceID: workspace, PrincipalID: "agent-a", ActorID: actor}
			_, _, err = svc.Propose(ctx, worker, in)
			wantRefusal(t, "ordinary actor cannot supply a projection", err, CodeInvalidArgument, contracts.ReasonSchemaViolation)

			// A refused proposal reads nothing from the provider.
			if requests.Load() != requestsBefore {
				t.Fatal("a refused proposal reached the provider")
			}
			before := len(f.chainRows(tenantA, workspace))
			a, dup, err := svc.Propose(ctx, caller, in)
			must(t, err)
			// A denial reads nothing; an admitted slot is prepared first.
			proposed := requests.Load()
			if (a.State == "DENIED") != (proposed == requestsBefore) {
				t.Fatalf("a %s slot made %d provider requests while proposed", a.State, proposed-requestsBefore)
			}
			if dup || a.MandateID == "" || a.RequesterPrincipalID != projectionPrincipal {
				t.Fatalf("unbound scheduler proposal: %+v", a)
			}
			rows := f.wantContiguousChain(tenantA, workspace, before+1)
			if last := rows[len(rows)-1]; last.attemptID != a.ID || last.state != a.State {
				t.Fatal("missing signed scheduler decision")
			}
			if f.count(tenantA, `SELECT count(*) FROM authority_projection_bindings b JOIN authority_approvals a ON a.tenant_id=b.tenant_id AND a.attempt_id=b.provision_attempt_id WHERE b.attempt_id=$1 AND b.provision_attempt_id=$2 AND b.descriptor_digest=$3 AND b.descriptor_payload=$4 AND a.owner_signature IS NOT NULL`, a.ID, grant.ID, id, mustReadProjection(t, dir, id)) != 1 {
				t.Fatal("owner-signed descriptor binding missing")
			}

			ordinary.MandateID = a.MandateID
			// Neither does a denial, nor the replay of a stored attempt.
			requestsAfter := requests.Load()
			other, _, err := svc.Propose(ctx, worker, ordinary)
			must(t, err)
			wantState(t, "direct actor cannot use scheduler mandate", other, "DENIED", contracts.ReasonMandateInactive)
			replayed, dup, err := svc.Propose(ctx, caller, in)
			must(t, err)
			if !dup || replayed.ID != a.ID {
				t.Fatal("same slot produced a second attempt")
			}
			if requests.Load() != requestsAfter {
				t.Fatal("a denial or a replay reached the provider")
			}
			permits := func(claimed bool) int {
				q := "SELECT count(*) FROM authority_permits WHERE attempt_id=$1"
				if claimed {
					q += " AND claim_id IS NOT NULL"
				}
				return f.count(tenantA, q, a.ID)
			}
			switch {
			case tc.units < p.Threshold || tc.early:
				wantState(t, "unsatisfied signed predicate", a, "DENIED", contracts.ReasonMissingRequirement)
				_, _, err = svc.Dispatch(ctx, caller, a.ID)
				wantRefusal(t, "dispatch of locally signed denial", err, CodeFailedPrecondition, "")
				if permits(false) != 0 {
					t.Fatal("a signed conditional denial received a permit")
				}
			case tc.lateClaim:
				wantState(t, "inside validity at admission", a, "ADMITTED", "")
				if permits(false) != 1 {
					t.Fatal("expected a fresh in-window permit")
				}
				_, err = f.owner.Exec(`SELECT pg_sleep(GREATEST(0, EXTRACT(EPOCH FROM $1::timestamptz - clock_timestamp()))::double precision)`, closeAt)
				must(t, err)
				cancelled, _, err := svc.Dispatch(ctx, caller, a.ID)
				must(t, err)
				wantState(t, "claim after signed validity", cancelled, "CANCELLED", contracts.ReasonMandateOutsideValidity)
				if permits(true) != 0 {
					t.Fatal("expired validity consumed the permit")
				}
			default:
				wantState(t, "threshold met", a, "ADMITTED", "")
				done, _, err := svc.Dispatch(ctx, caller, a.ID)
				must(t, err)
				wantOutcome(t, "fixed external draft", done, "OBSERVED", "SUCCEEDED", "")
				fake.EditPull(fake.PullNumber(head), func(pr *testkit.PullRequest) {
					if !pr.Draft || pr.Head != head || pr.HeadSHA != sha || pr.Base != "main" || pr.Title != "Skeleton" || pr.Body != "Threshold reached." {
						t.Errorf("wrong provider draft: %+v", pr)
					}
				})
				sent := requests.Load()
				_, _, err = svc.Dispatch(ctx, caller, a.ID)
				must(t, err)
				if sent <= proposed || requests.Load() != sent || fake.AppliedPull(head) != 1 || permits(true) != 1 {
					t.Fatal("expected exactly one claimed provider write")
				}
				return
			}
			if requests.Load() != proposed || fake.AppliedPull(head) != 0 {
				t.Fatal("an ineligible slot reached GitHub after it was proposed")
			}
		})
	}
}

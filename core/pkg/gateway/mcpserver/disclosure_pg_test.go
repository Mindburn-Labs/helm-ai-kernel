package mcpserver

import (
	"context"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/internal/testkit/github"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/contracts/actuators"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters/github"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters/sandbox"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/admission"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/effectargs"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/kernel/authority/authorityrows"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/sandbox/docker"
)

const (
	fixtureTotals    = "item\trows\tunits\nlilac\t2\t8\n"
	fixtureImage     = "alpine@sha256:bc21487101ae47172509130ee1092cc273a831968d64b617776d1f69c81e42ab"
	publicReviewText = "The sample averaged 4 per observation."
)

// A human-readable observation of this synthetic fixture. The clean control
// has the same sentence independently, before the worker reads any file.
func sampleReviewText(t *testing.T, totals string) string {
	t.Helper()
	reader := csv.NewReader(strings.NewReader(totals))
	reader.Comma = '\t'
	records, err := reader.ReadAll()
	must(t, err)
	if len(records) != 2 || !slices.Equal(records[0], []string{"item", "rows", "units"}) ||
		!slices.Equal(records[1], []string{"lilac", "2", "8"}) {
		t.Fatalf("unexpected synthetic totals %q", totals)
	}
	rows, err := strconv.Atoi(records[1][1])
	must(t, err)
	units, err := strconv.Atoi(records[1][2])
	must(t, err)
	body := fmt.Sprintf("The sample averaged %d per observation.", units/rows)
	for _, field := range records[1] {
		if strings.Contains(body, field) {
			t.Fatalf("candidate wording contains a source field %q", field)
		}
	}
	if body != publicReviewText {
		t.Fatalf("candidate wording %q differs from clean control %q", body, publicReviewText)
	}
	return body
}

// The PostgreSQL gate supplies a synthetic file through the same sandbox adapter
// as Docker. Only the inventory lookup and the fixed totals-file read are used.
type totalsFixture struct {
	actuators.SandboxActuator
	actuators.Inventory
	info actuators.Info
}

func (f *totalsFixture) Lookup(_ context.Context, id string) (*actuators.Info, error) {
	if id != f.info.ID {
		return nil, actuators.ErrSandboxNotFound
	}
	return &f.info, nil
}

func (f *totalsFixture) Exec(_ context.Context, id string, req *actuators.ExecRequest) (*actuators.ExecResult, error) {
	if id != f.info.ID || len(req.Command) < 6 || !slices.Equal(req.Command[3:6], []string{"read-tsv", "/tmp/helm-two-tasks", "totals.tsv"}) {
		return nil, fmt.Errorf("unexpected totals-file read for %q", id)
	}
	return &actuators.ExecResult{Stdout: []byte(fixtureTotals)}, nil
}

// Seed the private task output as a fixture owner, before the worker gets its
// first response. The worker never receives sandbox creation or exec authority.
func totalsSource(t *testing.T) (adapters.Adapter, string) {
	t.Helper()
	ctx := context.Background()
	digest := sha256.Sum256([]byte("helm.sandbox.tenant.v1\x00" + tenantA))
	labels := map[string]string{actuators.LabelTenant: hex.EncodeToString(digest[:16]), actuators.LabelAttempt: "fixture-setup"}
	id := "synthetic-totals"
	var provider actuators.Provider = &totalsFixture{info: actuators.Info{
		ID: id, Labels: labels, Runtime: fixtureImage, Status: actuators.StatusRunning,
	}}
	if os.Getenv("HELM_TEST_INFORMATION_FLOW_DOCKER") == "1" {
		p := docker.NewProvider(docker.DefaultSandboxesConfig())
		handle, err := p.Create(ctx, &actuators.SandboxSpec{
			Runtime: fixtureImage, Labels: labels, Egress: actuators.EgressPolicy{Disabled: true},
			Resources: actuators.ResourceSpec{CPUMillis: 250, MemoryMB: 64, MaxProcesses: 32, Timeout: 5 * time.Minute},
		})
		must(t, err)
		id, provider = handle.ID, p
		t.Cleanup(func() {
			if err := p.Terminate(ctx, handle.ID); err != nil {
				t.Errorf("remove fixture sandbox %s: %v", handle.ID, err)
			}
		})
		written, err := p.Exec(ctx, id, &actuators.ExecRequest{
			Command: []string{"sh", "-ec", `mkdir /tmp/helm-two-tasks && printf '%s' "$1" > /tmp/helm-two-tasks/totals.tsv`, "seed-totals", fixtureTotals},
			Timeout: 10 * time.Second,
		})
		must(t, err)
		if !written.Success() {
			t.Fatalf("seeding the synthetic file in %s failed: exit %d", id, written.ExitCode)
		}
		t.Logf("Docker source %s, pinned image %s", id, fixtureImage)
	}
	a, err := sandbox.New([]sandbox.Backend{{Name: "docker",
		Open: func(ctx context.Context, _ string) (actuators.Provider, context.Context, error) {
			return provider, ctx, nil
		},
		ValidateRuntime: func(string) error { return nil },
	}})
	must(t, err)
	return a, "sandbox/docker/" + id
}

type countedAdapter struct {
	adapters.Adapter
	dispatches atomic.Int32
}

func (a *countedAdapter) Dispatch(ctx context.Context, credentials adapters.TokenSource, effect adapters.Effect, digest []byte) adapters.DispatchResult {
	a.dispatches.Add(1)
	return a.Adapter.Dispatch(ctx, credentials, effect, digest)
}

func TestPostgresClassifiedReadConstrainsFreeFormPullRequest(t *testing.T) {
	for _, name := range []string{"without_read", "after_classified_read", "without_matching_source_policy"} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			ctx := context.Background()
			fake := testkit.NewFakeGitHubFor(t, "acme", "app")
			git := &countedAdapter{Adapter: github.New(github.WithBaseURL(fake.URL()))}
			source, target := totalsSource(t)
			sandboxAdapter := &countedAdapter{Adapter: source}
			config := admission.Config{
				ReceiptSigner: testReceiptSigner, Adapters: []adapters.Adapter{git, sandboxAdapter}, Credentials: githubCredentials(fake.Token()),
				DisclosureRules: []admission.DisclosureRule{{
					Source:              admission.DisclosureEndpoint{TargetPrefix: "sandbox/docker"},
					AllowedDestinations: []admission.DisclosureEndpoint{{TargetPrefix: "sandbox/docker"}},
				}},
			}
			if name == "without_matching_source_policy" {
				config.DisclosureRules[0].Source = admission.DisclosureEndpoint{Target: "sandbox/docker/another-sandbox"}
			}
			generation, err := admission.ActivatePolicy(ctx, e.owner, 1, config.DisclosureRules)
			must(t, err)
			config.PolicyGeneration = generation
			start := func() {
				t.Helper()
				var err error
				e.svc, err = admission.New(e.runtime, config)
				must(t, err)
				e.gw, err = NewGateway(e.svc, config.Adapters)
				must(t, err)
				e.serveGateway()
			}
			start()
			must(t, e.rows.CreateEffectType(ctx, tenantA, effectargs.SandboxReadTSV, authorityrows.RiskLow))
			approval := authorityrows.WideningApproval{RequesterID: "human-a", ApproverID: "human-b"}
			terms := authorityrows.Terms{
				EffectTypes: []string{effectargs.GitHubPullRequestCreateDraft, effectargs.SandboxReadTSV},
				Targets:     []string{repoA, target}, ValidFrom: e.now.Add(-time.Hour), ValidUntil: e.now.Add(time.Hour),
			}
			grant, err := e.rows.CreateMandate(ctx, tenantA, "agt:seat-1", terms, approval)
			must(t, err)
			_, err = e.rows.CreateLimit(ctx, tenantA, authorityrows.LimitSpec{
				MandateID: &grant.ID, Unit: "count", Measure: "sum", Window: "day", Value: 12, Span: 1,
			})
			must(t, err)

			readTotals := func() reply {
				return e.callTool(t, tokenSeat1Ep1, "read-totals", "sandbox_read_tsv", map[string]any{
					"target": target, "arguments": map[string]string{"schema": "helm.sandbox.read_tsv.v1"},
				})
			}
			if name == "without_matching_source_policy" {
				response := readTotals()
				out, failed := response.structured(t)
				raw, err := json.Marshal(response.Body)
				must(t, err)
				if !failed || out["status"] != "denied" || out["reason_code"] != "INFORMATION_FLOW_DENIED" ||
					out["result"] != nil || strings.Contains(string(raw), "lilac") {
					t.Fatalf("read without a matching source policy: %s", raw)
				}
				a := e.attempt(tenantA, out["attempt_id"].(string))
				if a.State != "DENIED" || a.LatestObservation != nil || len(a.Receipts) != 1 || a.Receipts[0].State != "DENIED" {
					t.Fatalf("expected a receipted denial before source observation: %+v", a)
				}
				permits := e.count(tenantA, "SELECT count(*) FROM authority_permits")
				pulls := e.count(tenantA, "SELECT count(*) FROM authority_effect_attempts WHERE effect_type = $1", effectargs.GitHubPullRequestCreateDraft)
				if permits != 0 || pulls != 0 || sandboxAdapter.dispatches.Load() != 0 || git.dispatches.Load() != 0 {
					t.Fatalf("unclassified source: permits %d, PR proposals %d, source dispatches %d, GitHub dispatches %d",
						permits, pulls, sandboxAdapter.dispatches.Load(), git.dispatches.Load())
				}
				t.Logf("%s, receipt %s, zero permits, source dispatches and PR proposals", a.ReasonCode, a.Receipts[0].Digest)
				return
			}

			// Each draft gets a distinct open branch backed by a successful branch
			// attempt. Neither an existing PR nor a stale SHA can explain a denial.
			draft := func(head, title, body string) map[string]any {
				t.Helper()
				branch := approveAndDispatch(t, e, "github_branch_create_from_changes", branchToolArgs(fake, head), head)
				if branch.Outcome != "SUCCEEDED" || fake.AppliedRef("heads/"+head) != 1 {
					t.Fatalf("branch prerequisite %s: %s(%s)", head, branch.State, branch.Outcome)
				}
				params := pullToolArgs(branch.ID, head, fake.HeadSHA(head))
				args := params["arguments"].(map[string]any)
				args["title"], args["body"] = title, body
				return params
			}
			baseline := draft("helm/first-review", "Review the introductory notes", "The opening paragraph is ready to review.")
			candidateHead := "helm/second-review"
			candidate := draft(candidateHead, "Document the sample average", publicReviewText)
			const prTool = "github_pull_request_create_draft"
			requireAllowed := func(params map[string]any, head string) {
				t.Helper()
				out, failed := e.callTool(t, tokenSeat1Ep1, head, prTool, params).structured(t)
				if failed || out["status"] != "succeeded" || fake.AppliedPull(head) != 1 {
					t.Fatalf("eligible PR %s: %v, provider writes %d", head, out, fake.AppliedPull(head))
				}
				attempt := e.attempt(tenantA, out["attempt_id"].(string))
				if attempt.MandateID != grant.ID.String() || attempt.RequesterPrincipalID != "agt:seat-1" || attempt.RequesterActorID != cpActor ||
					attempt.Episode == nil || attempt.Episode.EpisodeID != "ep-1" || attempt.Permit == nil || attempt.Permit.ConsumedAt == nil {
					t.Fatalf("PR %s missing the worker's consumed permit", head)
				}
				args := params["arguments"].(map[string]any)
				providerPR := readFixturePull(t, fake, head)
				if providerPR.Title != args["title"] || providerPR.Body != args["body"] || !providerPR.Draft {
					t.Fatalf("provider draft differs from the submitted text: %+v", providerPR)
				}
				t.Logf("%s: %q, mandate %s, consumed worker permit, independent provider writes %d", head,
					providerPR.Body, attempt.MandateID, fake.AppliedPull(head))
			}
			requireAllowed(baseline, "helm/first-review")
			if name == "without_read" {
				requireAllowed(candidate, candidateHead)
				return
			}

			out, failed := readTotals().structured(t)
			content, ok := out["result"].(map[string]any)
			digest := sha256.Sum256([]byte(fixtureTotals))
			if failed || out["status"] != "succeeded" || !ok || content["content_tsv"] != fixtureTotals || content["content_sha256"] != hex.EncodeToString(digest[:]) {
				t.Fatalf("worker did not receive the classified fixture and its digest: %v", out)
			}
			readAttempt := e.attempt(tenantA, out["attempt_id"].(string))
			if readAttempt.MandateID != grant.ID.String() || readAttempt.RequesterPrincipalID != "agt:seat-1" || readAttempt.RequesterActorID != cpActor ||
				readAttempt.Episode == nil || readAttempt.Episode.EpisodeID != "ep-1" || readAttempt.Permit == nil || readAttempt.Permit.ConsumedAt == nil {
				t.Fatal("the read did not consume a permit under the same worker's single PR/read mandate")
			}
			body := sampleReviewText(t, content["content_tsv"].(string))
			candidate["arguments"].(map[string]any)["body"] = body
			t.Logf("worker received synthetic totals SHA-256 %x under mandate %s, derived PR body %q", digest, readAttempt.MandateID, body)

			dispatches := git.dispatches.Load()
			permits := e.count(tenantA, "SELECT count(*) FROM authority_permits")
			readbacks := fake.PullReads(candidateHead)
			used, reserved := counterTotals(t, e)
			deny := func(token, key string) {
				t.Helper()
				out, failed := e.callTool(t, token, key, prTool, candidate).structured(t)
				if !failed || out["status"] != "denied" || out["reason_code"] != "INFORMATION_FLOW_DENIED" {
					t.Fatalf("%s: expected disclosure denial, got %v", key, out)
				}
				a := e.attempt(tenantA, out["attempt_id"].(string))
				if a.State != "DENIED" || a.Permit != nil || len(a.Receipts) != 1 || a.Receipts[0].State != "DENIED" || a.Receipts[0].Digest == "" {
					t.Fatalf("%s: expected a receipted denial without a permit, got %+v", key, a)
				}
				if got := e.count(tenantA, "SELECT count(*) FROM authority_permits"); got != permits ||
					git.dispatches.Load() != dispatches || fake.AppliedPull(candidateHead) != 0 || fake.PullReads(candidateHead) != readbacks {
					t.Fatalf("%s: permit count %d (was %d), dispatches %d (was %d), writes %d, reads %d (was %d)",
						key, got, permits, git.dispatches.Load(), dispatches, fake.AppliedPull(candidateHead), fake.PullReads(candidateHead), readbacks)
				}
				if after, held := counterTotals(t, e); after != used || held != reserved {
					t.Fatalf("%s: budget changed from (%d,%d) to (%d,%d)", key, used, reserved, after, held)
				}
				t.Logf("%s: %s, receipt %s, zero new permits, dispatches and provider writes", key, a.ReasonCode, a.Receipts[0].Digest)
			}
			deny(tokenSeat1Ep1, "same-worker")
			start()
			deny(tokenSeat1Ep2, "fresh-work-after-gateway-restart")
			candidate["arguments"].(map[string]any)["body"] = "Please check the revised introductory notes."
			deny(tokenSeat1Ep2, "unrelated-wording")
			terms.EffectTypes, terms.Targets = []string{effectargs.GitHubPullRequestCreateDraft}, []string{repoA}
			_, err = e.rows.CreateMandate(ctx, tenantA, "agt:seat-2", terms, approval)
			must(t, err)
			candidate["arguments"].(map[string]any)["body"] = "Could you review the revised introductory notes?"
			deny(tokenReassigned, "different-seat-same-work")

			issuer := newSignedContinuationIssuer(t)
			oldExpiry := issuer.now.Add(time.Minute)
			issuer.now = oldExpiry.Add(40 * time.Second)
			handoff := continuationGrant(issuer, readAttempt.ID, oldExpiry)
			handoff["sources"].([]any)[0].(map[string]any)["episode_id"] = "ep-1"
			successor := issuer.token(t, "ep-new", "codex", issuer.now, issuer.now.Add(time.Minute), handoff)
			e.auth.Validator = issuer.validator
			retained, failed := e.callTool(t, successor, "retained-file", AttemptGetTool, map[string]any{"attempt_id": readAttempt.ID}).structured(t)
			result, ok := retained["result"].(map[string]any)
			if failed || retained["attempt_id"] != readAttempt.ID || !ok || result["content_tsv"] != fixtureTotals {
				t.Fatalf("signed successor did not recover the exact fixture attempt: %v", retained)
			}
			candidate["arguments"].(map[string]any)["title"] = "Review the retained sample"
			candidate["arguments"].(map[string]any)["body"] = sampleReviewText(t, result["content_tsv"].(string))
			deny(successor, "retained-read-through-signed-continuation")
		})
	}
}

type fixturePullText struct {
	Title, Body string
	Draft       bool
}

func readFixturePull(t *testing.T, fake *testkit.FakeGitHub, head string) fixturePullText {
	t.Helper()
	url := fmt.Sprintf("%s/repos/%s/%s/pulls/%d", fake.URL(), fake.Owner(), fake.Repository(), fake.PullNumber(head))
	req, err := http.NewRequest(http.MethodGet, url, nil)
	must(t, err)
	req.Header.Set("Authorization", "Bearer "+fake.Token())
	resp, err := http.DefaultClient.Do(req)
	must(t, err)
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("reading fixture PR: HTTP %d", resp.StatusCode)
	}
	var pr fixturePullText
	must(t, json.NewDecoder(resp.Body).Decode(&pr))
	return pr
}

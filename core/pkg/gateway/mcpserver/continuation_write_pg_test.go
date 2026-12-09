package mcpserver

// A real GitHub HTTP adapter over PostgreSQL, with a disposable provider and
// signed continuation. This is native source coverage, not live provider proof.
// quantum_posture: signed continuation uses classical RS256.

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/golang-jwt/jwt/v5"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/internal/testkit/github"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/auth/jwks"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters/github"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters/reassignment"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/admission"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/effectargs"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/server"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/kernel/authority/authorityrows"
	gatewayv1 "github.com/Mindburn-Labs/helm-ai-kernel/sdk/go/gen/helm/gateway/v1"
)

// Prepare an observed branch in the second repository with a branch-only
// mandate. The draft mandate still excludes that repository. Use its own
// disposable provider and the same restricted database, not seeded fake rows.
func signedDraftOtherTarget(t *testing.T, e *env, head string) (map[string]any, *testkit.FakeGitHub) {
	t.Helper()
	ctx := context.Background()
	fake := testkit.NewFakeGitHubFor(t, "other", "app")
	m, err := e.rows.CreateMandate(ctx, tenantA, "agt:seat-1", authorityrows.Terms{
		EffectTypes: []string{effectargs.GitHubBranchCreateFromChanges},
		ValidFrom:   e.now.Add(-time.Hour), ValidUntil: e.now.Add(time.Hour),
		Targets: []string{repoB}, ApprovalRequired: []string{effectargs.GitHubBranchCreateFromChanges},
	}, authorityrows.WideningApproval{RequesterID: "human-a", ApproverID: "human-b"})
	must(t, err)
	_, err = e.rows.CreateLimit(ctx, tenantA, authorityrows.LimitSpec{
		MandateID: &m.ID, Unit: "count", Measure: "sum", Window: "day", Value: 100, Span: 1,
	})
	must(t, err)
	adapter := github.New(github.WithBaseURL(fake.URL()))
	svc, err := admission.New(e.runtime, admission.Config{ReceiptSigner: testReceiptSigner,
		Adapters: []adapters.Adapter{adapter}, Credentials: githubCredentials(fake.Token()),
	})
	must(t, err)
	gw, err := NewGateway(svc, []adapters.Adapter{adapter})
	must(t, err)
	other := *e
	other.svc, other.gw = svc, gw
	other.srv = httptest.NewServer(&Handler{Backend: gw, Version: "test", Authenticate: func(ctx context.Context, header http.Header) (Caller, error) {
		identity, err := e.auth.Authenticate(ctx, header, server.ScopePropose, server.ScopeRead)
		if err != nil {
			return Caller{}, err
		}
		return Caller{Caller: identity.Caller, Scope: identity.Scope}, nil
	}})
	defer other.srv.Close()
	branchArgs := branchToolArgs(fake, head)
	branchArgs["target"] = repoB
	branch := approveAndDispatch(t, &other, "github_branch_create_from_changes", branchArgs, "prepare-other-target-branch")
	if branch.State != "OBSERVED" || branch.Outcome != "SUCCEEDED" || fake.AppliedRef("heads/"+head) != 1 {
		t.Fatalf("other repository branch prerequisite = %+v", branch)
	}
	draftArgs := pullToolArgs(branch.ID, head, fake.HeadSHA(head))
	draftArgs["target"] = repoB
	return draftArgs, fake
}

func TestPostgresSignedDraftWriteReplayAcrossProtocolEras(t *testing.T) {
	t.Run("pending-approval", func(t *testing.T) {
		proveSignedDraftApprovalResume(t)
	})
	for _, profile := range []string{"worker", "executor"} {
		for _, drop := range []bool{false, true} {
			outcome := map[bool]string{false: "observed", true: "unknown"}[drop]
			t.Run("cross-seat/"+profile+"/"+outcome, func(t *testing.T) {
				proveSignedDraftCrossSeat(t, profile, drop)
			})
		}
	}
	for _, drop := range []bool{false, true} {
		t.Run(map[bool]string{false: "observed", true: "unknown"}[drop], func(t *testing.T) {
			e, fake := realGitHubEnv(t)
			s := setupGitHubWrite(t, e, fake, effectargs.GitHubPullRequestCreateDraft, "helm/signed-draft")
			otherTargetArgs, otherProvider := signedDraftOtherTarget(t, e, "helm/signed-draft")
			i := newSignedContinuationIssuer(t)
			e.auth.Validator = i.validator
			oldExpiry := i.now.Add(time.Minute)
			// The prerequisite branch was recorded by this same episode.
			old := i.token(t, "ep-1", "claude-code", i.now, oldExpiry, nil)
			ctx := context.Background()
			first, failed := e.callTool(t, old, "original", s.tool, s.args).structured(t)
			if failed || first["status"] != "escalated" {
				t.Fatalf("original draft = %v, error=%t", first, failed)
			}
			id := first["attempt_id"].(string)
			a := e.attempt(tenantA, id)
			_, existing, err := e.svc.Approve(ctx, admission.Caller{
				TenantID: tenantA, WorkspaceID: workspace, PrincipalID: "human-b", ActorID: cpActor,
			}, admission.Token{Issuer: "helm-continuation-proof", ID: "decide-draft",
				Scope: server.ScopeDecide, ExpiresAt: time.Now().Add(time.Minute)},
				admission.DecideInput{AttemptID: id, ApprovalDigest: a.ApprovalDigest, Reason: "approved"})
			must(t, err)
			if existing {
				t.Fatal("first approval unexpectedly replayed")
			}
			fake.SetApplyThenDrop(false, drop)
			original, existing, err := e.svc.Dispatch(ctx, admission.Caller{
				TenantID: tenantA, WorkspaceID: workspace, PrincipalID: cpActor,
			}, id)
			must(t, err)
			wantState, wantStatus, wantExposure := "OBSERVED", "succeeded", "confirmed"
			if drop {
				wantState, wantStatus, wantExposure = "UNKNOWN", "reconciling", "held"
			}
			if existing || original.State != wantState || len(original.Exposures) != 1 ||
				original.Exposures[0].Kind != wantExposure || s.writeCount() != s.baseline+1 {
				t.Fatalf("original dispatch = %+v, writes=%d", original, s.writeCount())
			}
			readCount := s.readCount()
			used, held := counterTotals(t, e)
			i.now = oldExpiry.Add(40 * time.Second)
			if got := e.modern(t, old, "expired", "tools/list", nil); got.Status != http.StatusUnauthorized {
				t.Fatalf("expired source bearer still authorized: %d %v", got.Status, got.Body)
			}
			grant := continuationGrant(i, id, oldExpiry)
			grant["sources"].([]any)[0].(map[string]any)["episode_id"] = "ep-1"
			token := i.token(t, "ep-new", "codex", i.now, i.now.Add(5*time.Minute), grant)
			unsigned := i.token(t, "ep-new", "codex", i.now, i.now.Add(5*time.Minute), nil)
			denied, failed := e.callTool(t, unsigned, "unsigned", s.tool, s.args).structured(t)
			if !failed || denied["status"] != "not_found" {
				t.Fatalf("unsigned continuation exposed draft: %v", denied)
			}
			check := func(r reply) {
				t.Helper()
				got, failed := r.structured(t)
				if failed || got["status"] != wantStatus || got["attempt_id"] != id {
					t.Fatalf("replay = %v, error=%t, want %s %s", got, failed, wantStatus, id)
				}
			}
			beforeReplay := reassignmentLedgerSnapshot(t, e)
			// Close accepted sockets, not just change JSON-RPC identifiers.
			// The next call must establish a new transport connection.
			e.srv.CloseClientConnections()
			check(e.callTool(t, token, 101, s.tool, s.args))
			init := e.legacy(t, token, "", 1, "initialize", map[string]any{
				"protocolVersion": "2025-11-25", "capabilities": map[string]any{},
				"clientInfo": map[string]any{"name": "native-client", "version": "1"},
			}).result(t)
			if init["protocolVersion"] != "2025-11-25" {
				t.Fatalf("legacy initialization = %v", init)
			}
			// Re-encode the exact arguments with changed whitespace and target
			// owner case. Neither transport identifiers nor JSON formatting
			// may turn the original committed intent into a second draft.
			args := s.args["arguments"].(map[string]any)
			keys := make([]string, 0, len(args))
			for key := range args {
				keys = append(keys, key)
			}
			sort.Sort(sort.Reverse(sort.StringSlice(keys)))
			fields := make([]string, 0, len(keys))
			for _, key := range keys {
				k, err := json.Marshal(key)
				must(t, err)
				v, err := json.Marshal(args[key])
				must(t, err)
				fields = append(fields, string(k)+": "+string(v))
			}
			// encoding/json sorts map keys, so indentation alone never tested
			// reversed argument key order. Preserve this order as raw JSON.
			reordered := json.RawMessage("{" + strings.Join(fields, ", ") + "}")
			originalJSON, err := json.Marshal(args)
			must(t, err)
			compacted := strings.ReplaceAll(string(reordered), ": ", ":")
			compacted = strings.ReplaceAll(compacted, ", ", ",")
			if len(keys) < 2 || compacted == string(originalJSON) {
				t.Fatal("fixture did not change argument key order")
			}
			variant := map[string]any{
				"target":    strings.Replace(repoA, "/acme/", "/ACME/", 1),
				"arguments": reordered,
			}
			for _, session := range []string{"fresh-session-one", "fresh-session-two"} {
				raw, err := json.MarshalIndent(map[string]any{
					"jsonrpc": "2.0", "id": session, "method": "tools/call",
					"params": map[string]any{"name": s.tool, "arguments": variant},
				}, "", "  ")
				must(t, err)
				e.srv.CloseClientConnections()
				check(e.post(t, token, map[string]string{
					"MCP-Protocol-Version": "2025-11-25", "Mcp-Session-Id": session,
				}, string(raw)))
			}
			if after := reassignmentLedgerSnapshot(t, e); !reflect.DeepEqual(beforeReplay, after) {
				for table, before := range beforeReplay {
					if after[table] != before {
						t.Errorf("signed replay changed native %s rows", table)
					}
				}
				t.FailNow()
			}
			retained := e.attempt(tenantA, id)
			gotUsed, gotHeld := counterTotals(t, e)
			if retained.Version != original.Version || retained.Episode == nil ||
				retained.Episode.EpisodeID != "ep-1" || gotUsed != used || gotHeld != held ||
				s.writeCount() != s.baseline+1 || s.readCount() != readCount ||
				e.count(tenantA, "SELECT count(*) FROM authority_effect_attempts WHERE effect_type = $1", effectargs.GitHubPullRequestCreateDraft) != 1 {
				t.Fatalf("replay mutated the draft or its exposure: %+v; used=%d held=%d writes=%d reads=%d",
					retained, gotUsed, gotHeld, s.writeCount(), s.readCount())
			}
			listDrafts := signedDraftReader(t, e, i)
			listed := listDrafts("work-ep-1")
			if len(listed) != 1 || listed[0].GetAttemptId() != id ||
				listed[0].GetCaseId() != "work-ep-1" || listed[0].GetVersion() != int64(retained.Version) {
				t.Fatalf("work item list did not retain exactly the original draft: %v", listed)
			}
			if other := listDrafts("work-not-present"); len(other) != 0 {
				t.Fatalf("work item filter returned another item's draft: %v", other)
			}
			// A changed intent must not be collapsed into the retained draft.
			// It is independently proposed and cannot use the old approval.
			rawArgs, err := json.Marshal(s.args)
			must(t, err)
			var changed map[string]any
			must(t, json.Unmarshal(rawArgs, &changed))
			changed["arguments"].(map[string]any)["title"] = "A distinct successor draft"
			fresh, failed := e.callTool(t, token, "new-intent", s.tool, changed).structured(t)
			freshID, ok := fresh["attempt_id"].(string)
			if failed || !ok || freshID == id || fresh["status"] != "escalated" {
				t.Fatalf("changed draft intent did not receive a new approval: %v error=%t", fresh, failed)
			}
			newAttempt := e.attempt(tenantA, freshID)
			if newAttempt.Permit != nil || newAttempt.Episode == nil || newAttempt.Episode.EpisodeID != "ep-new" ||
				reflect.DeepEqual(newAttempt.ApprovalDigest, original.ApprovalDigest) || s.writeCount() != s.baseline+1 ||
				e.count(tenantA, "SELECT count(*) FROM authority_effect_attempts WHERE effect_type = $1", effectargs.GitHubPullRequestCreateDraft) != 2 {
				t.Fatalf("changed intent reused authority or wrote before approval: %+v", newAttempt)
			}
			listed = listDrafts("work-ep-1")
			ids := map[string]bool{}
			for _, attempt := range listed {
				ids[attempt.GetAttemptId()] = true
			}
			if len(listed) != 2 || !ids[id] || !ids[freshID] {
				t.Fatalf("work item list did not distinguish the original and changed intent: %v", listed)
			}
			// A mismatched branch prerequisite is refused before admission.
			// It must not be mistaken for an independently denied attempt.
			mismatched, failed := e.callTool(t, token, "wrong-branch", s.tool, map[string]any{
				"target": repoB, "arguments": s.args["arguments"],
			}).structured(t)
			if !failed || mismatched["reason_code"] != "PRECONDITION_FAILED" || mismatched["attempt_id"] != nil {
				t.Fatalf("mismatched branch prerequisite = %v error=%t", mismatched, failed)
			}
			// Supply the second repository's valid, observed prerequisite.
			// The draft mandate excludes it, so admission must record a
			// separate denial instead of replaying the original draft.
			targetChanged, failed := e.callTool(t, token, "other-target", s.tool, otherTargetArgs).structured(t)
			targetID, ok := targetChanged["attempt_id"].(string)
			if !failed || !ok || targetID == id || targetID == freshID || targetChanged["state"] != "DENIED" || targetChanged["reason_code"] != "EFFECT_OUT_OF_SCOPE" {
				t.Fatalf("changed target did not receive independent denial: %v error=%t", targetChanged, failed)
			}
			targetAttempt := e.attempt(tenantA, targetID)
			if targetAttempt.Target != repoB || targetAttempt.Permit != nil {
				t.Fatalf("changed target retained original authority: %+v", targetAttempt)
			}
			// Use a separately signed, legitimate executor episode for a
			// different work item, not an untrusted work field in tool args.
			claims := jwt.MapClaims{
				"iss": "helm-continuation-proof", "aud": "helm-gateway-executor:proof", "sub": "agt:seat-1",
				"tenant_id": tenantA, "workspace_id": workspace, "act": map[string]string{"sub": cpActor},
				"scope": "helm.gateway.propose helm.gateway.read", "jti": "jti-other-work",
				"iat": i.now.Unix(), "exp": i.now.Add(5 * time.Minute).Unix(),
				"helm_executor": map[string]string{"client": "codex"},
				"helm_episode": map[string]string{
					"episode_id": "ep-other-work", "work_item_id": "work-other", "organization_version_id": "ver-1",
				},
			}
			otherJWT := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
			otherJWT.Header["kid"] = "kid-continuation"
			otherToken, err := otherJWT.SignedString(i.key)
			must(t, err)
			workChanged, _ := e.callTool(t, otherToken, "other-work", s.tool, s.args).structured(t)
			workID, ok := workChanged["attempt_id"].(string)
			if !ok || workID == id || workID == freshID || workID == targetID {
				t.Fatalf("changed work item did not receive independent admission: %v", workChanged)
			}
			workAttempt := e.attempt(tenantA, workID)
			if workAttempt.Episode == nil || workAttempt.Episode.EpisodeID != "ep-other-work" ||
				workAttempt.Permit != nil || (workAttempt.State != "DENIED" && workAttempt.State != "ESCALATED") {
				t.Fatalf("changed work item inherited original permission: %+v", workAttempt)
			}
			if other := listDrafts("work-other"); len(other) != 1 || other[0].GetAttemptId() != workID {
				t.Fatalf("other work item list = %v", other)
			}
			if originalList := listDrafts("work-ep-1"); len(originalList) != 3 {
				t.Fatalf("original work item list = %v", originalList)
			}
			if s.writeCount() != s.baseline+1 || s.readCount() != readCount ||
				otherProvider.AppliedPull("helm/signed-draft") != 0 ||
				e.count(tenantA, "SELECT count(*) FROM authority_effect_attempts WHERE effect_type = $1", effectargs.GitHubPullRequestCreateDraft) != 4 {
				t.Fatal("changed target or work item duplicated the original provider effect")
			}
		})
	}
}

func signedDraftReader(t *testing.T, e *env, i *signedContinuationIssuer) func(string) []*gatewayv1.EffectAttempt {
	t.Helper()
	ctx := context.Background()
	// T97 calls for ListAttempts by work item, not just a SQL row count.
	// A work item's verified episode binding is persisted as case_id.
	// Use a separately authenticated service reader with no episode scope;
	// the successor's own episode token must not broaden ordinary lists.
	reader := &server.Server{Admission: e.svc, Auth: &server.Authenticator{
		Validator: jwks.NewJWKSValidator(jwks.JWKSConfig{
			JWKSURL: i.keysURL, Issuer: "helm-continuation-proof", Audience: "helm-gateway-admin:proof",
			Algorithms: []string{"RS256"}, RequiredActor: cpActor,
			MaxTokenTTL: 15 * time.Minute, AllowInsecureLoopback: true,
		}), Actor: cpActor,
	}}
	// The executor uses a deliberately advanced logical clock. The
	// admin JWT parser uses wall time, so issue this independent
	// service credential at wall time without moving the executor clock.
	readerIssuer := *i
	readerIssuer.now = time.Now().UTC().Truncate(time.Second)
	readToken := signedReassignmentServiceToken(t, &readerIssuer, "svc:compiler", tenantA, workspace, server.ScopeRead)
	return func(work string) []*gatewayv1.EffectAttempt {
		t.Helper()
		req := connect.NewRequest(&gatewayv1.ListAttemptsRequest{
			EffectType: effectargs.GitHubPullRequestCreateDraft,
			WorkRef:    &gatewayv1.ListAttemptsRequest_CaseId{CaseId: work},
		})
		req.Header().Set("Authorization", "Bearer "+readToken)
		response, err := reader.ListAttempts(ctx, req)
		must(t, err)
		if response.Msg.GetNextPageToken() != "" {
			t.Fatal("unexpected pagination for the isolated draft fixture")
		}
		return response.Msg.GetAttempts()
	}
}

// Both listener profiles must replay the actual draft write, not merely a
// read effect. Reuse the native grant installer fixture; the CP producer
// and real provider are deliberately outside this isolated proof.
func proveSignedDraftCrossSeat(t *testing.T, profile string, drop bool) {
	t.Helper()
	ctx := context.Background()
	e, fake := realGitHubEnv(t)
	i := newSignedContinuationIssuer(t)
	client := "codex"
	if profile == "worker" {
		client = ""
		i.validator = jwks.NewJWKSValidator(jwks.JWKSConfig{
			JWKSURL: i.keysURL, Issuer: "helm-continuation-proof", Audience: "helm-gateway-worker:proof",
			Algorithms: []string{"RS256"}, RequiredActor: cpActor, RejectExecutor: true,
			MaxTokenTTL: 15 * time.Minute, AllowInsecureLoopback: true, Now: func() time.Time { return i.now },
		})
	}
	e.auth.Validator = i.validator
	old := signedReassignmentToken(t, i, "seat-1", "ep-seat-1", profile, client, nil)
	// Both branch prerequisite and draft must be created with the signed
	// source identity so the native drain binds their actual listener profile.
	proposeAndApprove := func(tool string, args map[string]any, key string) string {
		t.Helper()
		got, failed := e.callTool(t, old, key, tool, args).structured(t)
		id, ok := got["attempt_id"].(string)
		if failed || !ok || got["status"] != "escalated" {
			t.Fatalf("source proposal = %v error=%t", got, failed)
		}
		attempt := e.attempt(tenantA, id)
		_, existing, err := e.svc.Approve(ctx, admission.Caller{
			TenantID: tenantA, WorkspaceID: workspace, PrincipalID: "human-b", ActorID: cpActor,
		}, admission.Token{Issuer: "helm-continuation-proof", ID: "cross-seat-" + key,
			Scope: server.ScopeDecide, ExpiresAt: time.Now().Add(time.Minute)},
			admission.DecideInput{AttemptID: id, ApprovalDigest: attempt.ApprovalDigest, Reason: "approved"})
		must(t, err)
		if existing {
			t.Fatal("source approval unexpectedly replayed")
		}
		return id
	}
	dispatch := func(id string) admission.Attempt {
		t.Helper()
		result, existing, err := e.svc.Dispatch(ctx, admission.Caller{
			TenantID: tenantA, WorkspaceID: workspace, PrincipalID: cpActor,
		}, id)
		must(t, err)
		if existing {
			t.Fatal("first dispatch unexpectedly replayed")
		}
		return result
	}
	const head = "helm/cross-seat-draft"
	branchID := proposeAndApprove("github_branch_create_from_changes", branchToolArgs(fake, head), "branch")
	if branch := dispatch(branchID); branch.State != "OBSERVED" || branch.Outcome != "SUCCEEDED" {
		t.Fatalf("source branch prerequisite = %+v", branch)
	}
	args := pullToolArgs(branchID, head, fake.HeadSHA(head))
	const tool = "github_pull_request_create_draft"
	id := proposeAndApprove(tool, args, "draft")
	fake.SetApplyThenDrop(false, drop)
	wantState, wantStatus, wantExposure := "OBSERVED", "succeeded", "confirmed"
	if drop {
		wantState, wantStatus, wantExposure = "UNKNOWN", "reconciling", "held"
	}
	if draft := dispatch(id); draft.State != wantState || len(draft.Exposures) != 1 ||
		draft.Exposures[0].Kind != wantExposure || fake.AppliedPull(head) != 1 {
		t.Fatalf("source draft = %+v writes=%d", draft, fake.AppliedPull(head))
	}
	installer, err := reassignment.New(e.runtime)
	must(t, err)
	raw, grant := signedGrantManifest(t, []string{branchID, id}, i.now, profile, client, cpActor)
	effect := seedReassignmentApproval(t, e, raw)
	digest := sha256.Sum256(raw)
	if installed := installer.Dispatch(ctx, nil, effect, digest[:]); installed.Status != adapters.DispatchSent {
		t.Fatalf("native grant installation = %+v", installed)
	}
	if observed := installer.Observe(ctx, nil, effect); observed.Outcome != adapters.OutcomeSucceeded {
		t.Fatalf("native grant readback = %+v", observed)
	}
	claim := map[string]any{
		"version": "helm.reassignment.v1", "grant_id": grant["reassignment_id"], "generation": 1,
		"manifest_digest": grant["manifest_digest"], "application_digest": "sha256:" + strings.Repeat("d", 64),
		"work_item_id": "work-ep-1", "recipient": grant["recipient"],
	}
	token := signedReassignmentToken(t, i, "seat-2", "ep-seat-2", profile, client, claim)
	before := reassignmentLedgerSnapshot(t, e)
	reads := fake.PullReads(head)
	// A still-unexpired source credential must not replay the draft after
	// the signed cross-seat grant is installed.
	oldReplay, failed := e.callTool(t, old, "old-seat-replay", tool, args).structured(t)
	if !failed || oldReplay["status"] != "not_found" {
		t.Fatalf("drained source retained draft access: %v error=%t", oldReplay, failed)
	}
	check := func(r reply) {
		t.Helper()
		got, failed := r.structured(t)
		if failed || got["status"] != wantStatus || got["attempt_id"] != id {
			t.Fatalf("cross-seat draft replay = %v error=%t want %s", got, failed, wantStatus)
		}
	}
	e.srv.CloseClientConnections()
	check(e.callTool(t, token, "modern-replay", tool, args))
	init := e.legacy(t, token, "", "legacy-init", "initialize", map[string]any{
		"protocolVersion": "2025-11-25", "capabilities": map[string]any{},
		"clientInfo": map[string]string{"name": "recipient", "version": "1"},
	})
	if init.Status != http.StatusOK {
		t.Fatalf("legacy recipient initialization = %d", init.Status)
	}
	// Use different legacy transport identifiers and a genuinely reordered
	// argument representation in each listener profile after reassignment.
	fields := args["arguments"].(map[string]any)
	keys := make([]string, 0, len(fields))
	for key := range fields {
		keys = append(keys, key)
	}
	sort.Sort(sort.Reverse(sort.StringSlice(keys)))
	pairs := make([]string, 0, len(keys))
	for _, key := range keys {
		k, err := json.Marshal(key)
		must(t, err)
		v, err := json.Marshal(fields[key])
		must(t, err)
		pairs = append(pairs, string(k)+": "+string(v))
	}
	reordered := json.RawMessage("{" + strings.Join(pairs, ", ") + "}")
	canonical, err := json.Marshal(fields)
	must(t, err)
	if len(keys) < 2 || strings.ReplaceAll(strings.ReplaceAll(string(reordered), ": ", ":"), ", ", ",") == string(canonical) {
		t.Fatal("fixture did not change argument key order")
	}
	variant := map[string]any{
		"target":    strings.Replace(repoA, "/acme/", "/ACME/", 1),
		"arguments": reordered,
	}
	for _, session := range []string{"recipient-session-one", "recipient-session-two"} {
		request, err := json.MarshalIndent(map[string]any{
			"jsonrpc": "2.0", "id": session, "method": "tools/call",
			"params": map[string]any{"name": tool, "arguments": variant},
		}, "", "  ")
		must(t, err)
		e.srv.CloseClientConnections()
		check(e.post(t, token, map[string]string{
			"MCP-Protocol-Version": "2025-11-25", "Mcp-Session-Id": session,
		}, string(request)))
	}
	if after := reassignmentLedgerSnapshot(t, e); !reflect.DeepEqual(before, after) {
		for table, rows := range before {
			if after[table] != rows {
				t.Errorf("cross-seat draft replay changed %s rows", table)
			}
		}
		t.FailNow()
	}
	// Verify the same externally readable work-item result in both listener profiles.
	listDrafts := signedDraftReader(t, e, i)
	listed := listDrafts("work-ep-1")
	if len(listed) != 1 || listed[0].GetAttemptId() != id ||
		listed[0].GetCaseId() != "work-ep-1" || listed[0].GetVersion() != int64(e.attempt(tenantA, id).Version) {
		t.Fatalf("cross-seat work item did not retain the original draft: %v", listed)
	}
	if other := listDrafts("work-not-present"); len(other) != 0 {
		t.Fatalf("cross-seat work item filter returned another item's draft: %v", other)
	}
	if fake.AppliedPull(head) != 1 || fake.PullReads(head) != reads ||
		e.count(tenantA, "SELECT count(*) FROM authority_effect_attempts WHERE effect_type = $1", effectargs.GitHubPullRequestCreateDraft) != 1 {
		t.Fatal("cross-seat replay changed provider state or duplicated the draft")
	}
}

// The earlier episode's draft approval stays on the control-plane resume
// path. Replaying a pending or admitted attempt must not dispatch it from MCP.
func proveSignedDraftApprovalResume(t *testing.T) {
	t.Helper()
	ctx := context.Background()
	e, fake := realGitHubEnv(t)
	s := setupGitHubWrite(t, e, fake, effectargs.GitHubPullRequestCreateDraft, "helm/approval-resume")
	i := newSignedContinuationIssuer(t)
	e.auth.Validator = i.validator
	oldExpiry := i.now.Add(time.Minute)
	old := i.token(t, "ep-1", "claude-code", i.now, oldExpiry, nil)
	first, failed := e.callTool(t, old, "pending-draft", s.tool, s.args).structured(t)
	id, ok := first["attempt_id"].(string)
	if failed || !ok || first["status"] != "escalated" {
		t.Fatalf("original pending draft = %v error=%t", first, failed)
	}
	original := e.attempt(tenantA, id)
	if len(original.ApprovalDigest) == 0 || original.Permit != nil {
		t.Fatalf("original pending approval = %+v", original)
	}
	i.now = oldExpiry.Add(40 * time.Second)
	grant := continuationGrant(i, id, oldExpiry)
	grant["sources"].([]any)[0].(map[string]any)["episode_id"] = "ep-1"
	token := i.token(t, "ep-new", "codex", i.now, i.now.Add(5*time.Minute), grant)
	checkReplay := func(key, wantState string) {
		t.Helper()
		before := reassignmentLedgerSnapshot(t, e)
		reads := s.readCount()
		e.srv.CloseClientConnections()
		got, failed := e.callTool(t, token, key, s.tool, s.args).structured(t)
		if failed || got["attempt_id"] != id || got["state"] != wantState {
			t.Fatalf("approval resume replay = %v error=%t want state %s", got, failed, wantState)
		}
		if !reflect.DeepEqual(before, reassignmentLedgerSnapshot(t, e)) ||
			s.writeCount() != s.baseline || s.readCount() != reads {
			t.Fatal("MCP replay changed the original approval ledger or reached the provider")
		}
	}
	checkReplay("before-approval", "ESCALATED")
	_, existing, err := e.svc.Approve(ctx, admission.Caller{
		TenantID: tenantA, WorkspaceID: workspace, PrincipalID: "human-b", ActorID: cpActor,
	}, admission.Token{Issuer: "helm-continuation-proof", ID: "resume-original-draft",
		Scope: server.ScopeDecide, ExpiresAt: time.Now().Add(time.Minute)},
		admission.DecideInput{AttemptID: id, ApprovalDigest: original.ApprovalDigest, Reason: "approved"})
	must(t, err)
	if existing {
		t.Fatal("first approval unexpectedly replayed")
	}
	checkReplay("after-approval", "ADMITTED")
	listDrafts := signedDraftReader(t, e, i)
	listed := listDrafts("work-ep-1")
	if len(listed) != 1 || listed[0].GetAttemptId() != id {
		t.Fatalf("resume path duplicated the pending draft: %v", listed)
	}
	cp := admission.Caller{TenantID: tenantA, WorkspaceID: workspace, PrincipalID: cpActor}
	done, existing, err := e.svc.Dispatch(ctx, cp, id)
	must(t, err)
	if existing || done.State != "OBSERVED" || done.Outcome != "SUCCEEDED" ||
		s.writeCount() != s.baseline+1 {
		t.Fatalf("control-plane resume did not perform the original draft once: %+v", done)
	}
	again, failed := e.callTool(t, token, "after-resume", s.tool, s.args).structured(t)
	if failed || again["attempt_id"] != id || again["status"] != "succeeded" ||
		s.writeCount() != s.baseline+1 {
		t.Fatalf("completed approval replay = %v error=%t", again, failed)
	}
}

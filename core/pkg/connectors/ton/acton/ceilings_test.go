package acton

import (
	"context"
	"encoding/json"
	"math"
	"strings"
	"testing"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/contracts"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/proofgraph"
)

// The connector's configuration sets the P0 ceilings; the permit carries the
// policy hash and any approval. A request can set none of them.

func testnetCeilings() P0Ceilings {
	ceilings := DefaultP0Ceilings()
	ceilings.MaxTONSpendPerAction = "0.10"
	ceilings.AllowTestnetDeploy = true
	return ceilings
}

func ceilingsConnector(t *testing.T, ceilings P0Ceilings) (*Connector, *fakeExecutor) {
	t.Helper()
	exec := &fakeExecutor{stdout: []byte(`{"tx_hash":"abc"}`)}
	return NewConnector(Config{
		DefaultP0:    ceilings,
		Runner:       Runner{Executor: exec, SandboxID: "s1"},
		SandboxGrant: sealedGrant(t, true, false),
	}), exec
}

func testnetDeploy(spend string, extra map[string]any) map[string]any {
	manifest := scriptManifest("contracts/scripts/deploy.tolk", "sha256:script", NetworkTestnet)
	manifest.ExpectedEffects[0].MaxTONSpend = spend
	params := map[string]any{
		"script_path":           "contracts/scripts/deploy.tolk",
		"script_hash":           "sha256:script",
		"tolk_compiler_version": "fixture-tolk-1.0.0",
		"wallet_ref":            "wallet:tenant-test-ton-1",
		"max_ton_spend":         spend,
		"script_manifest":       manifest,
		"expected_effects":      manifest.ExpectedEffects,
	}
	for k, v := range extra {
		params[k] = v
	}
	return params
}

func mainnetVerify(extra map[string]any) map[string]any {
	params := map[string]any{
		"address":               "EQDfixture",
		"source_path":           "contracts/main.tolk",
		"tolk_compiler_version": "fixture-tolk-1.0.0",
		"wallet_ref":            "wallet:tenant-prod-ton-1",
		"max_ton_spend":         "0",
		"expected_effects":      []ExpectedEffect{{EffectKind: "TON_VERIFY", EffectClass: EffectIrreversible}},
		"evidence_requirements": map[string]any{"require_verifier_dry_run": true},
	}
	for k, v := range extra {
		params[k] = v
	}
	return params
}

// executeBound runs a call under a permit that also binds the given evidence.
func executeBound(t *testing.T, c *Connector, action ActionURN, params map[string]any, bindings map[string]string) *ActonReceipt {
	t.Helper()
	permit := effectPermit()
	permit.Scope.AllowedAction = string(action)
	bindPermitToGrant(t, permit, c.defaultGrant)
	for k, v := range bindings {
		permit.EvidenceBindings[k] = v
	}
	out, err := c.Execute(context.Background(), permit, string(action), params)
	if err != nil {
		t.Fatal(err)
	}
	return out.(*ActonReceipt)
}

// recordedEnvelope is the envelope the connector put in its proof graph.
func recordedEnvelope(t *testing.T, c *Connector) ActonCommandEnvelope {
	t.Helper()
	for _, node := range c.graph.AllNodes() {
		if node.Kind != proofgraph.NodeTypeIntent {
			continue
		}
		var env ActonCommandEnvelope
		if err := json.Unmarshal(node.Payload, &env); err != nil {
			t.Fatal(err)
		}
		return env
	}
	t.Fatal("no intent was recorded")
	return ActonCommandEnvelope{}
}

func TestRequestCannotSetAuthority(t *testing.T) {
	wide := map[string]any{"MAX_TON_SPEND_PER_ACTION": "1000", "ALLOW_TESTNET_DEPLOY": true}
	for name, tc := range map[string]struct {
		spend string
		set   map[string]any
		want  ReasonCode
		says  string
	}{
		"wider ceilings":               {"500", map[string]any{"p0_ceilings": wide}, ReasonArgvRejected, "p0_ceilings are not trusted"},
		"wider ceilings, small spend":  {"0.05", map[string]any{"p0_ceilings": wide}, ReasonArgvRejected, "p0_ceilings are not trusted"},
		"the connector's own ceilings": {"0.05", map[string]any{"p0_ceilings": testnetCeilings()}, ReasonArgvRejected, "p0_ceilings are not trusted"},
		"null ceilings":                {"0.05", map[string]any{"p0_ceilings": nil}, ReasonArgvRejected, "p0_ceilings are not trusted"},
		"another ceilings hash":        {"0.05", map[string]any{"p0_ceilings_hash": "sha256:other"}, ReasonArgvRejected, "p0_ceilings_hash"},
		"another policy hash":          {"0.05", map[string]any{"policy_hash": "sha256:other"}, ReasonArgvRejected, "policy_hash"},
		"an approval nobody gave":      {"0.05", map[string]any{"approval_ref": "approval:invented"}, ReasonArgvRejected, "approval_ref"},
		"another action":               {"0.05", map[string]any{"action_urn": string(ActionBuild)}, ReasonArgvRejected, "does not authorize"},
		"another grant hash":           {"0.05", map[string]any{"sandbox_grant_hash": "sha256:other"}, ReasonSandboxGrantRequired, "sandbox_grant_hash"},
		"another grant":                {"0.05", map[string]any{"sandbox_grant_ref": "grant:invented"}, ReasonSandboxGrantRequired, "sandbox_grant_ref"},
	} {
		t.Run(name, func(t *testing.T) {
			connector, exec := ceilingsConnector(t, testnetCeilings())
			receipt := executeBound(t, connector, ActionScriptTestnet, testnetDeploy(tc.spend, tc.set), nil)
			said, _ := receipt.Metadata["policy_reason"].(string)
			if receipt.Verdict != contracts.VerdictDeny || receipt.ReasonCode != tc.want || !strings.Contains(said, tc.says) || exec.calls != 0 {
				t.Fatalf("got %s/%s (%s), calls=%d, want %s about %s", receipt.Verdict, receipt.ReasonCode, said, exec.calls, tc.want, tc.says)
			}
			env := recordedEnvelope(t, connector)
			if env.P0CeilingsHash != connector.defaultP0.Hash() || env.PolicyHash != effectPermit().PolicyHash || env.ApprovalRef != "" {
				t.Fatalf("the record names authority of the request: ceilings %s, policy %s, approval %q", env.P0CeilingsHash, env.PolicyHash, env.ApprovalRef)
			}
			if grant := connector.defaultGrant; (env.SandboxGrantHash != "" && env.SandboxGrantHash != grant.GrantHash) || (env.SandboxGrantRef != "" && env.SandboxGrantRef != grant.GrantID) {
				t.Fatalf("the record names a grant nothing checked: %s %s", env.SandboxGrantRef, env.SandboxGrantHash)
			}
		})
	}
}

// The command must not run when its call cannot be written down.
func TestACallThatCannotBeRecordedDoesNotRun(t *testing.T) {
	connector, exec := ceilingsConnector(t, testnetCeilings())
	permit := effectPermit()
	permit.Scope.AllowedAction = string(ActionScriptTestnet)
	bindPermitToGrant(t, permit, connector.defaultGrant)
	params := testnetDeploy("0.05", map[string]any{"metadata": map[string]interface{}{"x": math.NaN()}})
	if out, err := connector.Execute(context.Background(), permit, string(ActionScriptTestnet), params); err == nil || exec.calls != 0 {
		t.Fatalf("got %v, %v, calls=%d", out, err, exec.calls)
	}
}

func TestConnectorCeilingsJudgeAndAreRecorded(t *testing.T) {
	hash := testnetCeilings().Hash()
	for name, tc := range map[string]struct {
		params map[string]any
		want   ReasonCode
	}{
		"under the ceiling": {testnetDeploy("0.05", nil), ReasonOK},
		"at the ceiling":    {testnetDeploy("0.10", nil), ReasonOK},
		// The gateway adapter names the ceilings in force.
		"naming what is in force": {testnetDeploy("0.05", map[string]any{"p0_ceilings_hash": hash, "policy_hash": effectPermit().PolicyHash}), ReasonOK},
		"over the ceiling":        {testnetDeploy("0.50", nil), ReasonSpendCeilingExceeded},
		"not a number":            {testnetDeploy("NaN", nil), ReasonSpendCeilingExceeded},
		"negative":                {testnetDeploy("-5", nil), ReasonSpendCeilingExceeded},
		"negative, rounds to 0":   {testnetDeploy("-1e-400", nil), ReasonSpendCeilingExceeded},
		"infinite":                {testnetDeploy("Inf", nil), ReasonSpendCeilingExceeded},
	} {
		t.Run(name, func(t *testing.T) {
			connector, exec := ceilingsConnector(t, testnetCeilings())
			receipt := executeBound(t, connector, ActionScriptTestnet, tc.params, nil)
			if receipt.ReasonCode != tc.want || (exec.calls == 1) != (tc.want == ReasonOK) {
				t.Fatalf("got %s/%s, calls=%d, want %s", receipt.Verdict, receipt.ReasonCode, exec.calls, tc.want)
			}
			env := recordedEnvelope(t, connector)
			if env.P0CeilingsHash != hash || env.SandboxGrantRef != "grant-1" || env.SandboxGrantHash != connector.defaultGrant.GrantHash {
				t.Fatalf("recorded ceilings %s, grant %s %s, want the connector's", env.P0CeilingsHash, env.SandboxGrantRef, env.SandboxGrantHash)
			}
		})
	}

	// A ceiling that is not an amount admits nothing.
	for _, limit := range []string{"NaN", "Inf", "-1", ""} {
		ceilings := testnetCeilings()
		ceilings.MaxTONSpendPerAction = limit
		connector, exec := ceilingsConnector(t, ceilings)
		if receipt := executeBound(t, connector, ActionScriptTestnet, testnetDeploy("0", nil), nil); receipt.ReasonCode != ReasonSpendCeilingExceeded || exec.calls != 0 {
			t.Fatalf("ceiling %q: got %s/%s, calls=%d", limit, receipt.Verdict, receipt.ReasonCode, exec.calls)
		}
	}
}

func TestMainnetNeedsAnApprovalThePermitBinds(t *testing.T) {
	bound := map[string]string{"approval_ref": "approval:1"}
	for name, tc := range map[string]struct {
		request  map[string]any
		bindings map[string]string
		verdict  contracts.Verdict
	}{
		"no approval":                 {nil, nil, contracts.VerdictEscalate},
		"approval from the request":   {map[string]any{"approval_ref": "x"}, nil, contracts.VerdictDeny},
		"another approval":            {map[string]any{"approval_ref": "x"}, bound, contracts.VerdictDeny},
		"approval in the permit":      {nil, bound, contracts.VerdictAllow},
		"the same in request as well": {map[string]any{"approval_ref": "approval:1"}, bound, contracts.VerdictAllow},
	} {
		t.Run(name, func(t *testing.T) {
			connector, exec := ceilingsConnector(t, DefaultP0Ceilings())
			receipt := executeBound(t, connector, ActionVerifyMainnet, mainnetVerify(tc.request), tc.bindings)
			if receipt.Verdict != tc.verdict || (exec.calls == 1) != (tc.verdict == contracts.VerdictAllow) {
				t.Fatalf("got %s/%s, calls=%d, want %s", receipt.Verdict, receipt.ReasonCode, exec.calls, tc.verdict)
			}
			if got := recordedEnvelope(t, connector).ApprovalRef; got != tc.bindings["approval_ref"] {
				t.Fatalf("recorded approval %q, want the permit's %q", got, tc.bindings["approval_ref"])
			}
		})
	}
}

// A call refused before its envelope is built commits to the ceilings too.
func TestEarlyRefusalCommitsToTheCeilings(t *testing.T) {
	hashes := map[string]bool{}
	for _, ceilings := range []P0Ceilings{DefaultP0Ceilings(), testnetCeilings()} {
		connector, _ := ceilingsConnector(t, ceilings)
		receipt := executeBound(t, connector, "missing.action", map[string]any{}, nil)
		if receipt.ReasonCode != ReasonUnknownCommand {
			t.Fatalf("got %s/%s", receipt.Verdict, receipt.ReasonCode)
		}
		hashes[receipt.RequestHash] = true
	}
	if len(hashes) != 2 {
		t.Fatal("two connectors with other ceilings gave one request hash")
	}
}

func TestDefaultCeilingsShareNoVersionList(t *testing.T) {
	ceilings := DefaultP0Ceilings()
	ceilings.AllowedActonVersions[0], ceilings.AllowedTolkCompilerVersions[0] = "evil", "evil"
	if next := DefaultP0Ceilings(); stringIn("evil", next.AllowedActonVersions) || stringIn("evil", next.AllowedTolkCompilerVersions) {
		t.Fatal("editing one connector's ceilings changed the defaults of the next")
	}
}

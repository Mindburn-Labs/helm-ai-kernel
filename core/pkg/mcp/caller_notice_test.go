package mcp

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/contracts"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/guardian"
	"github.com/stretchr/testify/require"
)

type fixedDecisionEvaluator struct{ decision contracts.DecisionRecord }

func (e fixedDecisionEvaluator) EvaluateDecision(context.Context, guardian.DecisionRequest) (*contracts.DecisionRecord, error) {
	decision := e.decision
	return &decision, nil
}

func callPrivacyTool(t *testing.T, decision contracts.DecisionRecord, arguments map[string]any, result ToolExecutionResponse) ToolExecutionResponse {
	t.Helper()
	firewall := NewGovernanceFirewall(fixedDecisionEvaluator{decision}, privacyCatalog(t))
	response, err := firewall.WrapToolHandler(func(context.Context, ToolExecutionRequest) (ToolExecutionResponse, error) {
		return result, nil
	})(t.Context(), ToolExecutionRequest{ToolName: "privacy-tool", SessionID: "session-1", Arguments: arguments})
	require.NoError(t, err)
	return response
}

func TestPolicyDenialNamesReasonCodeAndNextStep(t *testing.T) {
	for name, test := range map[string]struct {
		decision contracts.DecisionRecord
		code     contracts.ReasonCode
		want     []string
	}{
		"no policy": {
			contracts.DecisionRecord{Verdict: "DENY", ReasonCode: "NO_POLICY_DEFINED", Reason: "private detail"},
			contracts.ReasonNoPolicy,
			[]string{"policy violation", "Reason code: NO_POLICY_DEFINED", "does not allow privacy-tool", "--policy <file>"},
		},
		"requirement": {
			contracts.DecisionRecord{Verdict: "DENY", ReasonCode: "MISSING_REQUIREMENT", Reason: "private detail"},
			contracts.ReasonMissingRequirement,
			[]string{"Reason code: MISSING_REQUIREMENT", "rule for privacy-tool", "The receipt names the requirement"},
		},
		"approval": {
			contracts.DecisionRecord{Verdict: "ESCALATE", ReasonCode: "APPROVAL_REQUIRED", Reason: "private detail"},
			contracts.ReasonApprovalRequired,
			[]string{"requires approval", "Reason code: APPROVAL_REQUIRED", "before the operator approves it"},
		},
		"unknown code": {
			contracts.DecisionRecord{Verdict: "DENY", ReasonCode: "not a registered code", Reason: "private detail"},
			contracts.ReasonPDPDeny,
			[]string{"Reason code: PDP_DENY"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			response := callPrivacyTool(t, test.decision, nil, ToolExecutionResponse{Content: "must not run"})
			require.True(t, response.IsError)
			require.Equal(t, test.code, response.runtimeReasonCode)
			for _, want := range append(test.want, "Access Denied: governance", "docs/guides/deny-reason-codes.md") {
				require.Contains(t, response.Content, want)
			}
			require.NotContains(t, response.Content, "private detail")
			require.NotContains(t, response.Content, "not a registered code")
		})
	}
}

func TestRESTDenialReturnsTheReasonCodeOfTheDecision(t *testing.T) {
	catalog := privacyCatalog(t)
	firewall := NewGovernanceFirewall(fixedDecisionEvaluator{contracts.DecisionRecord{Verdict: "DENY", ReasonCode: "NO_POLICY_DEFINED"}}, catalog)
	gateway := NewGateway(catalog, GatewayConfig{}, WithGovernedExecutor(firewall.GovernedExecutor(func(context.Context, ToolExecutionRequest) (ToolExecutionResponse, error) {
		t.Error("a denied call ran")
		return ToolExecutionResponse{}, nil
	})))
	defer gateway.sessions.Stop()
	mux := http.NewServeMux()
	gateway.RegisterRoutes(mux)
	request := httptest.NewRequest(http.MethodPost, "/mcp/v1/execute", strings.NewReader(`{"method":"privacy-tool","params":{}}`))
	request.Header.Set("MCP-Session-Id", initializeMCPTestSession(t, mux))
	recorder := httptest.NewRecorder()
	mux.ServeHTTP(recorder, request)
	require.Equal(t, http.StatusForbidden, recorder.Code, recorder.Body.String())
	var response MCPToolCallResponse
	require.NoError(t, json.Unmarshal(recorder.Body.Bytes(), &response))
	require.Equal(t, "NO_POLICY_DEFINED", response.ReasonCode)
}

func TestResultSaysThatItWasRedacted(t *testing.T) {
	allow := contracts.DecisionRecord{Verdict: "ALLOW"}
	const original = "owner a@example.com, backup b@example.com, call +1 415 555 2671"
	document := map[string]any{"text": original}

	response := callPrivacyTool(t, allow, nil, ToolExecutionResponse{
		Content: original, ContentItems: StructuredTextContent(document, original), StructuredContent: document,
	})
	require.Equal(t, []string{"email", "phone"}, response.Redactions)
	payload := ToolResultPayload(response)
	require.Equal(t, response.Redactions, payload["redactions"])
	items := payload["content"].([]ToolContentItem)
	require.Len(t, items, 2)
	require.Equal(t, "HELM replaced values that look like personal data (email, phone) in this result, so do not write it back to its source.", items[1].Text)

	// A plain text result keeps its text and gains the notice.
	response = callPrivacyTool(t, allow, nil, ToolExecutionResponse{Content: "call +1 415 555 2671"})
	items = ToolResultPayload(response)["content"].([]ToolContentItem)
	require.Len(t, items, 2)
	require.Equal(t, "call [REDACTED_PHONE]", items[0].Text)

	response = callPrivacyTool(t, allow, nil, ToolExecutionResponse{Content: "done", StructuredContent: map[string]any{"owner": "a@example.com"}})
	require.Equal(t, []string{"email"}, response.Redactions)
}

func TestResultSaysThatTheArgumentsWereRedacted(t *testing.T) {
	response := callPrivacyTool(t, contracts.DecisionRecord{Verdict: "ALLOW"},
		map[string]any{"content": "call +1 415 555 2671"}, ToolExecutionResponse{Content: "written"})
	require.Empty(t, response.Redactions)
	items := ToolResultPayload(response)["content"].([]ToolContentItem)
	require.Len(t, items, 2)
	require.Equal(t, "written", items[0].Text)
	require.Equal(t, "HELM replaced values that look like personal data (phone) in the arguments before the tool ran.", items[1].Text)
}

func TestNoticeDoesNotBlockAResultThatFitsWithoutIt(t *testing.T) {
	// Three items of the largest protected size, a phone number and a filler
	// that leaves fewer bytes than the notice needs.
	result := func(filler int, phone string) ToolExecutionResponse {
		items := []ToolContentItem{{Type: "text", Text: "call " + phone}}
		for _, size := range []int{1 << 20, 1 << 20, 1 << 20, filler} {
			items = append(items, ToolContentItem{Type: "text", Text: strings.Repeat("a", size)})
		}
		return ToolExecutionResponse{ContentItems: items}
	}
	expected := result(0, "[REDACTED_PHONE]")
	expected.Redactions = []string{"phone"}
	encoded, err := json.Marshal(expected)
	require.NoError(t, err)
	filler := MaxResponseBytes - len(encoded) - 20

	firewall := NewGovernanceFirewall(fixedDecisionEvaluator{}, privacyCatalog(t))
	response, err := firewall.protectToolExecutionResponse(t.Context(), result(filler, "+1 415 555 2671"), nil)
	require.NoError(t, err)
	require.Equal(t, []string{"phone"}, response.Redactions)
	require.Len(t, response.ContentItems, len(expected.ContentItems), "the notice does not fit")
}

func TestUnchangedResultHasNoNotice(t *testing.T) {
	const original = "run 42 finished"
	response := callPrivacyTool(t, contracts.DecisionRecord{Verdict: "ALLOW"},
		map[string]any{"path": "/tmp/out.txt"}, ToolExecutionResponse{Content: original})
	require.Empty(t, response.Redactions)
	payload := ToolResultPayload(response)
	require.NotContains(t, payload, "redactions")
	require.Equal(t, []ToolContentItem{{Type: "text", Text: original}}, payload["content"])
}

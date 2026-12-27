package modelgw

// quantum_posture: fake token claims against a loopback stub provider; no
// post-quantum claim.

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/admission"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/effectargs"
)

// TestPostgresIssuerPlantsNoFreeModelCall is helm-tracker#433 for model calls:
// whoever holds the issuer key can propose model.inference on the effect API
// before the model endpoint does, under the key the endpoint will derive and
// with a quote of zero. The endpoint prices the call itself and never claims
// the planted attempt, so each call spends the seat's budget. The planted
// attempt cannot be dispatched on the effect API either.
func TestPostgresIssuerPlantsNoFreeModelCall(t *testing.T) {
	for name, body := range map[string]string{
		"default output":  messagesRequest,
		"explicit output": strings.Replace(messagesRequest, `"stream":true`, `"stream":true,"max_tokens":64`, 1),
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, 1_000_000)
			e.anthropic.on(sseHandler(anthropicStream))
			// Known good: the first episode's call spends the provider's bill.
			if got := post(t, e.worker.URL, "/v1/messages", workerHeaders(tokenAgent), body); got.Status != http.StatusOK {
				t.Fatalf("the first call: %s", got)
			}
			if used, reserved := e.counters(); used != anthropicStreamCost || reserved != 0 {
				t.Fatalf("the first call: used %d reserved %d, want %d and 0", used, reserved, anthropicStreamCost)
			}
			first := e.attempts()[0]
			content, err := e.svc.GetContent(t.Context(), admission.Caller{TenantID: tenantA, WorkspaceID: workspace, PrincipalID: "x"}, first.ID)
			must(t, err)

			attacker := admission.Caller{TenantID: tenantA, WorkspaceID: workspace, PrincipalID: "agt:seat-1", ActorID: cpActor,
				Episode: &admission.Episode{EpisodeID: "ep-2", WorkItemID: "work-ep-2", OrganizationVersionID: "ver-1"}}
			// The key names the request the endpoint will forward or, when the
			// caller leaves the output size to the gateway, the request it got.
			digest := strings.TrimSuffix(strings.TrimPrefix(first.IdempotencyKey, "mi:ep-1:"), ":0")
			if body == messagesRequest {
				var args struct {
					API string `json:"api"`
				}
				must(t, json.Unmarshal(content, &args))
				digest = fmt.Sprintf("%x", sha256.Sum256([]byte(args.API+"\x00work-ep-2\x00"+body)))
			}
			var planted []string
			for _, slot := range []string{":0", ":1", ":2"} {
				key := "mi:ep-2:" + digest + slot
				a, _, err := e.svc.Propose(t.Context(), attacker, admission.ProposeInput{IdempotencyKey: key, CaseID: "work-ep-2",
					EffectType: effectargs.ModelInference, Target: first.Target, Arguments: content,
					Quote: []admission.Amount{{Unit: admission.UnitUSDMicros, Amount: 0}}})
				must(t, err)
				if a.State != "ADMITTED" {
					t.Fatalf("the planted attempt = %s %s", a.State, a.ReasonCode)
				}
				planted = append(planted, a.ID)
			}
			if got := post(t, e.worker.URL, "/v1/messages", workerHeaders(tokenAgentEp2), body); got.Status != http.StatusOK {
				t.Fatalf("the second call: %s", got)
			}
			if used, reserved := e.counters(); used != 2*anthropicStreamCost || reserved != 0 {
				t.Fatalf("after a planted attempt: used %d reserved %d, want %d and 0", used, reserved, 2*anthropicStreamCost)
			}
			// The planted keys were the endpoint's own: its call took the next one.
			for _, a := range e.attempts() {
				if a.Outcome == "SUCCEEDED" && a.ID != first.ID && !strings.HasSuffix(a.IdempotencyKey, ":3") {
					t.Fatalf("the second call used key %s, so nothing was planted in its way", a.IdempotencyKey)
				}
			}
			for _, id := range planted {
				a, _, err := e.svc.Dispatch(t.Context(), admission.Caller{TenantID: tenantA, WorkspaceID: workspace, PrincipalID: cpActor}, id)
				if err == nil && a.Outcome == "SUCCEEDED" {
					t.Errorf("the planted attempt %s was sent from the effect API", id)
				}
			}
			if n := e.anthropic.calls.Load(); n != 2 {
				t.Fatalf("%d provider calls, want 2", n)
			}
		})
	}
}

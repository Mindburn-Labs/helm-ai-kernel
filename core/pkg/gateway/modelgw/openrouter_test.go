package modelgw

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/admission"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/effectargs"
)

func pinnedRoutes(t *testing.T) string {
	t.Helper()
	raw := routesJSON("https://api.anthropic.com", "https://api.openai.com/v1", "https://openrouter.ai/api/v1", t.TempDir())
	return strings.Replace(raw, `"provider": "openrouter",`, `"provider": "openrouter", "openrouter_upstream":{"slug":"example","name":"Example Provider"},`, 1)
}

func TestOpenRouterRoutePinsTheForwardedRequest(t *testing.T) {
	raw := pinnedRoutes(t)
	cfg, err := ParseConfig([]byte(raw))
	must(t, err)
	reqBody := `{"model":"` + routeOR + `","messages":[]}`
	call, refusal := inspect(cfg, effectargs.APIOpenAIChat, []byte(reqBody))
	if refusal != nil {
		t.Fatal(refusal)
	}
	var sent struct {
		Model    string `json:"model"`
		Provider struct {
			Order          []string `json:"order"`
			Only           []string `json:"only"`
			Fallbacks      *bool    `json:"allow_fallbacks"`
			DataCollection string   `json:"data_collection"`
		} `json:"provider"`
	}
	must(t, json.Unmarshal(call.Body, &sent))
	if len(sent.Provider.Only) != 1 || sent.Provider.Only[0] != "example" || sent.Provider.Fallbacks == nil || *sent.Provider.Fallbacks || sent.Model != call.Route.Model {
		t.Fatalf("forwarded request = %s", call.Body)
	}
	if len(sent.Provider.Order) != 1 || sent.Provider.Order[0] != "example" || sent.Provider.DataCollection != "deny" {
		t.Fatalf("forwarded request does not pin the order and deny data collection: %s", call.Body)
	}
	req, _, err := newProviderRequest(t.Context(), cfg.Provider("openrouter"), call, "fixture", http.Header{}, "")
	must(t, err)
	if req.Header.Get("X-OpenRouter-Metadata") != "enabled" {
		t.Fatal("routing metadata was not requested")
	}
	for _, field := range []string{`"provider":{"only":["other"]}`, `"models":["another/model"]`, `"preset":"other"`} {
		if _, refusal := inspect(cfg, effectargs.APIOpenAIChat, []byte(strings.TrimSuffix(reqBody, "}")+","+field+"}")); refusal == nil {
			t.Fatalf("accepted client-supplied route control %s", field)
		}
	}
	for _, replace := range [][2]string{
		{"https://openrouter.ai/api/v1", "https://example.com/v1"},
		{`{"slug":"example","name":"Example Provider"}`, `null`},
		{`"slug":"example"`, `"slug":"other","slug":"example"`},
		{`"slug":"example"`, `"unexpected":"other","slug":"example"`},
		{`"slug":"example"`, `"slug":""`}, {`"name":"Example Provider"`, `"name":"bad/name"`},
		{`"model": "deepseek/deepseek-chat"`, `"model": "@preset/other"`},
	} {
		if _, err := ParseConfig([]byte(strings.ReplaceAll(raw, replace[0], replace[1]))); err == nil {
			t.Fatalf("accepted %q", replace[1])
		}
	}
}

func TestOpenRouterUpstreamEvidenceBeforeRelayAndReplay(t *testing.T) {
	cfg, err := ParseConfig([]byte(pinnedRoutes(t)))
	must(t, err)
	route, ok := cfg.Resolve(effectargs.APIOpenAIChat, routeOR)
	if !ok {
		t.Fatal("missing route")
	}
	h := &handler{g: &Gateway{Config: cfg}}
	p := &pending{route: route, call: &call{Route: route, API: effectargs.APIOpenAIChat}}
	for _, tc := range []struct {
		name, body    string
		stream, valid bool
	}{
		{"body", `{"provider":"Example Provider","choices":[]}`, false, true},
		{"reported attempt", `{"openrouter_metadata":{"attempts":[{"provider":"Example Provider","status":200}]}}`, false, true},
		{"failed attempt", `{"openrouter_metadata":{"attempts":[{"provider":"Example Provider","status":502}]}}`, false, false},
		{"routing decision only", `{"openrouter_metadata":{"endpoints":{"available":[{"provider":"Example Provider","selected":true}]}}}`, false, false},
		{"unselected endpoint", `{"openrouter_metadata":{"endpoints":{"available":[{"provider":"Example Provider","selected":false}]}}}`, false, false},
		{"other", `{"provider":"Different Provider","choices":[]}`, false, false},
		{"missing", `{"choices":[{"message":{"content":"Example Provider"}}]}`, false, false},
		{"conflicting", `{"provider":"Example Provider","openrouter_metadata":{"attempts":[{"provider":"Other","status":200}]}}`, false, false},
		{"duplicate", `{"provider":"Other","provider":"Example Provider"}`, false, false},
		{"stream", "data: {\"choices\":[]}\n\ndata: {\"provider\":\"Example Provider\",\"choices\":[]}\n\ndata: [DONE]\n\n", true, true},
		{"unverified stream", "data: {\"choices\":[]}\n\ndata: [DONE]\n\n", true, false},
		{"mismatched stream", "data: {\"choices\":[]}\n\ndata: {\"provider\":\"Different Provider\",\"choices\":[]}\n\n", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancelCause(t.Context())
			defer cancel(nil)
			rec := httptest.NewRecorder()
			resp := &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(tc.body))}
			var rr *relayResult
			if tc.stream {
				rr = h.relayStream(rec, http.NewResponseController(rec), resp, ctx, cancel, p, func() {})
			} else {
				rr = h.relayBody(rec, resp, ctx, cancel, p, func() {})
			}
			out, _ := h.outcome(p, rr)
			if tc.valid {
				if out.ServingProvider == nil || out.ServingProvider.Name != "Example Provider" || out.Replay == nil || !bytes.Equal(out.Replay.Body, []byte(tc.body)) || rec.Body.String() != tc.body {
					t.Fatalf("observed %v, replay %v, delivered %q", out.ServingProvider, out.Replay != nil, rec.Body)
				}
			} else if out.Result != admission.ModelCallCut || out.Replay != nil || rec.Body.Len() != 0 {
				t.Fatalf("unverified response settled as %v, delivered %q", out.Result, rec.Body)
			}
		})
	}
}

func TestPostgresOpenRouterUpstreamSettlement(t *testing.T) {
	for _, tc := range []struct {
		name, provider, state string
		status                int
	}{
		{"verified", "Example Provider", "SETTLED", http.StatusOK},
		{"other", "Other Provider", "UNKNOWN", http.StatusGatewayTimeout},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t, 1_000_000)
			route, _ := e.cfg.Resolve(effectargs.APIOpenAIChat, routeOR)
			route.OpenRouterUpstream = &OpenRouterUpstream{Slug: "example", Name: "Example Provider"}
			e.openrouter.on(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("X-OpenRouter-Metadata") != "enabled" {
					t.Error("missing attribution request")
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `{"provider":"`+tc.provider+`","model":"maker/big-2","choices":[],"usage":{"prompt_tokens":10,"completion_tokens":2,"total_tokens":12}}`)
			})
			body := `{"model":"` + routeOR + `","messages":[{"role":"user","content":"synthetic"}]}`
			result := post(t, e.worker.URL, "/v1/chat/completions", workerHeaders(tokenAgent), body)
			if result.Status != tc.status {
				t.Fatalf("status %d: %s", result.Status, result.Body)
			}
			attempt := e.onlyAttempt()
			if attempt.State != tc.state {
				t.Fatalf("attempt %s", attempt.State)
			}
			if tc.status != http.StatusOK {
				if bytes.Contains(result.Body, []byte(tc.provider)) || attempt.ModelCall.State != admission.SettlementEstimated {
					t.Fatalf("unexpected refusal: %s, %+v", result.Body, attempt.ModelCall)
				}
				return
			}
			if attempt.LatestObservation == nil || attempt.LatestObservation.Source != "gateway.model/openrouter/example/"+tc.provider+"?model=maker%2Fbig-2" {
				t.Fatalf("observation = %+v", attempt.LatestObservation)
			}
			replayed := post(t, e.worker.URL, "/v1/chat/completions", workerHeaders(tokenAgent), body)
			if replayed.Status != http.StatusOK || !bytes.Equal(result.Body, replayed.Body) || e.openrouter.calls.Load() != 1 {
				t.Fatalf("replayed status %d, provider calls %d", replayed.Status, e.openrouter.calls.Load())
			}
			// A default-output retry keeps the original idempotency scope across
			// config changes. A different pin must not return that old response.
			route.OpenRouterUpstream = &OpenRouterUpstream{Slug: "other", Name: "Other Provider"}
			stale := post(t, e.worker.URL, "/v1/chat/completions", workerHeaders(tokenAgent), body)
			if stale.Status != http.StatusConflict || e.openrouter.calls.Load() != 1 || bytes.Contains(stale.Body, result.Body) {
				t.Fatalf("changed pin replayed status %d, provider calls %d", stale.Status, e.openrouter.calls.Load())
			}
		})
	}
}

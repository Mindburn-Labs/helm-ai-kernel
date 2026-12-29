package server

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters/evmwallet"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters/evmwallet/evm"
)

func TestAnOwnerLearnsTheAccountOfTheirOwnTenant(t *testing.T) {
	iss := newIssuer(t)
	api := &AdminServer{Auth: &Authenticator{Validator: iss.validator(), Actor: testActor}}
	accounts := map[string]evm.Address{"tenant-a": {19: 0xa}, "tenant-b": {19: 0xb}}
	mux := http.NewServeMux()
	mux.Handle(api.AgentWalletHandler(AgentWallet{ChainID: 97, Tokens: []evm.Address{{19: 0xc}},
		Account: func(tenant string) (evm.Address, error) {
			account, ok := accounts[tenant]
			if !ok {
				return account, errors.New("custody: /secret/path is not readable")
			}
			return account, nil
		}}))
	get := func(token string) (int, string) {
		r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/v1/agent-wallet?tenant_id=tenant-b", nil)
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		if w.Header().Get("Cache-Control") != "no-store" {
			t.Error("the answer may be cached")
		}
		return w.Code, w.Body.String()
	}
	status, body := get(iss.token(t, testAudience, "tenant-a", adminProvision, ScopeRead))
	var answer struct {
		ChainID      uint64   `json:"chain_id"`
		Agent        string   `json:"agent"`
		Tokens       []string `json:"tokens"`
		SourceSHA256 string   `json:"contract_source_sha256"`
		Creation     string   `json:"contract_creation_code"`
	}
	if status != http.StatusOK || json.Unmarshal([]byte(body), &answer) != nil {
		t.Fatalf("%d %s", status, body)
	}
	if answer.ChainID != 97 || answer.Agent != accounts["tenant-a"].Checksum() || len(answer.Tokens) != 1 ||
		answer.SourceSHA256 != evmwallet.Contract.SourceSHA256 || !strings.HasPrefix(answer.Creation, "0x60") {
		t.Errorf("%s", body)
	}
	if status, _ := get(""); status != http.StatusUnauthorized {
		t.Errorf("without a token: %d", status)
	}
	if status, _ := get(iss.token(t, testAudience, "tenant-a", adminProvision, ScopePropose)); status != http.StatusForbidden {
		t.Errorf("with another scope: %d", status)
	}
	if status, body := get(iss.token(t, testAudience, "tenant-c", adminProvision, ScopeRead)); status != http.StatusServiceUnavailable || strings.Contains(body, "secret") {
		t.Errorf("without an account: %d %s", status, body)
	}
}

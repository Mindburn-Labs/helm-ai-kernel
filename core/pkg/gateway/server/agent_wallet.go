package server

import (
	"encoding/json"
	"log/slog"
	"net/http"

	"connectrpc.com/connect"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters/evmwallet"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters/evmwallet/evm"
)

// AgentWalletPath tells an owner what their own wallet app needs to create an
// agent wallet and open its first session. It holds no secret and changes nothing.
const AgentWalletPath = "GET /v1/agent-wallet"

// AgentWallet is the chain the gateway pays on. The gateway has one account there
// for each tenant.
type AgentWallet struct {
	ChainID uint64
	Tokens  []evm.Address
	Account func(tenantID string) (evm.Address, error)
}

// AgentWalletHandler serves AgentWalletPath to the same readers as the rest of the
// administration API. It is for the main listener only.
func (s *AdminServer) AgentWalletHandler(wallet AgentWallet) (string, http.Handler) {
	return AgentWalletPath, withTLSState(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		id, err := s.Auth.Authenticate(r.Context(), r.Header, ScopeRead)
		switch {
		case connect.CodeOf(err) == connect.CodeUnauthenticated:
			teamCounterError(w, http.StatusUnauthorized, "unauthenticated", "a valid read token is required")
			return
		case err != nil:
			teamCounterError(w, http.StatusForbidden, "permission_denied", "the read token is not authorized")
			return
		}
		account, err := wallet.Account(id.TenantID)
		if err != nil {
			slog.ErrorContext(r.Context(), "the agent wallet's account could not be read", "error", err)
			teamCounterError(w, http.StatusServiceUnavailable, "unavailable", "the gateway's account could not be read")
			return
		}
		tokens := []string{}
		for _, token := range wallet.Tokens {
			tokens = append(tokens, token.Checksum())
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(struct {
			ChainID      uint64   `json:"chain_id"`
			Agent        string   `json:"agent"`
			Tokens       []string `json:"tokens"`
			SourceSHA256 string   `json:"contract_source_sha256"`
			Creation     string   `json:"contract_creation_code"`
		}{wallet.ChainID, account.Checksum(), tokens, evmwallet.Contract.SourceSHA256, evm.Hex(evmwallet.Contract.Creation)})
	}))
}

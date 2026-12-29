package runtime

import (
	"database/sql"
	"fmt"
	"log/slog"
	"strconv"
	"strings"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters/evmwallet"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters/evmwallet/evm"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/admission"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/custody"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/server"
)

const (
	envEVMChainID    = "HELM_GATEWAY_EVM_CHAIN_ID"
	envEVMNodes      = "HELM_GATEWAY_EVM_RPC_URLS"
	envEVMTokens     = "HELM_GATEWAY_EVM_TOKENS" //nolint:gosec // G101: the name of a setting
	envEVMMaxFeeGwei = "HELM_GATEWAY_EVM_MAX_FEE_GWEI"
	envEVMKeyFile    = "HELM_GATEWAY_EVM_KEY_FILE"
)

// evmWalletFromEnv adds the on-chain agent wallet when the operator set all of its
// settings, and returns what an owner needs to open one. Some of them alone are an
// error, so a gateway never seems to pay and cannot.
func evmWalletFromEnv(getenv func(string) string, db *sql.DB, c *admission.Config) (*server.AgentWallet, error) {
	names := []string{envEVMChainID, envEVMNodes, envEVMTokens, envEVMMaxFeeGwei, envEVMKeyFile}
	set := map[string]string{}
	for _, name := range names {
		if value := strings.TrimSpace(getenv(name)); value != "" {
			set[name] = value
		}
	}
	switch len(set) {
	case 0:
		slog.Info("no chain is configured; the agent wallet's effect types are off", "set", envEVMChainID)
		return nil, nil
	case len(names):
	default:
		return nil, fmt.Errorf("set all of %s, or none", strings.Join(names, ", "))
	}
	chainID, err := strconv.ParseUint(set[envEVMChainID], 10, 64)
	if err != nil {
		return nil, fmt.Errorf("%s is a chain's number", envEVMChainID)
	}
	fee, err := strconv.ParseUint(set[envEVMMaxFeeGwei], 10, 64)
	if err != nil {
		return nil, fmt.Errorf("%s is a whole number of gwei", envEVMMaxFeeGwei)
	}
	cfg := evmwallet.Config{DB: db, ChainID: chainID, MaxFeeGwei: fee}
	for url := range strings.SplitSeq(set[envEVMNodes], ",") {
		cfg.Nodes = append(cfg.Nodes, strings.TrimSpace(url))
	}
	for text := range strings.SplitSeq(set[envEVMTokens], ",") {
		token, err := evm.ParseAddress(strings.TrimSpace(text))
		if err != nil {
			return nil, fmt.Errorf("%s: %w", envEVMTokens, err)
		}
		cfg.Tokens = append(cfg.Tokens, token)
	}
	adapter, err := evmwallet.New(cfg)
	if err != nil {
		return nil, fmt.Errorf("the agent wallet: %w", err)
	}
	accounts := custody.EVMAccounts{File: set[envEVMKeyFile], ChainID: chainID}
	if _, err := accounts.Address("start"); err != nil { // a wrong file shows at the start, not at the first payment
		return nil, fmt.Errorf("%s: %w", envEVMKeyFile, err)
	}
	if len(cfg.Nodes) == 1 {
		slog.Warn("one node alone decides what the chain shows; name nodes of two operators", "set", envEVMNodes)
	}
	c.Adapters = append(c.Adapters, adapter)
	router, ok := c.Credentials.(custody.Router)
	if !ok {
		router = custody.Router{}
		c.Credentials = router
	}
	router["evm"] = accounts
	return &server.AgentWallet{ChainID: chainID, Tokens: cfg.Tokens, Account: accounts.Address}, nil
}

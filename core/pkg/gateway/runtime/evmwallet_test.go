package runtime

import (
	"database/sql"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters/evmwallet"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/admission"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/custody"
)

func TestTheAgentWalletIsOptionalAndAllOrNothing(t *testing.T) {
	file := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(file, []byte(strings.Repeat("5a", 32)), 0o600); err != nil {
		t.Fatal(err)
	}
	const dollar, mistyped = "0x5FbDB2315678afecb367f032d93F642f64180aa3", "0x5FbDB2315678afecb367f032d93F642f64180aA3"
	full := map[string]string{envEVMChainID: "97", envEVMNodes: "https://one.example, https://two.example",
		envEVMTokens: dollar, envEVMMaxFeeGwei: "1000000", envEVMKeyFile: file}
	start := func(settings map[string]string) (*admission.Config, bool, error) {
		c := &admission.Config{Credentials: custody.Router{"github": custody.PageBucket{}}}
		wallet, err := evmWalletFromEnv(func(name string) string { return settings[name] }, new(sql.DB), c)
		return c, wallet != nil, err
	}
	if c, on, err := start(nil); on || err != nil || len(c.Adapters) != 0 {
		t.Fatalf("unset: %v %v", on, err)
	}
	c, on, err := start(full)
	if !on || err != nil || len(c.Adapters) != 1 {
		t.Fatalf("set: %v %v", on, err)
	}
	// Both families keep their custody.
	if router := c.Credentials.(custody.Router); router["github"] == nil || router["evm"] == nil {
		t.Errorf("custody: %v", router)
	}
	if key, err := c.Credentials.Token(t.Context(), "acme", adapters.Effect{EffectType: evmwallet.Pay}); err != nil || key == "" {
		t.Errorf("no key for a payment: %v", err)
	}
	for name := range full {
		part := maps.Clone(full)
		delete(part, name)
		if _, _, err := start(part); err == nil || !strings.Contains(err.Error(), "or none") {
			t.Errorf("without %s: %v", name, err)
		}
	}
	for name, value := range map[string]string{envEVMChainID: "56", envEVMNodes: "http://one.example", envEVMTokens: mistyped,
		envEVMMaxFeeGwei: "-1", envEVMKeyFile: file + "-missing"} {
		wrong := maps.Clone(full)
		wrong[name] = value
		if c, _, err := start(wrong); err == nil || len(c.Adapters) != 0 {
			t.Errorf("%s=%s: %v", name, value, err)
		}
	}
}

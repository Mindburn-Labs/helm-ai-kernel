package custody

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters/evmwallet/evm"
)

func TestEachTenantAndChainHasItsOwnAccount(t *testing.T) {
	file := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(file, []byte(strings.Repeat("5a", 32)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	here, there := EVMAccounts{File: file, ChainID: 97}, EVMAccounts{File: file, ChainID: 31337}
	seen := map[evm.Address]string{}
	for name, account := range map[string]func() (evm.Address, error){
		"acme":              func() (evm.Address, error) { return here.Address("acme") },
		"rival":             func() (evm.Address, error) { return here.Address("rival") },
		"acme on the other": func() (evm.Address, error) { return there.Address("acme") },
	} {
		address, err := account()
		if err != nil {
			t.Fatal(err)
		}
		if other, taken := seen[address]; taken {
			t.Errorf("%s and %s share %s", name, other, address)
		}
		seen[address] = name
	}
	// The key the adapter signs with is the account the owner was told.
	secret, err := here.Token(t.Context(), "acme", adapters.Effect{})
	if err != nil {
		t.Fatal(err)
	}
	key, err := evm.ParseKey(secret)
	if err != nil || seen[key.Address()] != "acme" {
		t.Errorf("the key is of %v, %v", key.Address(), err)
	}
}

func TestAnUnsafeAccountSecretIsNotUsed(t *testing.T) {
	dir := t.TempDir()
	write := func(name, text string, mode os.FileMode) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(text), mode); err != nil {
			t.Fatal(err)
		}
		return path
	}
	good := strings.Repeat("5a", 32)
	for name, file := range map[string]string{
		"missing":                 filepath.Join(dir, "missing"),
		"a folder":                dir,
		"readable by the group":   write("group", good, 0o640),
		"readable by all":         write("all", good, 0o604),
		"short":                   write("short", good[2:], 0o600),
		"long":                    write("long", good+"5a", 0o600),
		"empty":                   write("empty", "", 0o600),
		"nothing but zeros":       write("zeros", strings.Repeat("0", 64), 0o600),
		"something else entirely": write("words", "correct horse battery staple", 0o600),
	} {
		_, err := EVMAccounts{File: file, ChainID: 97}.Token(t.Context(), "acme", adapters.Effect{})
		if err == nil {
			t.Errorf("%s: a key was handed out", name)
		} else if strings.Contains(err.Error(), "5a5a") || strings.Contains(err.Error(), "horse") {
			t.Errorf("%s: the error shows the secret", name)
		}
	}
	if _, err := (EVMAccounts{File: write("good", good, 0o600), ChainID: 97}).Token(t.Context(), "", adapters.Effect{}); err == nil {
		t.Error("no tenant got a key")
	}
}

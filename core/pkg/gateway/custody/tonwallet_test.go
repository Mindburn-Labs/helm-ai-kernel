package custody

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters"
)

func tonEffect(ref string) adapters.Effect {
	return adapters.Effect{EffectType: "ton.acton.script.testnet", Arguments: []byte(`{"wallet_ref":"` + ref + `"}`)}
}

func TestTONWalletsServeOnlyTheTenantsOwnWallet(t *testing.T) {
	dir := t.TempDir()
	secret := filepath.Join(dir, "w1")
	if err := os.WriteFile(secret, []byte("  s3cret words\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	w, err := NewTONWallets([]byte(`{"wallets":[{"tenant_id":"t1","wallet_ref":"wallet:a","secret_file":"` + secret + `"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if got, err := w.Token(ctx, "t1", tonEffect("wallet:a")); err != nil || got != "s3cret words" {
		t.Fatalf("own wallet: %q %v", got, err)
	}
	for name, c := range map[string]struct {
		tenant string
		e      adapters.Effect
	}{
		"another tenant":  {"t2", tonEffect("wallet:a")},
		"another ref":     {"t1", tonEffect("wallet:b")},
		"no ref":          {"t1", adapters.Effect{EffectType: "ton.acton.script.testnet", Arguments: []byte(`{}`)}},
		"not a ton token": {"t1", adapters.Effect{EffectType: "github.git.push", Arguments: []byte(`{"wallet_ref":"wallet:a"}`)}},
	} {
		if got, err := w.Token(ctx, c.tenant, c.e); err == nil || got != "" {
			t.Errorf("%s: got %q, want a refusal", name, got)
		}
	}
	if err := os.Remove(secret); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Token(ctx, "t1", tonEffect("wallet:a")); err == nil {
		t.Fatal("a missing secret file must fail closed")
	}
}

func TestTONWalletsFileIsClosed(t *testing.T) {
	for name, doc := range map[string]string{
		"empty":         `{"wallets":[]}`,
		"unknown field": `{"wallets":[],"x":1}`,
		"bad ref":       `{"wallets":[{"tenant_id":"t","wallet_ref":"a","secret_file":"/x"}]}`,
		"duplicate":     `{"wallets":[{"tenant_id":"t","wallet_ref":"wallet:a","secret_file":"/x"},{"tenant_id":"t","wallet_ref":"wallet:a","secret_file":"/y"}]}`,
	} {
		if _, err := NewTONWallets([]byte(doc)); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

type stubSource string

func (s stubSource) Token(context.Context, string, adapters.Effect) (string, error) {
	return string(s), nil
}

func TestTONWalletSecretMustBeOwnerOnly(t *testing.T) {
	secret := filepath.Join(t.TempDir(), "w")
	if err := os.WriteFile(secret, []byte("s"), 0o600); err != nil {
		t.Fatal(err)
	}
	w, err := NewTONWallets([]byte(`{"wallets":[{"tenant_id":"t1","wallet_ref":"wallet:a","secret_file":"` + secret + `"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(secret, 0o640); err != nil {
		t.Fatal(err)
	}
	if got, err := w.Token(context.Background(), "t1", tonEffect("wallet:a")); err == nil || got != "" {
		t.Fatalf("a group-readable secret must be refused: %q %v", got, err)
	}
	if files := w.SecretFiles(); len(files) != 1 || files[0] != secret {
		t.Fatalf("secret files: %v", files)
	}
}

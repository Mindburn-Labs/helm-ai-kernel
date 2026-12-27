package runtime

// quantum_posture: generates a throwaway RSA key for a stand-in GitHub App; no
// post-quantum claim.

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"database/sql"
	"encoding/pem"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/admission"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/custody"
)

type wrappedCredentials struct{ admission.Credentials }

// TestServeKeepsTheActivityTrailWhenAnExtensionWrapsTheCredentials: the
// Control Plane's gateway wraps them, and the trail still reads GitHub.
func TestServeKeepsTheActivityTrailWhenAnExtensionWrapsTheCredentials(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, body []byte) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, body, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	values := with(with(identityEnv, receiptKeyEnv(t)), map[string]string{
		"HELM_GATEWAY_DATABASE_URL": "postgres://127.0.0.1:1/none?sslmode=disable",
		custody.EnvGitHubAppIDFile:  write("id", []byte("1234")),
		custody.EnvGitHubPrivateKeyFile: write("key.pem", pem.EncodeToMemory(
			&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})),
		envActivitySourcesFile: write("sources.json",
			[]byte(`{"sources":[{"tenant_id":"t","workspace_id":"w","repository":"github.com/o/r","enabled":true}]}`)),
	})
	wrapped := false
	extension := func(_ context.Context, _ *sql.DB, c *admission.Config) error {
		c.Credentials, wrapped = wrappedCredentials{c.Credentials}, true
		return nil
	}
	// serve gets past its configuration and then waits for a database that is
	// not there.
	ctx, cancel := context.WithTimeout(t.Context(), 500*time.Millisecond)
	defer cancel()
	err = Run(ctx, []string{"serve", "--dev-insecure-listen", "127.0.0.1:0", "--health-listen", "127.0.0.1:0"}, env(values), io.Discard, extension)
	if !wrapped {
		t.Fatalf("serve ended before its extensions ran: %v", err)
	}
	if err != nil && strings.Contains(err.Error(), "GitHub App credentials") {
		t.Fatalf("the activity trail lost its GitHub credentials: %v", err)
	}
}

package runtime

// quantum_posture: configures a classical Ed25519 key made from a fixed test seed.

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters/page"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/admission"
)

type staticToken string

func (s staticToken) Token(context.Context) (string, error) { return string(s), nil }

func TestPagesAreOptionalAndAllOrNothing(t *testing.T) {
	seed := []byte(strings.Repeat("\x07", ed25519.SeedSize))
	public := base64.StdEncoding.EncodeToString(ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey))
	file := func(content string) string {
		path := filepath.Join(t.TempDir(), "secret")
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	all := map[string]string{
		envPagesEndpoint: "https://account.r2.example", envPagesBucket: "pages", envPagesRecordsBucket: "records", envPagesDomain: "sites.example",
		envPagesCredentialFile: file("id:secret\n"), envPagesSigningKeyFile: file(hex.EncodeToString(seed)), envPagesPublicKeys: public,
	}
	configure := func(values map[string]string) (*admission.Config, error) {
		c := &admission.Config{}
		return c, pagesFromEnv(env(values), new(sql.DB), c)
	}

	if c, err := configure(nil); err != nil || len(c.Adapters) != 0 || c.Credentials != nil {
		t.Fatalf("unconfigured: %+v, %v", c, err)
	}
	c, err := configure(all)
	if err != nil || len(c.Adapters) != 1 {
		t.Fatalf("configured: %+v, %v", c, err)
	}
	for _, effectType := range []string{page.Publish, page.Close, page.Attach, page.Detach} {
		if token, err := c.Credentials.Token(t.Context(), "any", adapters.Effect{EffectType: effectType}); err != nil || token != "id:secret" {
			t.Errorf("%s: %q, %v", effectType, token, err)
		}
	}

	// The records are read in their own bucket.
	var read []string
	store := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		read = append(read, r.URL.Path)
		http.Error(w, "<Error><Code>NoSuchKey</Code></Error>", http.StatusNotFound)
	}))
	defer store.Close()
	local := maps.Clone(all)
	local[envPagesEndpoint] = store.URL
	c, err = configure(local)
	if err != nil {
		t.Fatal(err)
	}
	const site = "0192f0c4-7a1e-7c3b-9d2a-000000000001"
	effect := adapters.Effect{EffectType: page.Publish, Target: "page/" + site,
		Arguments:  []byte(`{"schema":"helm.page.release.publish.v1","release":"` + strings.Repeat("a", 64) + `","expected_release":""}`),
		Invocation: &adapters.Invocation{TenantID: "t", AttemptID: site}}
	got := c.Adapters[0].Observe(t.Context(), staticToken("id:secret"), effect)
	if got.Outcome != adapters.OutcomeFailed || len(read) == 0 || read[0] != "/records/site/"+site+"/live.json" {
		t.Errorf("read back %q: %+v", read, got)
	}

	for name := range all {
		some := maps.Clone(all)
		delete(some, name)
		if _, err := configure(some); err == nil {
			t.Errorf("accepted without %s", name)
		}
	}
	for name, change := range map[string][2]string{
		"another public key":     {envPagesPublicKeys, base64.StdEncoding.EncodeToString(make([]byte, 32))},
		"no public key":          {envPagesPublicKeys, "x"},
		"a passphrase":           {envPagesSigningKeyFile, file("correct horse battery staple")},
		"one bucket for both":    {envPagesRecordsBucket, "pages"},
		"a bucket in the open":   {envPagesEndpoint, "http://account.r2.example"},
		"a domain with a scheme": {envPagesDomain, "https://sites.example"},
	} {
		some := maps.Clone(all)
		some[change[0]] = change[1]
		if _, err := configure(some); err == nil {
			t.Errorf("accepted %s", name)
		}
	}
}

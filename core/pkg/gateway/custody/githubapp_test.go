package custody

// quantum_posture: generates a throwaway RSA key and verifies classical
// RS256 test JWTs; no post-quantum claim.

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters"
)

// installed answers as workspace "ws" of each tenant's connections would.
func installed(_ context.Context, tenant, workspace, owner string) (int64, error) {
	ids := map[string]int64{"tenant-a": 41, "tenant-b": 42}
	if id, ok := ids[tenant]; ok && workspace == "ws" && strings.EqualFold(owner, "Mindburn-Labs") {
		return id, nil
	}
	return 0, errors.New("no GitHub connection")
}

// included is what each installation may access, as chosen on GitHub.
var included = map[int64][]string{41: {"example", "other"}, 42: {"b-only"}}

// fakeGitHubApps answers POST /app/installations/{id}/access_tokens for a
// JWT signed by key, the way GitHub does.
type fakeGitHubApps struct {
	t       *testing.T
	key     *rsa.PrivateKey
	server  *httptest.Server
	mu      sync.Mutex
	minted  []string // "installation:repository"
	perms   []map[string]string
	expires time.Duration
	// hold, when set, stalls every mint for holdRepo until it is closed.
	hold     chan struct{}
	holdRepo string
}

func newFakeGitHubApps(t *testing.T) *fakeGitHubApps {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeGitHubApps{t: t, key: key, expires: time.Hour}
	f.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var installation int64
		if _, err := fmt.Sscanf(r.URL.Path, "/app/installations/%d/access_tokens", &installation); err != nil || r.Method != http.MethodPost {
			http.NotFound(w, r)
			return
		}
		raw := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		var claims jwt.RegisteredClaims
		token, err := jwt.ParseWithClaims(raw, &claims, func(*jwt.Token) (any, error) { return &key.PublicKey, nil },
			jwt.WithValidMethods([]string{"RS256"}), jwt.WithIssuer("1234"))
		if err != nil || !token.Valid || claims.ExpiresAt.Sub(claims.IssuedAt.Time) > 10*time.Minute {
			http.Error(w, `{"message":"A JSON web token could not be decoded"}`, http.StatusUnauthorized)
			return
		}
		var body struct {
			Repositories []string          `json:"repositories"`
			Permissions  map[string]string `json:"permissions"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || len(body.Repositories) != 1 {
			http.Error(w, `{"message":"one repository"}`, http.StatusUnprocessableEntity)
			return
		}
		if !slices.Contains(included[installation], strings.ToLower(body.Repositories[0])) {
			http.Error(w, `{"message":"There is at least one repository that does not exist or is not accessible to the parent installation."}`, http.StatusUnprocessableEntity)
			return
		}
		f.mu.Lock()
		hold := f.hold
		stall := hold != nil && body.Repositories[0] == f.holdRepo
		f.mu.Unlock()
		if stall {
			<-hold
		}
		f.mu.Lock()
		f.perms = append(f.perms, body.Permissions)
		f.minted = append(f.minted, fmt.Sprintf("%d:%s", installation, body.Repositories[0]))
		n := len(f.minted)
		expires := f.expires
		f.mu.Unlock()
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{"token": fmt.Sprintf("ghs_minted_%d", n), "expires_at": time.Now().Add(expires).UTC()})
	}))
	t.Cleanup(f.server.Close)
	return f
}

func (f *fakeGitHubApps) keyPEM(pkcs8 bool) []byte {
	if pkcs8 {
		der, err := x509.MarshalPKCS8PrivateKey(f.key)
		if err != nil {
			f.t.Fatal(err)
		}
		return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	}
	return pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(f.key)})
}

func (f *fakeGitHubApps) mintedList() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.minted...)
}

func effect(target string) adapters.Effect {
	return typed("github.branch.create_from_changes", target)
}

func typed(effectType, target string) adapters.Effect {
	return adapters.Effect{EffectType: effectType, Target: target, Invocation: &adapters.Invocation{WorkspaceID: "ws"}}
}

func TestGitHubAppMintsRepositoryScopedTokensAndCachesThem(t *testing.T) {
	f := newFakeGitHubApps(t)
	app, err := NewGitHubApp("1234", f.keyPEM(false), installed, f.server.URL)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	token, err := app.Token(ctx, "tenant-a", effect("github.com/Mindburn-Labs/example"))
	if err != nil || token != "ghs_minted_1" {
		t.Fatalf("Token = %q, %v", token, err)
	}
	// Cached until shortly before expiry: a second effect on the repository
	// mints nothing.
	again, err := app.Token(ctx, "tenant-a", effect("github.com/Mindburn-Labs/example"))
	if err != nil || again != token {
		t.Fatalf("a cached token = %q, %v", again, err)
	}
	// Owner and repository match case-insensitively, as GitHub names do.
	if _, err := app.Token(ctx, "tenant-a", effect("github.com/mindburn-labs/Other")); err != nil {
		t.Fatal(err)
	}
	if got := f.mintedList(); len(got) != 2 || got[0] != "41:example" || got[1] != "41:Other" {
		t.Fatalf("minted %v, want one token per repository, each scoped to it", got)
	}
	// A token inside the refresh margin is minted again.
	app.now = func() time.Time { return time.Now().Add(56 * time.Minute) }
	if fresh, err := app.Token(ctx, "tenant-a", effect("github.com/Mindburn-Labs/example")); err != nil || fresh == token {
		t.Fatalf("a token near expiry was reused: %q, %v", fresh, err)
	}
}

func TestGitHubAppGivesNoTokenBeyondTheWorkspacesInstallation(t *testing.T) {
	f := newFakeGitHubApps(t)
	app, err := NewGitHubApp("1234", f.keyPEM(true), installed, f.server.URL)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	for name, c := range map[string]struct{ tenant, target string }{
		"another tenant's repository":            {"tenant-a", "github.com/Mindburn-Labs/b-only"},
		"a repository the installation omits":    {"tenant-a", "github.com/Mindburn-Labs/secret"},
		"an owner nobody connected":              {"tenant-a", "github.com/evil/example"},
		"an unknown tenant":                      {"tenant-c", "github.com/Mindburn-Labs/example"},
		"tenant b on a repository of tenant a's": {"tenant-b", "github.com/Mindburn-Labs/example"},
		"not a GitHub target":                    {"tenant-a", "gitlab.com/Mindburn-Labs/example"},
		"no repository":                          {"tenant-a", "github.com/Mindburn-Labs"},
	} {
		if token, err := app.Token(ctx, c.tenant, effect(c.target)); err == nil || token != "" {
			t.Errorf("%s: minted %q", name, token)
		}
	}
	outside := effect("github.com/Mindburn-Labs/example")
	outside.Invocation = &adapters.Invocation{WorkspaceID: "another"}
	bare := outside
	bare.Invocation = nil
	for name, e := range map[string]adapters.Effect{"another workspace": outside, "no workspace": bare} {
		if token, err := app.Token(ctx, "tenant-a", e); err == nil || token != "" {
			t.Errorf("%s: minted %q", name, token)
		}
	}
	if got := f.mintedList(); len(got) != 0 {
		t.Fatalf("refused calls minted: %v", got)
	}
	// Known good after the refusals.
	if _, err := app.Token(ctx, "tenant-b", effect("github.com/Mindburn-Labs/b-only")); err != nil {
		t.Fatal(err)
	}
	// A key GitHub does not accept is an error, never a token.
	other, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	wrong, err := NewGitHubApp("1234", pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(other)}),
		installed, f.server.URL)
	if err != nil {
		t.Fatal(err)
	}
	if token, err := wrong.Token(ctx, "tenant-a", effect("github.com/Mindburn-Labs/example")); err == nil || token != "" {
		t.Fatalf("a rejected App key minted %q", token)
	}
}

func TestGitHubAppConfiguration(t *testing.T) {
	f := newFakeGitHubApps(t)
	dir := t.TempDir()
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	env := map[string]string{
		EnvGitHubAppIDFile:      write("app-id", "1234\n"),
		EnvGitHubPrivateKeyFile: write("private-key.pem", string(f.keyPEM(false))),
		EnvGitHubAPIURL:         f.server.URL,
	}
	getenv := func(k string) string { return env[k] }
	app, err := GitHubAppFromEnv(getenv, installed)
	if err != nil || app == nil {
		t.Fatalf("GitHubAppFromEnv = %v, %v", app, err)
	}
	if _, err := app.Token(context.Background(), "tenant-a", effect("github.com/Mindburn-Labs/example")); err != nil {
		t.Fatal(err)
	}
	if app, err := GitHubAppFromEnv(func(string) string { return "" }, installed); app != nil || err != nil {
		t.Fatalf("no configuration = %v, %v, want none", app, err)
	}
	partial := map[string]string{EnvGitHubAppIDFile: env[EnvGitHubAppIDFile]}
	if _, err := GitHubAppFromEnv(func(k string) string { return partial[k] }, installed); err == nil {
		t.Fatal("a partial configuration was accepted")
	}
	// An operator upgrading with the old file learns what replaced it.
	env[envInstallationsFile] = write("installations.json", `{"installations":[]}`)
	if _, err := GitHubAppFromEnv(getenv, installed); err == nil || !strings.Contains(err.Error(), "connections screen") {
		t.Fatalf("the old installations file: %v", err)
	}

	key := f.keyPEM(false)
	for name, c := range map[string]struct {
		appID         string
		key           []byte
		installations Installations
	}{
		"a non-numeric App ID": {"app", key, installed},
		"not a key":            {"1234", []byte("-----BEGIN RSA PRIVATE KEY-----\nAAAA\n-----END RSA PRIVATE KEY-----\n"), installed},
		"no installations":     {"1234", key, nil},
	} {
		if _, err := NewGitHubApp(c.appID, c.key, c.installations, f.server.URL); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	for raw, ok := range map[string]bool{
		"":                           true,
		"https://ghe.example/api/v3": true,
		"http://127.0.0.1:8080":      true,
		"http://ghe.example/api/v3":  false,
		"ftp://ghe.example":          false,
		"https://":                   false,
	} {
		_, err := GitHubAPIURL(func(string) string { return raw })
		if (err == nil) != ok {
			t.Errorf("GitHubAPIURL(%q) err = %v, want ok=%v", raw, err, ok)
		}
	}
}

func TestGitHubAppAsksForTheLeastPermissionsPerEffectType(t *testing.T) {
	f := newFakeGitHubApps(t)
	app, err := NewGitHubApp("1234", f.keyPEM(false), installed, f.server.URL)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	want := map[string]map[string]string{
		"github.repository.get":             {"contents": "read", "metadata": "read"},
		"github.branch.create_from_changes": {"contents": "write", "metadata": "read"},
		"github.pull_request.create_draft":  {"pull_requests": "write", "contents": "read", "metadata": "read"},
	}
	for _, effectType := range []string{"github.repository.get", "github.branch.create_from_changes", "github.pull_request.create_draft"} {
		if _, err := app.Token(ctx, "tenant-a", typed(effectType, "github.com/Mindburn-Labs/example")); err != nil {
			t.Fatal(err)
		}
	}
	f.mu.Lock()
	got := append([]map[string]string(nil), f.perms...)
	f.mu.Unlock()
	if len(got) != 3 {
		t.Fatalf("%d mints, want one per effect type (the cache is keyed by it)", len(got))
	}
	for i, effectType := range []string{"github.repository.get", "github.branch.create_from_changes", "github.pull_request.create_draft"} {
		if fmt.Sprint(got[i]) != fmt.Sprint(want[effectType]) {
			t.Errorf("%s asked for %v, want %v", effectType, got[i], want[effectType])
		}
	}
	if _, err := app.Token(ctx, "tenant-a", typed("github.repository.delete", "github.com/Mindburn-Labs/example")); err == nil {
		t.Fatal("a token was minted for an effect type with no permissions defined")
	}
}

func TestGitHubAppSlowMintBlocksOnlyItsOwnKey(t *testing.T) {
	f := newFakeGitHubApps(t)
	f.hold, f.holdRepo = make(chan struct{}), "example"
	app, err := NewGitHubApp("1234", f.keyPEM(false), installed, f.server.URL)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	slow := make(chan error, 1)
	go func() {
		_, err := app.Token(ctx, "tenant-a", effect("github.com/Mindburn-Labs/example"))
		slow <- err
	}()
	// Wait until the slow mint holds its key's lock.
	deadline := time.Now().Add(5 * time.Second)
	for {
		st := app.state(cacheKey{installation: 41, repository: "example", effectType: "github.branch.create_from_changes"})
		if len(st.lock) == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the slow mint never started")
		}
		time.Sleep(5 * time.Millisecond)
	}
	// Another key mints while the first is stalled.
	other, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if _, err := app.Token(other, "tenant-b", effect("github.com/Mindburn-Labs/b-only")); err != nil {
		t.Fatalf("another tenant's mint waited on a stalled one: %v", err)
	}
	// A waiter on the stalled key gives up with its context.
	short, cancelShort := context.WithTimeout(ctx, 50*time.Millisecond)
	defer cancelShort()
	if _, err := app.Token(short, "tenant-a", effect("github.com/Mindburn-Labs/example")); err == nil {
		t.Fatal("a waiter on a stalled key did not honour its context")
	}
	close(f.hold)
	if err := <-slow; err != nil {
		t.Fatal(err)
	}
}

// Package custody is the effect gateway's connection custody (target
// architecture §9.6, R8): the only place a provider credential exists. The
// adapters ask it for one per call and never keep it.
//
// GitHubApp mints GitHub App installation tokens. A workspace gets a token
// only through the installation it connected for the repository's owner, and
// each token is scoped to that one repository, so a token handed to the adapter
// cannot reach any other. GitHub refuses a repository the installation does not
// include.
package custody

// quantum_posture: the GitHub App JWT is RS256 (classical), the only
// algorithm GitHub accepts for App authentication; installation tokens are
// opaque bearer strings. No post-quantum claim is made.

import (
	"bytes"
	"context"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters"
)

// The files the gateway chart mounts into the gateway Pod only (PR #1065),
// and the API root.
const (
	EnvGitHubAppIDFile      = "HELM_GATEWAY_GITHUB_APP_ID_FILE"
	EnvGitHubPrivateKeyFile = "HELM_GATEWAY_GITHUB_APP_PRIVATE_KEY_FILE"
	// envInstallationsFile is no longer read: installations are connections.
	envInstallationsFile = "HELM_GATEWAY_GITHUB_INSTALLATIONS_FILE"
	// EnvGitHubAPIURL overrides https://api.github.com, for GitHub
	// Enterprise Server. It must be https, or http on a loopback address.
	EnvGitHubAPIURL = "HELM_GATEWAY_GITHUB_API_URL"
)

const (
	defaultAPIURL = "https://api.github.com"
	apiVersion    = "2022-11-28"
	// A cached token is used until this long before GitHub's expiry, so no
	// call starts with a token about to lapse.
	refreshBefore = 5 * time.Minute
	maxAnswer     = 64 << 10
)

// Installations names the App installation a tenant's workspace connected for
// a repository owner (Connections.GitHubInstallation).
type Installations func(ctx context.Context, tenantID, workspaceID, owner string) (int64, error)

// GitHubApp mints installation tokens for one GitHub App.
type GitHubApp struct {
	appID         string
	key           *rsa.PrivateKey
	baseURL       string
	client        *http.Client
	now           func() time.Time
	installations Installations

	// mu guards keys only; each key's mint runs under that key's own lock,
	// so a slow mint for one repository never blocks another.
	mu   sync.Mutex
	keys map[cacheKey]*keyState
}

type cacheKey struct {
	installation int64
	repository   string
	effectType   string
}

// keyState is one key's cached token. lock is a one-slot semaphore, so a
// waiter can give up when its context ends; token and expires are read and
// written only while it is held.
type keyState struct {
	lock    chan struct{}
	token   string
	expires time.Time
}

// permissions are the GitHub App permissions each effect type's token asks
// for: the least its Dispatch and Observe need. The token is also scoped to
// the one repository.
var permissions = map[string]map[string]string{
	"github.repository.get":             {"contents": "read", "metadata": "read"},
	"github.branch.create_from_changes": {"contents": "write", "metadata": "read"},
	"github.git.push":                   {"contents": "write", "metadata": "read"},
	"github.pull_request.merge":         {"contents": "write", "metadata": "read"},
	"github.pull_request.create":        {"pull_requests": "write", "contents": "read", "metadata": "read"},
	"github.pull_request.create_draft":  {"pull_requests": "write", "contents": "read", "metadata": "read"},
}

// GitHubAPIURL returns the GitHub API root the gateway uses.
func GitHubAPIURL(getenv func(string) string) (string, error) {
	raw := strings.TrimSpace(getenv(EnvGitHubAPIURL))
	if raw == "" {
		return defaultAPIURL, nil
	}
	u, err := url.Parse(raw)
	plainLoopback := u != nil && u.Scheme == "http" && loopback(u.Hostname())
	if err != nil || u.Host == "" || (u.Scheme != "https" && !plainLoopback) {
		return "", fmt.Errorf("%s must be an https URL (http only on a loopback address)", EnvGitHubAPIURL)
	}
	return strings.TrimRight(raw, "/"), nil
}

func loopback(host string) bool {
	ip := net.ParseIP(host)
	return host == "localhost" || (ip != nil && ip.IsLoopback())
}

// GitHubAppFromEnv reads the App ID and private key files the environment
// names. Both are set or neither; neither returns nil.
func GitHubAppFromEnv(getenv func(string) string, installations Installations) (*GitHubApp, error) {
	if strings.TrimSpace(getenv(envInstallationsFile)) != "" {
		return nil, fmt.Errorf("%s is no longer read: connect each GitHub account on the connections screen, then unset it", envInstallationsFile)
	}
	names := []string{EnvGitHubAppIDFile, EnvGitHubPrivateKeyFile}
	var paths []string
	for _, name := range names {
		if p := strings.TrimSpace(getenv(name)); p != "" {
			paths = append(paths, p)
		}
	}
	if len(paths) == 0 {
		return nil, nil
	}
	if len(paths) != len(names) {
		return nil, fmt.Errorf("set both of %s or neither", strings.Join(names, ", "))
	}
	var contents [2][]byte
	for i, p := range paths {
		b, err := os.ReadFile(p) // #nosec G304 -- operator-configured secret mount paths
		if err != nil {
			return nil, fmt.Errorf("%s: %w", names[i], err)
		}
		contents[i] = b
	}
	baseURL, err := GitHubAPIURL(getenv)
	if err != nil {
		return nil, err
	}
	return NewGitHubApp(strings.TrimSpace(string(contents[0])), contents[1], installations, baseURL)
}

// GitHubAppFromEnvWithTransport routes token mints through the same HTTP
// transport as the dedicated publisher. Redirect and scoping checks still apply.
func GitHubAppFromEnvWithTransport(getenv func(string) string, installations Installations, transport http.RoundTripper) (*GitHubApp, error) {
	app, err := GitHubAppFromEnv(getenv, installations)
	if app != nil && transport != nil {
		app.client.Transport = transport
	}
	return app, err
}

// NewGitHubApp builds the custody for one App: its numeric ID, its PEM private
// key (PKCS#1 or PKCS#8) and where installations are found.
func NewGitHubApp(appID string, keyPEM []byte, installations Installations, baseURL string) (*GitHubApp, error) {
	if id, err := strconv.ParseInt(appID, 10, 64); err != nil || id <= 0 {
		return nil, errors.New("the GitHub App ID must be a positive integer")
	}
	key, err := jwt.ParseRSAPrivateKeyFromPEM(keyPEM)
	if err != nil {
		return nil, errors.New("the GitHub App private key is not an RSA PEM key")
	}
	if installations == nil {
		return nil, errors.New("the GitHub App needs a source of installations")
	}
	return &GitHubApp{appID: appID, key: key, baseURL: strings.TrimRight(baseURL, "/"),
		client:        &http.Client{Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
		now:           time.Now,
		installations: installations,
		keys:          map[cacheKey]*keyState{},
	}, nil
}

// Token returns an installation token for the one repository the effect
// targets, with the permissions its effect type needs, through the
// installation the effect's workspace connected (admission.Credentials). The
// installation is looked up on every call, so a disconnect takes effect at
// once. The token is never logged.
func (g *GitHubApp) Token(ctx context.Context, tenantID string, effect adapters.Effect) (string, error) {
	perms, ok := permissions[effect.EffectType]
	if !ok {
		return "", fmt.Errorf("no GitHub App permissions are defined for %s", effect.EffectType)
	}
	owner, name, ok := strings.Cut(strings.TrimPrefix(effect.Target, "github.com/"), "/")
	if !strings.HasPrefix(effect.Target, "github.com/") || !ok || name == "" {
		return "", fmt.Errorf("target %q is not a GitHub repository", effect.Target)
	}
	if effect.Invocation == nil || effect.Invocation.WorkspaceID == "" {
		return "", errors.New("a GitHub installation is used only inside a workspace")
	}
	installation, err := g.installations(ctx, tenantID, effect.Invocation.WorkspaceID, owner)
	if err != nil {
		return "", err
	}
	st := g.state(cacheKey{installation: installation, repository: strings.ToLower(name), effectType: effect.EffectType})
	select {
	case st.lock <- struct{}{}:
	case <-ctx.Done():
		return "", ctx.Err()
	}
	defer func() { <-st.lock }()
	if st.token != "" && g.now().Add(refreshBefore).Before(st.expires) {
		return st.token, nil
	}
	token, expires, err := g.mint(ctx, installation, name, perms)
	if err != nil {
		return "", err
	}
	st.token, st.expires = token, expires
	return token, nil
}

func (g *GitHubApp) state(key cacheKey) *keyState {
	g.mu.Lock()
	defer g.mu.Unlock()
	st, ok := g.keys[key]
	if !ok {
		st = &keyState{lock: make(chan struct{}, 1)}
		g.keys[key] = st
	}
	return st
}

// mint signs the App JWT and exchanges it for an installation token scoped
// to repository and perms.
func (g *GitHubApp) mint(ctx context.Context, installationID int64, repository string, perms map[string]string) (string, time.Time, error) {
	appJWT, err := g.appJWT()
	if err != nil {
		return "", time.Time{}, err
	}
	body, err := json.Marshal(map[string]any{"repositories": []string{repository}, "permissions": perms})
	if err != nil {
		return "", time.Time{}, err
	}
	req, err := g.request(ctx, http.MethodPost, fmt.Sprintf("/app/installations/%d/access_tokens", installationID), appJWT, bytes.NewReader(body))
	if err != nil {
		return "", time.Time{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := g.client.Do(req)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("minting an installation token: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxAnswer+1))
	if err != nil || len(raw) > maxAnswer {
		return "", time.Time{}, errors.New("minting an installation token: the answer is unreadable or too large")
	}
	if resp.StatusCode != http.StatusCreated {
		return "", time.Time{}, fmt.Errorf("minting an installation token: GitHub answered %d", resp.StatusCode)
	}
	var out struct {
		Token     string    `json:"token"`
		ExpiresAt time.Time `json:"expires_at"`
	}
	if err := json.Unmarshal(raw, &out); err != nil || out.Token == "" || out.ExpiresAt.IsZero() {
		return "", time.Time{}, errors.New("minting an installation token: the answer carries no token and expiry")
	}
	return out.Token, out.ExpiresAt, nil
}

// uninstall removes the App from an account. One already removed is success.
func (g *GitHubApp) uninstall(ctx context.Context, installationID int64) error {
	appJWT, err := g.appJWT()
	if err != nil {
		return err
	}
	req, err := g.request(ctx, http.MethodDelete, fmt.Sprintf("/app/installations/%d", installationID), appJWT, nil)
	if err != nil {
		return err
	}
	resp, err := g.client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusNotFound {
		return fmt.Errorf("GitHub answered %d to the uninstall", resp.StatusCode)
	}
	return nil
}

// appJWT authenticates the App itself.
func (g *GitHubApp) appJWT() (string, error) {
	now := g.now()
	return jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.RegisteredClaims{
		Issuer: g.appID,
		// GitHub allows 60 s of clock drift back and 10 min of lifetime.
		IssuedAt:  jwt.NewNumericDate(now.Add(-time.Minute)),
		ExpiresAt: jwt.NewNumericDate(now.Add(9 * time.Minute)),
	}).SignedString(g.key)
}

func (g *GitHubApp) request(ctx context.Context, method, path, bearer string, body io.Reader) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, method, g.baseURL+path, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+bearer)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", apiVersion)
	return req, nil
}

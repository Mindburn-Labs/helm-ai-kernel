package custody

// Proofs of the custody of connected accounts (H9) against PostgreSQL, as the
// runtime role under forced row security: a tenant's connections are its own, a
// link opens once and in one browser, a lapsed token is refreshed once,
// disconnecting stops tokens at once, only an owner of a GitHub account can
// connect it, and no token reaches the database or an error in clear.
//
// quantum_posture: generates a throwaway RSA key and computes SHA-256 digests;
// no post-quantum claim.

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	_ "github.com/lib/pq"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/admission"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/kms"
)

const (
	testCallback = "https://app.helm.example/connect/callback"
	testReturn   = "https://app.helm.example/connections"
	testSecret   = "client-secret-9f31"
)

// connectionsDB migrates a fresh schema and returns it as its owner and as a
// runtime role that row security applies to.
func connectionsDB(t *testing.T) (owner, runtime *sql.DB) {
	t.Helper()
	owner, runtime, _ = connectionsPools(t)
	return owner, runtime
}

// connectionsPools is connectionsDB with the second pool that a gateway keeps for
// its calls to providers.
func connectionsPools(t *testing.T) (owner, runtime, calls *sql.DB) {
	t.Helper()
	base := os.Getenv("HELM_TEST_POSTGRES_URL")
	if base == "" {
		t.Skip("set HELM_TEST_POSTGRES_URL to run the connected-account proofs")
	}
	schema := fmt.Sprintf("helm_connections_%d", time.Now().UnixNano())
	role := schema + "_role"
	open := func(dsn string) *sql.DB {
		db, err := sql.Open("postgres", dsn)
		check(t, err)
		t.Cleanup(func() { _ = db.Close() })
		return db
	}
	admin := open(base)
	_, err := admin.Exec(`CREATE SCHEMA ` + schema)
	check(t, err)
	t.Cleanup(func() {
		_, _ = admin.Exec(`DROP SCHEMA ` + schema + ` CASCADE`)
		_, _ = admin.Exec(`DROP ROLE ` + role)
	})
	parsed, err := url.Parse(base)
	check(t, err)
	query := parsed.Query()
	query.Set("search_path", schema)
	parsed.RawQuery = query.Encode()
	owner = open(parsed.String())
	check(t, admission.Migrate(context.Background(), owner))
	for _, statement := range []string{
		`CREATE ROLE ` + role + ` NOLOGIN NOSUPERUSER NOBYPASSRLS`,
		`GRANT USAGE ON SCHEMA ` + schema + ` TO ` + role,
		`GRANT SELECT, INSERT, UPDATE ON authority_connections TO ` + role,
		// What connects an account reads the stops and keeps its person's row.
		`GRANT SELECT, UPDATE ON authority_principals TO ` + role,
		`GRANT SELECT ON authority_stops TO ` + role,
	} {
		_, err = owner.Exec(statement)
		check(t, err)
	}
	query.Set("options", "-c role="+role)
	parsed.RawQuery = query.Encode()
	return owner, open(parsed.String()), open(parsed.String())
}

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func testKeys(t *testing.T) *kms.LocalKMS {
	t.Helper()
	keys, err := kms.NewLocalKMS(filepath.Join(t.TempDir(), "keys.json"))
	check(t, err)
	return keys
}

// fakeOAuth is a provider with PKCE, rotating refresh tokens and RFC 7009
// revocation. Every token it issues carries "planted", so a search for that
// word finds any of them.
type fakeOAuth struct {
	server *httptest.Server
	// lifetime is the expires_in of the next token.
	lifetime   atomic.Int64
	refreshes  atomic.Int64
	refuse     atomic.Bool // answer every revocation and refresh with an error
	mu         sync.Mutex
	issued     int
	challenges map[string]string // code to PKCE challenge
	revoked    []string
	verifiers  []string
}

func newFakeOAuth(t *testing.T) *fakeOAuth {
	f := &fakeOAuth{challenges: map[string]string{}}
	f.lifetime.Store(3600)
	f.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.PostFormValue("client_secret") != testSecret {
			http.Error(w, `{"error":"invalid_client"}`, http.StatusUnauthorized)
			return
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		switch {
		case r.URL.Path == "/revoke" && !f.refuse.Load():
			f.revoked = append(f.revoked, r.PostFormValue("token"))
		case r.URL.Path == "/token" && r.PostFormValue("grant_type") == "authorization_code":
			verifier := r.PostFormValue("code_verifier")
			challenge := sha256.Sum256([]byte(verifier))
			if f.challenges[r.PostFormValue("code")] != base64.RawURLEncoding.EncodeToString(challenge[:]) {
				http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
				return
			}
			delete(f.challenges, r.PostFormValue("code"))
			f.verifiers = append(f.verifiers, verifier)
			f.grant(w)
		case r.URL.Path == "/token" && !f.refuse.Load():
			f.refreshes.Add(1)
			time.Sleep(200 * time.Millisecond) // long enough for every waiter to arrive
			f.grant(w)
		default:
			// A careless provider: its error body repeats what it was sent.
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid_grant", "error_description": r.PostForm.Encode()})
		}
	}))
	t.Cleanup(f.server.Close)
	return f
}

// grant answers with new tokens. The caller holds mu.
func (f *fakeOAuth) grant(w http.ResponseWriter) {
	f.issued++
	_ = json.NewEncoder(w).Encode(map[string]any{
		"access_token":  fmt.Sprintf("planted-access-%d", f.issued),
		"refresh_token": fmt.Sprintf("planted-refresh-%d", f.issued),
		"expires_in":    f.lifetime.Load(),
	})
}

func (f *fakeOAuth) provider() OAuth {
	return OAuth{
		AuthorizeEndpoint: f.server.URL + "/authorize", TokenEndpoint: f.server.URL + "/token", RevokeEndpoint: f.server.URL + "/revoke",
		ClientID: "helm", ClientSecret: testSecret, Scopes: []string{"post"}, EffectFamilies: []string{"social"},
	}
}

// consent is the owner approving on the provider's page: the callback query.
func (f *fakeOAuth) consent(t *testing.T, authorizeURL string) url.Values {
	t.Helper()
	u, err := url.Parse(authorizeURL)
	check(t, err)
	q := u.Query()
	if q.Get("redirect_uri") != testCallback || q.Get("code_challenge_method") != "S256" || q.Get("client_secret") != "" {
		t.Fatalf("authorize URL %s", authorizeURL)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	code := uuid.NewString()
	f.challenges[code] = q.Get("code_challenge")
	return url.Values{"state": {q.Get("state")}, "code": {code}}
}

func (f *fakeOAuth) revokedTokens() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.revoked...)
}

func offering(t *testing.T, db *sql.DB, providers map[string]Provider) *Connections {
	t.Helper()
	c := NewConnections(db, db)
	check(t, c.Offer(testCallback, testKeys(t), providers))
	return c
}

// noConsent makes links as a gateway does that asks nobody.
func noConsent(context.Context, *sql.Tx) (string, error) { return "", nil }

func link(t *testing.T, c *Connections, tenant, workspace, provider, browser string) Link {
	t.Helper()
	digest := sha256.Sum256([]byte(browser))
	l, err := c.CreateLink(context.Background(), tenant, workspace, provider, testReturn, digest[:], noConsent)
	check(t, err)
	return l
}

// connect takes one owner through the provider's page and back.
func connect(t *testing.T, c *Connections, f *fakeOAuth, tenant, workspace string) string {
	t.Helper()
	l := link(t, c, tenant, workspace, "social", "browser")
	returnURL, id, err := c.Complete(context.Background(), f.consent(t, l.URL), "browser")
	if err != nil || returnURL != testReturn || id != l.ConnectionID {
		t.Fatalf("complete = %q, %q, %v", returnURL, id, err)
	}
	return id
}

func post(tenant, workspace, connectionID string) adapters.Effect {
	return adapters.Effect{EffectType: "social.post.create", Target: "social/" + connectionID,
		Invocation: &adapters.Invocation{TenantID: tenant, WorkspaceID: workspace}}
}

// TestPostgresConnectionsStayWithTheirTenant: 1,000 tenants with 10 connections
// each, served by one process. Every one of the 10,000 is refused to another
// tenant, and the database refuses it too.
func TestPostgresConnectionsStayWithTheirTenant(t *testing.T) {
	const tenants, each, workers = 1000, 10, 8
	owner, runtime := connectionsDB(t)
	f := newFakeOAuth(t)
	c := offering(t, runtime, map[string]Provider{"social": f.provider()})
	ctx := context.Background()
	tenant := func(i int) string { return fmt.Sprintf("tenant-%04d", i%tenants) }
	ids := make([][each]string, tenants)

	forEachTenant := func(fn func(i int) error) {
		t.Helper()
		var group sync.WaitGroup
		var next atomic.Int64
		failures := make(chan error, workers)
		for range workers {
			group.Go(func() {
				for i := int(next.Add(1)) - 1; i < tenants; i = int(next.Add(1)) - 1 {
					if err := fn(i); err != nil {
						failures <- err
						return
					}
				}
			})
		}
		group.Wait()
		close(failures)
		for err := range failures {
			t.Fatal(err)
		}
	}

	forEachTenant(func(i int) error {
		return c.inTenant(ctx, tenant(i), func(tx *sql.Tx) error {
			for n := range each {
				ids[i][n] = uuid.NewString()
				sealed, err := c.seal(tenant(i), ids[i][n], Grant{AccessToken: "token of " + ids[i][n]})
				if err != nil {
					return err
				}
				if _, err := tx.ExecContext(ctx, `INSERT INTO authority_connections
					(tenant_id, connection_id, workspace_id, provider, state, sealed, connected_at)
					VALUES ($1, $2, 'ws', 'social', 'CONNECTED', $3, now())`, tenant(i), ids[i][n], sealed); err != nil {
					return err
				}
			}
			return nil
		})
	})

	forEachTenant(func(i int) error {
		other := tenant(i + 1)
		for _, id := range ids[i] {
			if token, err := c.Token(ctx, other, post(other, "ws", id)); !errors.Is(err, ErrNotFound) || token != "" {
				return fmt.Errorf("%s got %q for %s's connection: %v", other, token, tenant(i), err)
			}
		}
		if _, err := c.Disconnect(ctx, other, "ws", ids[i][0]); !errors.Is(err, ErrNotFound) {
			return fmt.Errorf("%s disconnected %s's connection: %v", other, tenant(i), err)
		}
		if _, err := c.RevokeAtProvider(ctx, other, ids[i][0]); !errors.Is(err, ErrNotFound) {
			return fmt.Errorf("%s revoked %s's connection: %v", other, tenant(i), err)
		}
		// Known good: its owner gets its token.
		token, err := c.Token(ctx, tenant(i), post(tenant(i), "ws", ids[i][each-1]))
		if err != nil || token != "token of "+ids[i][each-1] {
			return fmt.Errorf("%s: its own token = %q, %v", tenant(i), token, err)
		}
		return nil
	})

	listed, err := c.List(ctx, tenant(7), "ws")
	if err != nil || len(listed) != each {
		t.Fatalf("tenant 7 lists %d connections, %v", len(listed), err)
	}
	if elsewhere, err := c.List(ctx, tenant(7), "another-workspace"); err != nil || len(elsewhere) != 0 {
		t.Fatalf("another workspace lists %d, %v", len(elsewhere), err)
	}
	// Row security holds without the WHERE clause that names the tenant.
	var all, own int
	check(t, runtime.QueryRow(`SELECT count(*) FROM authority_connections`).Scan(&all))
	check(t, c.inTenant(ctx, tenant(1), func(tx *sql.Tx) error {
		return tx.QueryRow(`SELECT count(*) FROM authority_connections WHERE connection_id = ANY($1::uuid[])`,
			"{"+strings.Join(ids[0][:], ",")+","+ids[1][0]+"}").Scan(&own)
	}))
	if all != 0 || own != 1 {
		t.Fatalf("the runtime role sees %d rows with no tenant and %d of tenant 0's and 1's as tenant 1", all, own)
	}
	var total int
	check(t, owner.QueryRow(`SELECT count(*) FROM authority_connections WHERE state = 'CONNECTED'`).Scan(&total))
	if total != tenants*each {
		t.Fatalf("%d connections stored, want %d", total, tenants*each)
	}
}

// TestPostgresConnectLinkOpensOnceInOneBrowser: a link completes once, only in
// the browser that asked for it, only while it is fresh and the latest.
func TestPostgresConnectLinkOpensOnceInOneBrowser(t *testing.T) {
	owner, runtime := connectionsDB(t)
	f := newFakeOAuth(t)
	c := offering(t, runtime, map[string]Provider{"social": f.provider()})
	ctx := context.Background()
	digest := sha256.Sum256([]byte("browser"))

	for name, request := range map[string]struct {
		provider, returnURL string
		digest              []byte
	}{
		"a provider nobody offers": {"ads", testReturn, digest[:]},
		"a return to another host": {"social", "https://evil.example/connections", digest[:]},
		"a return over HTTP":       {"social", "http://app.helm.example/connections", digest[:]},
		"a return with a fragment": {"social", testReturn + "#x", digest[:]},
		"no browser binding":       {"social", testReturn, nil},
		"a short browser binding":  {"social", testReturn, digest[:20]},
	} {
		if _, err := c.CreateLink(ctx, "tenant-a", "ws", request.provider, request.returnURL, request.digest, noConsent); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}

	refused := func(what string, query url.Values, cookie string) {
		t.Helper()
		if returnURL, id, err := c.Complete(ctx, query, cookie); !errors.Is(err, ErrLink) || returnURL != "" || id != "" {
			t.Fatalf("%s: %q, %q, %v", what, returnURL, id, err)
		}
	}
	first := f.consent(t, link(t, c, "tenant-a", "ws", "social", "browser").URL)
	second := f.consent(t, link(t, c, "tenant-a", "ws", "social", "browser").URL)
	refused("a link a newer one replaced", first, "browser")
	refused("another browser", second, "another-browser")
	refused("a browser with no cookie", second, "")
	moved := url.Values{"code": second["code"], "state": {base64.RawURLEncoding.EncodeToString([]byte("tenant-b")) +
		second.Get("state")[strings.Index(second.Get("state"), "."):]}}
	refused("the link moved to another tenant", moved, "browser")
	refused("no state", url.Values{"code": second["code"]}, "browser")
	// Known good: none of those used it up.
	if _, id, err := c.Complete(ctx, second, "browser"); err != nil || id == "" {
		t.Fatalf("the latest link in its browser: %q, %v", id, err)
	}
	refused("the same link again", second, "browser")

	expired := f.consent(t, link(t, c, "tenant-a", "ws", "social", "browser").URL)
	_, err := owner.Exec(`UPDATE authority_connections SET link_expires_at = now() - interval '1 second' WHERE state = 'PENDING'`)
	check(t, err)
	refused("an expired link", expired, "browser")

	denied := f.consent(t, link(t, c, "tenant-a", "ws", "social", "browser").URL)
	denied.Del("code")
	denied.Set("error", "access_denied")
	if returnURL, _, err := c.Complete(ctx, denied, "browser"); !errors.Is(err, ErrDenied) || returnURL != testReturn {
		t.Fatalf("the owner said no: %q, %v", returnURL, err)
	}
	refused("a denied link again", denied, "browser")
	if listed, err := c.List(ctx, "tenant-a", "ws"); err != nil || len(listed) != 1 {
		t.Fatalf("%d connections, want the one completed: %v", len(listed), err)
	}
}

// TestPostgresASealedGrantOpensOnlyInItsRow: whoever can write the table still
// cannot use one tenant's account from another's connection.
func TestPostgresASealedGrantOpensOnlyInItsRow(t *testing.T) {
	owner, runtime := connectionsDB(t)
	f := newFakeOAuth(t)
	c := offering(t, runtime, map[string]Provider{"social": f.provider()})
	from, to := connect(t, c, f, "tenant-a", "ws"), connect(t, c, f, "tenant-b", "ws")
	_, err := owner.Exec(`UPDATE authority_connections SET sealed =
		(SELECT sealed FROM authority_connections WHERE connection_id = $1) WHERE connection_id = $2`, from, to)
	check(t, err)
	if token, err := c.Token(t.Context(), "tenant-b", post("tenant-b", "ws", to)); err == nil || token != "" {
		t.Fatalf("a grant copied from another tenant gave %q, %v", token, err)
	}
}

// TestPostgresALinkIsSpentForACallbackThatBeganEarlier: now() is the start of a
// transaction, so a callback that waited behind the winner still has its old
// clock. The link is spent for that one too.
func TestPostgresALinkIsSpentForACallbackThatBeganEarlier(t *testing.T) {
	_, runtime := connectionsDB(t)
	f := newFakeOAuth(t)
	c := offering(t, runtime, map[string]Provider{"social": f.provider()})
	u, err := url.Parse(link(t, c, "tenant-a", "ws", "social", "browser").URL)
	check(t, err)

	early, err := runtime.BeginTx(t.Context(), nil)
	check(t, err)
	defer func() { _ = early.Rollback() }()
	_, err = early.Exec(`SELECT set_config('app.current_tenant', 'tenant-a', true)`) // its now() is fixed here
	check(t, err)
	_, err = c.useLink(t.Context(), u.Query().Get("state"), "browser")
	check(t, err)

	var open int
	check(t, early.QueryRow(`SELECT count(*) FROM authority_connections WHERE state = 'PENDING' AND link_expires_at > now()`).Scan(&open))
	if open != 0 {
		t.Fatalf("a callback that began earlier still finds %d open link", open)
	}
}

// TestPostgresLapsedTokenIsRefreshedOnce: twenty callers meet a lapsed token
// and the provider is asked once.
func TestPostgresLapsedTokenIsRefreshedOnce(t *testing.T) {
	_, runtime := connectionsDB(t)
	f := newFakeOAuth(t)
	c := offering(t, runtime, map[string]Provider{"social": f.provider()})
	ctx := context.Background()
	f.lifetime.Store(1) // inside the refresh margin at once
	id := connect(t, c, f, "tenant-a", "ws")
	f.lifetime.Store(3600)

	var group sync.WaitGroup
	tokens := make([]string, 20)
	failures := make([]error, len(tokens))
	for i := range tokens {
		group.Go(func() {
			tokens[i], failures[i] = c.Token(ctx, "tenant-a", post("tenant-a", "ws", id))
		})
	}
	group.Wait()
	check(t, errors.Join(failures...))
	for _, token := range tokens {
		if token != "planted-access-2" {
			t.Fatalf("tokens %v", tokens)
		}
	}
	if n := f.refreshes.Load(); n != 1 {
		t.Fatalf("%d refreshes, want 1", n)
	}
	for name, effect := range map[string]adapters.Effect{
		"another family":    {EffectType: "ads.campaign.create", Target: "social/" + id, Invocation: &adapters.Invocation{WorkspaceID: "ws"}},
		"another workspace": post("tenant-a", "other", id),
		"no workspace":      {EffectType: "social.post.create", Target: "social/" + id},
		"no connection":     post("tenant-a", "ws", "everything"),
	} {
		if token, err := c.Token(ctx, "tenant-a", effect); err == nil || token != "" {
			t.Errorf("%s: %q, %v", name, token, err)
		}
	}
}

// rotating is a provider whose refresh token is good once. hangUp ends the
// caller's context after the provider has rotated the token.
type rotating struct {
	OAuth
	presented []string
	hangUp    context.CancelFunc
}

func (r *rotating) Refresh(_ context.Context, g Grant) (Grant, error) {
	r.presented = append(r.presented, g.RefreshToken)
	r.hangUp()
	return Grant{AccessToken: "rotated-access", RefreshToken: "rotated-refresh", Expires: time.Now().Add(time.Hour)}, nil
}

// TestPostgresARotatedTokenOutlivesItsCaller: the caller is gone when the
// provider answers. The rotated grant is kept, or the account is lost.
func TestPostgresARotatedTokenOutlivesItsCaller(t *testing.T) {
	_, runtime := connectionsDB(t)
	f := newFakeOAuth(t)
	ctx, cancel := context.WithCancel(t.Context())
	p := &rotating{OAuth: f.provider(), hangUp: cancel}
	c := offering(t, runtime, map[string]Provider{"social": p})
	f.lifetime.Store(1) // inside the refresh margin at once
	id := connect(t, c, f, "tenant-a", "ws")
	_, _ = c.Token(ctx, "tenant-a", post("tenant-a", "ws", id)) // nobody waits for this answer
	token, err := c.Token(t.Context(), "tenant-a", post("tenant-a", "ws", id))
	check(t, err)
	if token != "rotated-access" || len(p.presented) != 1 {
		t.Fatalf("token %q after the refresh tokens %v were presented", token, p.presented)
	}
}

// slow is a provider that spends a refresh token when it answers.
type slow struct {
	OAuth
	answer func(ctx context.Context, call int) error

	mu    sync.Mutex
	calls int
	spent map[string]bool

	revoked []string
}

func (s *slow) Refresh(ctx context.Context, g Grant) (Grant, error) {
	s.mu.Lock()
	s.calls++
	call := s.calls
	s.mu.Unlock()
	if err := s.answer(ctx, call); err != nil {
		return Grant{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.spent[g.RefreshToken] {
		return Grant{}, errors.New("invalid_grant")
	}
	s.spent[g.RefreshToken] = true
	name := fmt.Sprintf("renewed-%d", call)
	return Grant{AccessToken: name, RefreshToken: name, Expires: time.Now().Add(time.Hour)}, nil
}

// Revoke records the grants it was asked to end.
func (s *slow) Revoke(_ context.Context, _ string, g Grant) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.revoked = append(s.revoked, g.RefreshToken)
	return nil
}

// TestPostgresARotatedTokenOutlivesItsDatabaseConnection: the database drops the
// connection that holds the row while the provider answers. Until the new grant is
// stored the row is free, and what happened to it meanwhile stands.
func TestPostgresARotatedTokenOutlivesItsDatabaseConnection(t *testing.T) {
	for name, tc := range map[string]struct {
		meanwhile func(t *testing.T, c *Connections, owner *sql.DB, id string)
		token     string // empty: none is given, and the provider ends the new grant
	}{
		"nothing happened": {func(*testing.T, *Connections, *sql.DB, string) {}, "renewed-1"},
		"another process renewed it": {func(t *testing.T, c *Connections, owner *sql.DB, id string) {
			newer, err := c.seal("tenant-a", id, Grant{AccessToken: "newer", RefreshToken: "newer"})
			check(t, err)
			_, err = owner.Exec(`UPDATE authority_connections SET sealed = $2, token_expires_at = now() + interval '1 hour' WHERE connection_id = $1`, id, newer)
			check(t, err)
		}, "newer"},
		"the owner disconnected it": {func(t *testing.T, c *Connections, _ *sql.DB, id string) {
			_, err := c.Disconnect(t.Context(), "tenant-a", "ws", id)
			check(t, err)
		}, ""},
		"the provider dropped the old grant": {func(t *testing.T, c *Connections, _ *sql.DB, id string) {
			// In another gateway: in this one it waits until the renewal is over.
			other := NewConnections(c.db, c.calls)
			check(t, other.Offer(testCallback, c.keys, c.providers))
			_, err := other.Disconnect(t.Context(), "tenant-a", "ws", id)
			check(t, err)
			_, err = other.RevokeAtProvider(t.Context(), "tenant-a", id)
			check(t, err)
		}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			owner, runtime := connectionsDB(t)
			f := newFakeOAuth(t)
			p := &slow{OAuth: f.provider(), spent: map[string]bool{}}
			c := offering(t, runtime, map[string]Provider{"social": p})
			f.lifetime.Store(1)
			id := connect(t, c, f, "tenant-a", "ws")
			p.answer = func(ctx context.Context, _ int) error {
				var dropped int
				err := owner.QueryRowContext(ctx, `SELECT count(pg_terminate_backend(pid)) FROM pg_locks
					WHERE relation = 'authority_connections'::regclass AND pid <> pg_backend_pid()`).Scan(&dropped)
				if err != nil || dropped == 0 {
					t.Errorf("dropped %d connections, %v", dropped, err)
				}
				tc.meanwhile(t, c, owner, id)
				return nil
			}
			for _, asked := range []string{"first", "again"} {
				token, err := c.Token(t.Context(), "tenant-a", post("tenant-a", "ws", id))
				if token != tc.token || (err == nil) != (tc.token != "") {
					t.Fatalf("asked %s: token %q, %v", asked, token, err)
				}
			}
			var forgotten bool
			check(t, owner.QueryRow(`SELECT sealed IS NULL AND provider_revoked_at IS NOT NULL FROM authority_connections WHERE connection_id = $1`, id).Scan(&forgotten))
			if ended := slices.Contains(p.revoked, "renewed-1"); ended != (tc.token == "") || forgotten != ended {
				t.Fatalf("the provider ended %v, tokens forgotten: %v", p.revoked, forgotten)
			}
		})
	}
}

// TestPostgresASilentProviderTakesNoConnectionOfTheActs: a provider that does not
// answer is asked for more accounts than there are connections for it. Renewing
// and ending wait for each other, and every act still has its connection.
func TestPostgresASilentProviderTakesNoConnectionOfTheActs(t *testing.T) {
	_, runtime, calls := connectionsPools(t)
	f := newFakeOAuth(t)
	asked, answer := make(chan struct{}, 8), make(chan struct{})
	c := offering(t, runtime, map[string]Provider{"answers": f.provider(), "social": &slow{OAuth: f.provider(), spent: map[string]bool{}, answer: func(ctx context.Context, _ int) error {
		asked <- struct{}{}
		select {
		case <-answer:
		case <-ctx.Done():
		}
		return errors.New("503")
	}}})
	c.calls = calls
	calls.SetMaxOpenConns(2)
	runtime.SetMaxOpenConns(2)
	f.lifetime.Store(1)
	l := link(t, c, "tenant-b", "ws", "answers", "browser")
	_, other, err := c.Complete(t.Context(), f.consent(t, l.URL), "browser")
	check(t, err)
	var renewals sync.WaitGroup
	defer renewals.Wait()
	defer close(answer)
	renew := func(tenant string, accounts int) {
		for range accounts {
			id := connect(t, c, f, tenant, "ws")
			renewals.Go(func() { _, _ = c.Token(t.Context(), tenant, post(tenant, "ws", id)) })
		}
		<-asked
	}
	served := func(when string) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		if token, err := c.Token(ctx, "tenant-b", post("tenant-b", "ws", other)); err != nil || token == "" {
			t.Errorf("another tenant's token while %s: %q, %v", when, token, err)
		}
	}
	renew("tenant-a", 4)
	f.lifetime.Store(3600)
	served("one tenant's provider is silent, renewed") // tenant-a holds one of the two
	f.lifetime.Store(1)
	renew("tenant-c", 1)
	served("no renewal is possible, read")
}

// TestPostgresAWaiterHasTheWholeTimeForTheProvider: a process waits while
// another one's refresh fails, and is let in late. It keeps the row until the
// provider has answered, so the next process gets the new token and does not
// present the old one.
func TestPostgresAWaiterHasTheWholeTimeForTheProvider(t *testing.T) {
	_, runtime := connectionsDB(t)
	f := newFakeOAuth(t)
	asked := make(chan int, 3)
	c := offering(t, runtime, map[string]Provider{"social": &slow{OAuth: f.provider(), spent: map[string]bool{}, answer: func(ctx context.Context, call int) error {
		asked <- call
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(1200 * time.Millisecond):
		}
		if call == 1 {
			return errors.New("503")
		}
		return nil
	}}})
	c.refreshTimeout = 2 * time.Second
	f.lifetime.Store(1)
	id := connect(t, c, f, "tenant-a", "ws")
	type answer struct {
		token string
		err   error
	}
	var answers [3]chan answer
	for i := range answers {
		answers[i] = make(chan answer, 1)
		go func() {
			token, err := c.Token(t.Context(), "tenant-a", post("tenant-a", "ws", id))
			answers[i] <- answer{token, err}
		}()
		if i < 2 {
			<-asked
		}
	}
	if got := <-answers[0]; got.err == nil {
		t.Fatal("the first refresh did not fail")
	}
	for _, i := range []int{1, 2} {
		if got := <-answers[i]; got.err != nil || got.token != "renewed-2" {
			t.Fatalf("process %d got token %q, %v", i+1, got.token, got.err)
		}
	}
}

// TestPostgresDisconnectStopsTokensAtOnce: from the disconnect on there is no
// token, the provider is asked until it answers, and then the tokens are gone.
// Nothing stored or reported holds one in clear.
func TestPostgresDisconnectStopsTokensAtOnce(t *testing.T) {
	owner, runtime := connectionsDB(t)
	f := newFakeOAuth(t)
	c := offering(t, runtime, map[string]Provider{"social": f.provider()})
	ctx := context.Background()
	id := connect(t, c, f, "tenant-a", "ws")
	lapsed := connect(t, c, f, "tenant-a", "ws")
	_, err := owner.Exec(`UPDATE authority_connections SET token_expires_at = now() WHERE connection_id = $1`, lapsed)
	check(t, err)

	var reported []string
	f.refuse.Store(true)
	_, err = c.Token(ctx, "tenant-a", post("tenant-a", "ws", lapsed))
	if err == nil || !strings.Contains(err.Error(), "connect the account again") {
		t.Fatalf("a refused refresh: %v", err)
	}
	reported = append(reported, err.Error())

	if _, err := c.Token(ctx, "tenant-a", post("tenant-a", "ws", id)); err != nil {
		t.Fatal(err)
	}
	disconnected, err := c.Disconnect(ctx, "tenant-a", "ws", id)
	check(t, err)
	if disconnected.RevokedAt.IsZero() || disconnected.RevokedAtProvider {
		t.Fatalf("disconnected: %+v", disconnected)
	}
	if token, err := c.Token(ctx, "tenant-a", post("tenant-a", "ws", id)); err == nil || token != "" {
		t.Fatalf("a token after the disconnect: %q, %v", token, err)
	}
	_, err = c.RevokeAtProvider(ctx, "tenant-a", id)
	if err == nil {
		t.Fatal("the provider refused and the revocation reported success")
	}
	reported = append(reported, err.Error())
	searchForPlanted(t, owner, reported, f.verifiers...)

	f.refuse.Store(false)
	for range 2 { // a repeat asks the provider nothing
		revoked, err := c.RevokeAtProvider(ctx, "tenant-a", id)
		if err != nil || !revoked.RevokedAtProvider {
			t.Fatalf("revoke = %+v, %v", revoked, err)
		}
		if got := f.revokedTokens(); len(got) != 1 || got[0] != "planted-refresh-1" {
			t.Fatalf("the provider was given %v, want the refresh token once", got)
		}
	}
	var held int
	check(t, owner.QueryRow(`SELECT count(*) FROM authority_connections WHERE connection_id = $1 AND sealed IS NOT NULL`, id).Scan(&held))
	if held != 0 {
		t.Fatal("the tokens of a revoked connection are still stored")
	}
}

// searchForPlanted looks for a token the provider issued, or a secret the
// gateway holds, in every row of the schema and in the errors it reported.
func searchForPlanted(t *testing.T, owner *sql.DB, reported []string, secrets ...string) {
	t.Helper()
	rows, err := owner.Query(`SELECT table_name FROM information_schema.tables WHERE table_schema = current_schema()`)
	check(t, err)
	var tables []string
	for rows.Next() {
		var name string
		check(t, rows.Scan(&name))
		tables = append(tables, name)
	}
	check(t, rows.Err())
	var all strings.Builder
	for _, table := range tables {
		var body sql.NullString
		check(t, owner.QueryRow(`SELECT string_agg(r::text, E'\n') FROM `+table+` r`).Scan(&body))
		all.WriteString(body.String + "\n")
	}
	if !strings.Contains(all.String(), "tenant-a") {
		t.Fatal("the search read no connection row")
	}
	for _, secret := range append([]string{"planted-", testSecret}, secrets...) {
		if strings.Contains(all.String(), secret) {
			t.Errorf("the database holds %q in clear", secret)
		}
		for _, message := range reported {
			if strings.Contains(message, secret) {
				t.Errorf("an error carries %q: %s", secret, message)
			}
		}
	}
}

// fakeGitHubAccounts is GitHub for the connect flow: the organization Acme
// (installation 7) with one admin and one member, and alice's own account
// (installation 9).
type fakeGitHubAccounts struct {
	server      *httptest.Server
	mu          sync.Mutex
	uninstalled []string
}

func newFakeGitHubAccounts(t *testing.T) *fakeGitHubAccounts {
	f := &fakeGitHubAccounts{}
	users := map[string]struct {
		id            int64
		role          string
		installations []int64
	}{"admin": {1, "admin", []int64{7}}, "member": {2, "member", []int64{7}}, "alice": {3, "", []int64{9}}, "bob": {4, "", []int64{9}}}
	accounts := map[int64]githubAccount{7: {ID: 70, Login: "Acme", Type: "Organization"}, 9: {ID: 3, Login: "alice", Type: "User"}}
	f.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer user-planted-")
		user := users[name]
		answer := func(v any) { _ = json.NewEncoder(w).Encode(v) }
		switch {
		case r.URL.Path == "/login/oauth/access_token":
			if _, ok := users[r.PostFormValue("code")]; !ok || r.PostFormValue("client_secret") != testSecret {
				answer(map[string]string{"error": "bad_verification_code"})
				return
			}
			answer(map[string]string{"access_token": "user-planted-" + r.PostFormValue("code")})
		case r.URL.Path == "/user/installations":
			var out []map[string]any
			for _, id := range user.installations {
				out = append(out, map[string]any{"id": id, "account": accounts[id]})
			}
			answer(map[string]any{"installations": out})
		case r.URL.Path == "/user/memberships/orgs/Acme" && user.role != "":
			answer(map[string]string{"role": user.role, "state": "active"})
		case r.URL.Path == "/user":
			answer(githubAccount{ID: user.id, Login: name, Type: "User"})
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/app/installations/"):
			f.mu.Lock()
			f.uninstalled = append(f.uninstalled, strings.TrimPrefix(r.URL.Path, "/app/installations/"))
			f.mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodPost && r.URL.Path == "/app/installations/7/access_tokens":
			w.WriteHeader(http.StatusCreated)
			answer(map[string]any{"token": "ghs_minted", "expires_at": time.Now().Add(time.Hour).UTC()})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(f.server.Close)
	return f
}

// TestPostgresGitHubConnectionNeedsTheAccountsOwner: anyone can write an
// installation ID into the callback, so only an owner of the account it names
// connects it; then GitHub effects get tokens until the disconnect.
func TestPostgresGitHubConnectionNeedsTheAccountsOwner(t *testing.T) {
	_, runtime := connectionsDB(t)
	github := newFakeGitHubAccounts(t)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	check(t, err)
	c := NewConnections(runtime, runtime)
	app, err := NewGitHubApp("1234", pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}),
		c.GitHubInstallation, github.server.URL)
	check(t, err)
	check(t, c.Offer(testCallback, testKeys(t), map[string]Provider{
		providerGitHub: GitHubConnect{App: app, Slug: "helm", ClientID: "helm", ClientSecret: testSecret, WebURL: github.server.URL},
	}))
	ctx := context.Background()

	callback := func(tenant, workspace string, query url.Values) (string, error) {
		t.Helper()
		l := link(t, c, tenant, workspace, providerGitHub, "browser")
		u, err := url.Parse(l.URL)
		check(t, err)
		if u.Path != "/apps/helm/installations/new" {
			t.Fatalf("authorize URL %s", l.URL)
		}
		query.Set("state", u.Query().Get("state"))
		_, id, err := c.Complete(ctx, query, "browser")
		return id, err
	}
	signIn := func(code, installation string) url.Values {
		return url.Values{"code": {code}, "installation_id": {installation}, "setup_action": {"install"}}
	}
	for name, query := range map[string]url.Values{
		"a member of the organization":           signIn("member", "7"),
		"an installation the user does not have": signIn("alice", "7"),
		"another user on a personal account":     signIn("bob", "9"),
		"a code GitHub does not accept":          signIn("nobody", "7"),
		"no installation":                        {"code": {"admin"}},
		"an installation awaiting approval":      {"code": {"admin"}, "setup_action": {"request"}},
	} {
		if id, err := callback("tenant-a", "ws", query); !errors.Is(err, ErrDenied) || id != "" {
			t.Errorf("%s: %q, %v", name, id, err)
		} else if strings.Contains(err.Error(), "planted") {
			t.Errorf("%s: the error carries the user token: %v", name, err)
		}
	}
	if listed, err := c.List(ctx, "tenant-a", "ws"); err != nil || len(listed) != 0 {
		t.Fatalf("a refused callback connected: %+v, %v", listed, err)
	}

	id, err := callback("tenant-a", "ws", signIn("admin", "7"))
	check(t, err)
	personal, err := callback("tenant-a", "ws", signIn("alice", "9"))
	check(t, err)
	if again, err := callback("tenant-a", "ws", signIn("admin", "7")); err != nil || again != id {
		t.Fatalf("connecting the same account again = %q, %v; want connection %s", again, err, id)
	}
	for name, to := range map[string][2]string{"another tenant": {"tenant-b", "ws"}, "another workspace": {"tenant-a", "ws-2"}} {
		if _, err := callback(to[0], to[1], signIn("admin", "7")); !errors.Is(err, ErrAccountTaken) {
			t.Errorf("%s took the account: %v", name, err)
		}
	}
	listed, err := c.List(ctx, "tenant-a", "ws")
	if err != nil || len(listed) != 2 || listed[0].ID != id || listed[0].AccountName != "Acme" || listed[1].ID != personal {
		t.Fatalf("connections %+v, %v", listed, err)
	}
	if !listed[0].Reaches("github.com/acme/site") || listed[0].Reaches("github.com/alice/site") || listed[0].Reaches("social/"+id) {
		t.Fatal("a GitHub connection reaches its account's repositories and nothing else")
	}

	branch := adapters.Effect{EffectType: "github.branch.create_from_changes", Target: "github.com/Acme/site",
		Invocation: &adapters.Invocation{TenantID: "tenant-a", WorkspaceID: "ws"}}
	if token, err := app.Token(ctx, "tenant-a", branch); err != nil || token != "ghs_minted" {
		t.Fatalf("Token = %q, %v", token, err)
	}
	_, err = c.Disconnect(ctx, "tenant-a", "ws", id)
	check(t, err)
	// The App still holds the minted token; custody no longer hands it out.
	if token, err := app.Token(ctx, "tenant-a", branch); err == nil || token != "" {
		t.Fatalf("a token after the disconnect: %q, %v", token, err)
	}
	// Until GitHub has dropped it, the account is not free for another tenant.
	if _, err := callback("tenant-b", "ws", signIn("admin", "7")); !errors.Is(err, ErrAccountTaken) {
		t.Fatalf("taken before the provider revoked: %v", err)
	}
	_, err = c.RevokeAtProvider(ctx, "tenant-a", id)
	check(t, err)
	if got := github.uninstalled; len(got) != 1 || got[0] != "7" {
		t.Fatalf("uninstalled %v, want installation 7", got)
	}
	if _, err := callback("tenant-b", "ws", signIn("admin", "7")); err != nil {
		t.Fatalf("a freed account: %v", err)
	}
}

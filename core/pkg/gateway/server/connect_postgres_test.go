package server

// The connect flow over the wire (H9): the Control Plane asks for a link, the
// owner's browser comes back through the public callback, a GitHub effect is
// admitted with the connected installation, and disconnecting takes the permit
// back before GitHub has answered.
//
// quantum_posture: generates a throwaway RSA key and computes SHA-256 digests;
// no post-quantum claim.

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/contracts"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/admission"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/custody"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/kernel/authority/authorityrows"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/kms"
	gatewayv1 "github.com/Mindburn-Labs/helm-ai-kernel/sdk/go/gen/helm/gateway/v1"
)

// connectGitHub is GitHub as the connect flow meets it: alice, an admin of
// Mindburn-Labs, installed the App there (installation 7).
type connectGitHub struct {
	*httptest.Server
	// down makes every uninstall fail; broken makes the API repeat what it was
	// sent in an error, as careless providers do.
	down, broken atomic.Bool
	uninstalls   atomic.Int64
}

func newConnectGitHub(t *testing.T, installationToken string) *connectGitHub {
	f := &connectGitHub{}
	f.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		answer := func(status int, v any) {
			w.WriteHeader(status)
			_ = json.NewEncoder(w).Encode(v)
		}
		switch {
		case r.URL.Path == "/login/oauth/access_token":
			answer(http.StatusOK, map[string]string{"access_token": "planted-user-token"})
		case r.URL.Path == "/user/installations" && f.broken.Load():
			answer(http.StatusInternalServerError, map[string]string{"message": r.Header.Get("Authorization")})
		case r.URL.Path == "/user/installations":
			answer(http.StatusOK, map[string]any{"installations": []map[string]any{
				{"id": 7, "account": map[string]any{"id": 70, "login": "Mindburn-Labs", "type": "Organization"}}}})
		case r.URL.Path == "/user/memberships/orgs/Mindburn-Labs":
			answer(http.StatusOK, map[string]string{"role": "admin", "state": "active"})
		case r.Method == http.MethodDelete && r.URL.Path == "/app/installations/7" && !f.down.Load():
			f.uninstalls.Add(1)
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodPost && r.URL.Path == "/app/installations/7/access_tokens":
			answer(http.StatusCreated, map[string]any{"token": installationToken, "expires_at": time.Now().Add(time.Hour).UTC()})
		default:
			answer(http.StatusServiceUnavailable, map[string]string{"message": "unavailable"})
		}
	}))
	t.Cleanup(f.Close)
	return f
}

func TestPostgresConnectedAccountFromLinkToDisconnect(t *testing.T) {
	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })

	provider := newBindingGitHub(t)
	gh := newConnectGitHub(t, provider.providers[testRepo].Token())
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	must(t, err)
	var connections *custody.Connections
	app, err := custody.NewGitHubApp("1234", pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}),
		func(ctx context.Context, tenant, workspace, owner string) (int64, error) {
			return connections.GitHubInstallation(ctx, tenant, workspace, owner)
		}, gh.URL)
	must(t, err)
	client, iss, db := newWire(t, admission.Config{Adapters: []adapters.Adapter{provider}, Credentials: custody.Router{"github": app}})
	ctx := context.Background()

	connections = custody.NewConnections(db, db)
	callback := httptest.NewTLSServer(ConnectHandler(connections))
	t.Cleanup(callback.Close)
	keys, err := kms.NewLocalKMS(filepath.Join(t.TempDir(), "keys.json"))
	must(t, err)
	must(t, connections.Offer(callback.URL+custody.CallbackPath, keys, map[string]custody.Provider{
		"github": custody.GitHubConnect{App: app, Slug: "helm", ClientID: "helm", ClientSecret: "planted-client-secret", WebURL: gh.URL},
	}))
	svc, err := admission.New(db, admission.Config{ReceiptSigner: testReceiptSigner})
	must(t, err)
	rows, err := authorityrows.New(db)
	must(t, err)
	auth := &Authenticator{Validator: iss.validator(), Actor: testActor}
	mux := http.NewServeMux()
	mux.Handle((&AdminServer{Rows: rows, Auth: auth, Admission: svc, Connections: connections}).Handler())
	api := httptest.NewUnstartedServer(mux)
	api.EnableHTTP2 = true
	api.StartTLS()
	t.Cleanup(api.Close)
	admin := gatewayv1.NewAuthorityAdminServiceClient(api.Client(), api.URL, connect.WithGRPC())

	token := func(tenant, principal, scope string) string {
		return iss.token(t, testAudience, tenant, principal, scope, func(c *tokenClaims) { c.Act = nil })
	}
	cookie := "the browser alice asked from"
	binding := sha256.Sum256([]byte(cookie))
	returnURL := callback.URL + "/connections"
	createLink := func(bearer string) (*connect.Response[gatewayv1.CreateConnectLinkResponse], error) {
		return admin.CreateConnectLink(ctx, withToken(&gatewayv1.CreateConnectLinkRequest{
			Provider: "github", ReturnUrl: returnURL, BrowserBinding: binding[:]}, bearer))
	}
	browser := callback.Client()
	browser.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	// back is the browser returning from GitHub with query, holding cookie.
	back := func(query url.Values) *http.Response {
		t.Helper()
		req, err := http.NewRequest(http.MethodGet, callback.URL+custody.CallbackPath+"?"+query.Encode(), nil)
		must(t, err)
		req.AddCookie(&http.Cookie{Name: custody.BrowserCookie, Value: cookie})
		resp, err := browser.Do(req)
		must(t, err)
		_, _ = io.Copy(io.Discard, resp.Body)
		must(t, resp.Body.Close())
		return resp
	}
	// approve opens a new link and returns from GitHub having approved it.
	approve := func(setupAction string) (string, *http.Response) {
		t.Helper()
		link, err := createLink(token("tenant-a", testActor, ScopeProvision))
		must(t, err)
		u, err := url.Parse(link.Msg.GetUrl())
		must(t, err)
		return link.Msg.GetConnectionId(), back(url.Values{"state": {u.Query().Get("state")}, "code": {"planted-code"},
			"installation_id": {"7"}, "setup_action": {setupAction}})
	}
	propose := func(key, head string) (*connect.Response[gatewayv1.ProposeResponse], error) {
		return client.Propose(ctx, withToken(provider.branchRequest(t, key, head, testRepo, "main"),
			iss.token(t, testAudience, "tenant-a", "human-a", ScopePropose)))
	}

	// Nothing is connected: the effect cannot be prepared, so nothing is stored
	// to approve or dispatch.
	_, err = propose("before", "helm/before")
	wantRPCError(t, "a branch before connecting", err, connect.CodeFailedPrecondition, contracts.ReasonProviderCredentialRejected)
	if !strings.Contains(err.Error(), "connect it on the connections screen") {
		t.Fatalf("the refusal does not say what to do: %v", err)
	}

	// Who may ask for a link.
	_, err = createLink(token("tenant-a", testActor, ScopeRead))
	wantRPCError(t, "a read token", err, connect.CodePermissionDenied, contracts.ReasonInsufficientPrivilege)
	_, err = createLink(token("tenant-a", "human-a", ScopeProvision))
	wantRPCError(t, "a human's token", err, connect.CodePermissionDenied, contracts.ReasonInsufficientPrivilege)

	wantReturn := func(what string, resp *http.Response, key, value string) {
		t.Helper()
		location, err := url.Parse(resp.Header.Get("Location"))
		must(t, err)
		if resp.StatusCode != http.StatusSeeOther || !strings.HasPrefix(location.String(), returnURL+"?") || location.Query().Get(key) != value {
			t.Fatalf("%s: %d %s, want %s=%s", what, resp.StatusCode, location, key, value)
		}
		if cleared := resp.Cookies(); len(cleared) != 1 || cleared[0].Name != custody.BrowserCookie || cleared[0].MaxAge >= 0 {
			t.Fatalf("%s: the browser keeps its link cookie: %v", what, cleared)
		}
	}
	_, resp := approve("request")
	wantReturn("an installation awaiting approval", resp, "connect_error", "denied")
	gh.broken.Store(true)
	_, resp = approve("install")
	wantReturn("GitHub failing", resp, "connect_error", "failed")
	gh.broken.Store(false)
	if resp := back(url.Values{"state": {"made.up"}}); resp.StatusCode != http.StatusGone {
		t.Fatalf("an unknown link: %d", resp.StatusCode)
	}
	id, resp := approve("install")
	wantReturn("the approval", resp, "connection", id)

	listed, err := admin.ListConnections(ctx, withToken(&gatewayv1.ListConnectionsRequest{}, token("tenant-a", "human-a", ScopeRead)))
	must(t, err)
	if c := listed.Msg.GetConnections(); len(c) != 1 || c[0].GetConnectionId() != id || c[0].GetAccountName() != "Mindburn-Labs" || c[0].GetRevokedAt() != nil {
		t.Fatalf("connections %+v", listed.Msg)
	}
	others, err := admin.ListConnections(ctx, withToken(&gatewayv1.ListConnectionsRequest{}, token("tenant-b", "human-a", ScopeRead)))
	must(t, err)
	if len(others.Msg.GetConnections()) != 0 {
		t.Fatalf("tenant b sees %+v", others.Msg)
	}

	admitted, err := propose("after", "helm/after")
	must(t, err)
	attempt := admitted.Msg.GetAttempt()
	wantAttempt(t, "a branch with the account connected", attempt, "ADMITTED", gatewayv1.EffectOutcome_EFFECT_OUTCOME_UNSPECIFIED, "")

	revoke := func(tenant string) (*connect.Response[gatewayv1.RevokeConnectionResponse], error) {
		return admin.RevokeConnection(ctx, withToken(&gatewayv1.RevokeConnectionRequest{ConnectionId: id}, token(tenant, testActor, ScopeProvision)))
	}
	_, err = revoke("tenant-b")
	wantRPCError(t, "another tenant's disconnect", err, connect.CodeNotFound, "")

	// GitHub is down: the connection is off here all the same.
	gh.down.Store(true)
	disconnected, err := revoke("tenant-a")
	must(t, err)
	if c := disconnected.Msg.GetConnection(); c.GetRevokedAt() == nil || c.GetRevokedAtProvider() {
		t.Fatalf("disconnected while GitHub is down: %+v", c)
	}
	execute := token("tenant-a", testActor, ScopeExecute)
	cancelled, err := client.GetAttempt(ctx, withToken(&gatewayv1.GetAttemptRequest{AttemptId: attempt.GetAttemptId()},
		token("tenant-a", "human-a", ScopeRead)))
	must(t, err)
	wantAttempt(t, "the admitted branch after the disconnect", cancelled.Msg.GetAttempt(), "CANCELLED",
		gatewayv1.EffectOutcome_EFFECT_OUTCOME_UNSPECIFIED, contracts.ReasonPreconditionFailed)
	if resp, err := client.Dispatch(ctx, withToken(&gatewayv1.DispatchRequest{AttemptId: attempt.GetAttemptId()}, execute)); err == nil {
		wantAttempt(t, "a dispatch after the disconnect", resp.Msg.GetAttempt(), "CANCELLED",
			gatewayv1.EffectOutcome_EFFECT_OUTCOME_UNSPECIFIED, contracts.ReasonPreconditionFailed)
	}
	if provider.providers[testRepo].Head("helm/after") != "" {
		t.Fatal("the branch was written after the disconnect")
	}

	gh.down.Store(false)
	disconnected, err = revoke("tenant-a")
	must(t, err)
	if c := disconnected.Msg.GetConnection(); !c.GetRevokedAtProvider() || gh.uninstalls.Load() != 1 {
		t.Fatalf("the repeat: %+v, %d uninstalls", c, gh.uninstalls.Load())
	}

	for _, secret := range []string{"planted-", provider.providers[testRepo].Token()} {
		if strings.Contains(logs.String(), secret) {
			t.Errorf("a log holds %q: %s", secret, logs.String())
		}
	}
	if !strings.Contains(logs.String(), "has not revoked") || !strings.Contains(logs.String(), "was not connected") {
		t.Fatalf("the search read no connection log: %s", logs.String())
	}
}

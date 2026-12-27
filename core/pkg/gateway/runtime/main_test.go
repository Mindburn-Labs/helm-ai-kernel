package runtime

// quantum_posture: generates classical ECDSA test certificates for the TLS
// listener; no post-quantum claim.

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/pem"
	"errors"
	"fmt"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/admission"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/custody"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	gatewayv1 "github.com/Mindburn-Labs/helm-ai-kernel/sdk/go/gen/helm/gateway/v1"
)

func TestDevInsecureListenRefusesAnythingButLoopback(t *testing.T) {
	for _, address := range []string{"127.0.0.1:8443", "[::1]:8443", "127.0.0.2:0"} {
		if _, err := parseServeFlags([]string{"--dev-insecure-listen", address}, io.Discard); err != nil {
			t.Fatalf("%s: %v", address, err)
		}
	}
	for _, address := range []string{"0.0.0.0:8443", ":8443", "10.0.0.5:8443", "localhost:8443", "example.com:80", "[::]:8443", "127.0.0.1"} {
		if _, err := parseServeFlags([]string{"--dev-insecure-listen", address}, io.Discard); err == nil {
			t.Fatalf("%s: accepted a non-loopback plain-HTTP listener", address)
		}
	}
}

func env(values map[string]string) func(string) string {
	return func(name string) string { return values[name] }
}

var identityEnv = map[string]string{
	"HELM_CP_IDENTITY_JWKS_URL": "https://control-plane.test/jwks",
	"HELM_CP_IDENTITY_ISSUER":   "https://control-plane.test",
	"HELM_CP_IDENTITY_AUDIENCE": "helm-gateway:test",
	"HELM_CP_IDENTITY_ACTOR":    "spiffe://helm/control-plane",
}

func with(base map[string]string, extra map[string]string) map[string]string {
	out := map[string]string{}
	for k, v := range base {
		out[k] = v
	}
	for k, v := range extra {
		out[k] = v
	}
	return out
}

func TestServeRefusesToStartWithoutItsConfiguration(t *testing.T) {
	ctx := context.Background()
	for name, test := range map[string]struct {
		args []string
		env  map[string]string
		want string
	}{
		"no token configuration":   {[]string{"serve"}, map[string]string{"HELM_GATEWAY_DATABASE_URL": "postgres://x"}, "HELM_CP_IDENTITY_JWKS_URL"},
		"partial token config":     {[]string{"serve"}, map[string]string{"HELM_CP_IDENTITY_ISSUER": "x"}, "must be set together"},
		"no TLS":                   {[]string{"serve"}, with(identityEnv, map[string]string{"HELM_GATEWAY_DATABASE_URL": "postgres://x"}), "HELM_TLS_CERT_FILE"},
		"no database":              {[]string{"serve", "--dev-insecure-listen", "127.0.0.1:0"}, identityEnv, "HELM_GATEWAY_DATABASE_URL"},
		"bad permit TTL":           {[]string{"serve", "--dev-insecure-listen", "127.0.0.1:0"}, with(identityEnv, map[string]string{"HELM_GATEWAY_PERMIT_TTL": "-1s"}), "HELM_GATEWAY_PERMIT_TTL"},
		"client auth without a CA": {[]string{"serve"}, with(identityEnv, map[string]string{"HELM_TLS_CLIENT_AUTH": "require"}), "HELM_TLS"},
		"partial GitHub App config": {[]string{"serve", "--dev-insecure-listen", "127.0.0.1:0"},
			with(identityEnv, map[string]string{"HELM_GATEWAY_DATABASE_URL": "postgres://x", "HELM_GATEWAY_GITHUB_APP_ID_FILE": "/var/run/secrets/helm-gateway-github/app-id"}), "HELM_GATEWAY_GITHUB_APP_PRIVATE_KEY_FILE"},
		"the installations file of an earlier release": {[]string{"serve", "--dev-insecure-listen", "127.0.0.1:0"},
			with(identityEnv, map[string]string{"HELM_GATEWAY_DATABASE_URL": "postgres://x", "HELM_GATEWAY_GITHUB_INSTALLATIONS_FILE": "/etc/installations.json"}), "no longer read"},
		"GitHub API over plain HTTP": {[]string{"serve", "--dev-insecure-listen", "127.0.0.1:0"},
			with(identityEnv, map[string]string{"HELM_GATEWAY_DATABASE_URL": "postgres://x", "HELM_GATEWAY_GITHUB_API_URL": "http://ghe.example"}), "HELM_GATEWAY_GITHUB_API_URL"},
		"a connect file without its key file": {[]string{"serve", "--dev-insecure-listen", "127.0.0.1:0"},
			with(identityEnv, map[string]string{"HELM_GATEWAY_DATABASE_URL": "postgres://x", "HELM_GATEWAY_CONNECT_FILE": "/etc/connect.json"}), "HELM_GATEWAY_KEY_FILE"},
		"a key file that does not exist": {[]string{"serve", "--dev-insecure-listen", "127.0.0.1:0", "--connect-listen", "127.0.0.1:0"},
			with(identityEnv, map[string]string{"HELM_GATEWAY_DATABASE_URL": "postgres://x", "HELM_GATEWAY_CONNECT_FILE": "/etc/connect.json",
				"HELM_GATEWAY_KEY_FILE": filepath.Join(t.TempDir(), "keys.json")}), "HELM_GATEWAY_KEY_FILE"},
		"a connect listener with nothing to connect": {[]string{"serve", "--dev-insecure-listen", "127.0.0.1:0", "--connect-listen", "127.0.0.1:0"},
			with(identityEnv, map[string]string{"HELM_GATEWAY_DATABASE_URL": "postgres://x"}), "--connect-listen"},
		"bad dispatch timeout": {[]string{"serve", "--dev-insecure-listen", "127.0.0.1:0"},
			with(identityEnv, map[string]string{"HELM_GATEWAY_DISPATCH_TIMEOUT": "soon"}), "HELM_GATEWAY_DISPATCH_TIMEOUT"},
		"unknown command":          {[]string{"dispatch"}, nil, "unknown command"},
		"migrate without database": {[]string{"migrate"}, nil, "HELM_GATEWAY_DATABASE_URL"},
	} {
		err := Run(ctx, test.args, env(test.env), io.Discard)
		if err == nil || !strings.Contains(err.Error(), test.want) {
			t.Errorf("%s: err = %v, want one naming %s", name, err, test.want)
		}
	}
}

// TestServeWiresTheGitHubAdapter: serve's admission dispatches the
// skeleton's GitHub effects through the GitHub adapter (CTL-051), with the
// App custody as its only credential source.
func TestServeWiresTheGitHubAdapter(t *testing.T) {
	cfg, err := admissionConfigFromEnv(env(nil))
	if err != nil {
		t.Fatal(err)
	}
	if err := effectsFromEnv(env(nil), &cfg, custody.NewConnections(nil, nil)); err != nil {
		t.Fatal(err)
	}
	declared := map[string]bool{}
	for _, a := range cfg.Adapters {
		for _, d := range a.Declarations() {
			declared[d.EffectType] = true
		}
	}
	for _, effectType := range []string{"github.repository.get", "github.branch.create_from_changes", "github.pull_request.create_draft"} {
		if !declared[effectType] {
			t.Errorf("serve dispatches no adapter for %s", effectType)
		}
	}
	if cfg.Credentials != nil {
		t.Fatalf("credentials without a GitHub App: %T", cfg.Credentials)
	}
}

func TestGitHubWindowedPublisherIsExplicit(t *testing.T) {
	const key = "HELM_GATEWAY_GITHUB_WINDOWED_PUBLISHER"
	for _, raw := range []string{"", "false", "true", "unexpected"} {
		var config admission.Config
		err := effectsFromEnv(env(map[string]string{key: raw}), &config, custody.NewConnections(nil, nil))
		if (err != nil) != (raw == "unexpected") || config.BoundGitHubPublishReadback != (raw == "true") {
			t.Errorf("%s=%q: bounded=%v, error=%v", key, raw, config.BoundGitHubPublishReadback, err)
		}
	}
}

// handedOut holds every address freeAddress has returned in this test
// binary. The kernel may hand a just-closed ephemeral port out again, so two
// calls in one test could otherwise name the same port for two listeners.
var handedOut sync.Map

func freeAddress(t *testing.T) string {
	t.Helper()
	for range 64 {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addr := l.Addr().String()
		_ = l.Close()
		if _, taken := handedOut.LoadOrStore(addr, struct{}{}); !taken {
			return addr
		}
	}
	t.Fatal("no unused loopback port after 64 tries")
	return ""
}

// startServe runs serve until the test ends and waits for its health port.
// It supplies the receipt signing key serve requires unless values name one.
func startServe(t *testing.T, args []string, values map[string]string) string {
	t.Helper()
	if values[envReceiptSigningKeyFile] == "" {
		values = with(values, receiptKeyEnv(t))
	}
	health := freeAddress(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- Run(ctx, append([]string{"serve", "--health-listen", health}, args...), env(values), io.Discard)
	}()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("serve: %v", err)
		}
	})
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if resp, err := http.Get("http://" + health + "/healthz"); err == nil {
			_ = resp.Body.Close()
			return health
		}
	}
	t.Fatal("serve did not start")
	return ""
}

func TestServeOverDevInsecureLoopbackAnswersGRPC(t *testing.T) {
	api := freeAddress(t)
	startServe(t, []string{"--dev-insecure-listen", api}, with(identityEnv, map[string]string{"HELM_GATEWAY_DATABASE_URL": "postgres://127.0.0.1:1/none?sslmode=disable"}))
	protocols := new(http.Protocols)
	protocols.SetUnencryptedHTTP2(true)
	h2c := &http.Client{Transport: &http.Transport{Protocols: protocols}}
	client := gatewayv1.NewEffectGatewayServiceClient(h2c, "http://"+api, connect.WithGRPC())
	_, err := client.GetAttempt(context.Background(), connect.NewRequest(&gatewayv1.GetAttemptRequest{AttemptId: "x"}))
	if connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("an unauthenticated gRPC call = %v, want unauthenticated", err)
	}
	// The authority administration API is served on the same listener: its
	// three RPCs answer the token check, not unimplemented.
	admin := gatewayv1.NewAuthorityAdminServiceClient(h2c, "http://"+api, connect.WithGRPC())
	if _, err := admin.EnsurePrincipals(context.Background(), connect.NewRequest(&gatewayv1.EnsurePrincipalsRequest{})); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("an unauthenticated EnsurePrincipals = %v, want unauthenticated", err)
	}
	if _, err := admin.GetProvisioning(context.Background(), connect.NewRequest(&gatewayv1.GetProvisioningRequest{OrgRef: "org:x"})); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("an unauthenticated GetProvisioning = %v, want unauthenticated", err)
	}
	if _, err := admin.ListEffectTypes(context.Background(), connect.NewRequest(&gatewayv1.ListEffectTypesRequest{})); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("an unauthenticated ListEffectTypes = %v, want unauthenticated", err)
	}
	activity := gatewayv1.NewActivityTrailServiceClient(h2c, "http://"+api, connect.WithGRPC())
	if _, err := activity.GetCoverage(context.Background(), connect.NewRequest(&gatewayv1.GetCoverageRequest{Repository: "github.com/Acme/widget"})); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("an unauthenticated activity read = %v, want unauthenticated", err)
	}
	counter, err := http.Post("http://"+api+"/v1/authority/team-counter:read", "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	_ = counter.Body.Close()
	if counter.StatusCode != http.StatusUnauthorized {
		t.Fatalf("an unauthenticated team counter read = %d, want 401", counter.StatusCode)
	}
}

type pki struct {
	dir                           string
	ca                            *x509.Certificate
	caKey                         *ecdsa.PrivateKey
	caFile, certFile, keyFile     string
	clientCertFile, clientKeyFile string
}

func issue(t *testing.T, p *pki, name string, server bool) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	if server {
		template.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		template.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
	}
	der, err := x509.CreateCertificate(rand.Reader, template, p.ca, &key.PublicKey, p.caKey)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certFile, keyFile := filepath.Join(p.dir, name+".crt"), filepath.Join(p.dir, name+".key")
	writePEM(t, certFile, "CERTIFICATE", der)
	writePEM(t, keyFile, "EC PRIVATE KEY", keyDER)
	return certFile, keyFile
}

func writePEM(t *testing.T, path, kind string, der []byte) {
	t.Helper()
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
}

func newPKI(t *testing.T) *pki {
	t.Helper()
	p := &pki{dir: t.TempDir()}
	var err error
	if p.caKey, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test CA"}, IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &p.caKey.PublicKey, p.caKey)
	if err != nil {
		t.Fatal(err)
	}
	if p.ca, err = x509.ParseCertificate(der); err != nil {
		t.Fatal(err)
	}
	p.caFile = filepath.Join(p.dir, "ca.crt")
	writePEM(t, p.caFile, "CERTIFICATE", der)
	p.certFile, p.keyFile = issue(t, p, "gateway", true)
	p.clientCertFile, p.clientKeyFile = issue(t, p, "control-plane", false)
	return p
}

func TestServeRequiresAClientCertificateWhenConfigured(t *testing.T) {
	p := newPKI(t)
	api := freeAddress(t)
	startServe(t, []string{"--listen", api}, with(identityEnv, map[string]string{
		"HELM_GATEWAY_DATABASE_URL": "postgres://127.0.0.1:1/none?sslmode=disable",
		"HELM_TLS_CERT_FILE":        p.certFile, "HELM_TLS_KEY_FILE": p.keyFile,
		"HELM_TLS_CLIENT_AUTH": "require", "HELM_TLS_CLIENT_CA_FILE": p.caFile,
	}))
	roots := x509.NewCertPool()
	roots.AddCert(p.ca)
	call := func(certs []tls.Certificate) error {
		client := &http.Client{Transport: &http.Transport{ForceAttemptHTTP2: true,
			TLSClientConfig: &tls.Config{RootCAs: roots, Certificates: certs, MinVersion: tls.VersionTLS12}}}
		_, err := gatewayv1.NewEffectGatewayServiceClient(client, "https://"+api, connect.WithGRPC()).
			GetAttempt(context.Background(), connect.NewRequest(&gatewayv1.GetAttemptRequest{AttemptId: "x"}))
		return err
	}
	// Known bad: no client certificate, no handshake.
	if err := call(nil); connect.CodeOf(err) == connect.CodeUnauthenticated || err == nil {
		t.Fatalf("a client without a certificate reached the API: %v", err)
	}
	// Known good: the Control Plane's certificate reaches the token check.
	pair, err := tls.LoadX509KeyPair(p.clientCertFile, p.clientKeyFile)
	if err != nil {
		t.Fatal(err)
	}
	if err := call([]tls.Certificate{pair}); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("a client with a certificate = %v, want the token check's unauthenticated", err)
	}
}

// gatewayDatabase is an empty schema of the test's own: how serve and the
// operator's commands reach it, and a connection to it.
func gatewayDatabase(t *testing.T) (values map[string]string, db *sql.DB) {
	t.Helper()
	base := os.Getenv("HELM_TEST_POSTGRES_URL")
	if base == "" {
		t.Skip("set HELM_TEST_POSTGRES_URL to run the gateway command's database proofs")
	}
	schema := fmt.Sprintf("helm_gateway_cmd_%d", time.Now().UnixNano())
	parsed, err := url.Parse(base)
	if err != nil {
		t.Fatal(err)
	}
	q := parsed.Query()
	q.Set("search_path", schema)
	parsed.RawQuery = q.Encode()
	if db, err = sqlOpen(parsed.String()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = db.Exec(`DROP SCHEMA ` + schema + ` CASCADE`)
		_ = db.Close()
	})
	if _, err := db.Exec(`CREATE SCHEMA ` + schema); err != nil {
		t.Fatal(err)
	}
	return with(identityEnv, map[string]string{"HELM_GATEWAY_DATABASE_URL": parsed.String()}), db
}

// readiness asks the gateway at health whether it is ready.
func readiness(t *testing.T, health string) (int, string) {
	t.Helper()
	resp, err := http.Get("http://" + health + "/readyz")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body)
}

func TestPostgresGatewayMigrateAndReadiness(t *testing.T) {
	values, admin := gatewayDatabase(t)
	health := startServe(t, []string{"--dev-insecure-listen", freeAddress(t)}, values)
	ready := func() (int, string) { return readiness(t, health) }
	// Known bad: no schema yet.
	if code, body := ready(); code != http.StatusServiceUnavailable || !strings.Contains(body, "migrate") {
		t.Fatalf("readyz before migrate = %d %q", code, body)
	}
	var out bytes.Buffer
	if err := Run(context.Background(), []string{"migrate"}, env(values), &out); err != nil {
		t.Fatal(err)
	}
	if err := Run(context.Background(), []string{"migrate"}, env(values), &out); err != nil {
		t.Fatalf("a second migrate: %v", err)
	}
	// Known good: at head.
	if code, body := ready(); code != http.StatusOK {
		t.Fatalf("readyz after migrate = %d %q", code, body)
	}
	if _, err := admin.Exec(`INSERT INTO gateway_activity_schema_migrations (version, name) VALUES (999, 'future')`); err != nil {
		t.Fatal(err)
	}
	if code, _ := ready(); code != http.StatusServiceUnavailable {
		t.Fatal("readyz is ready on an activity trail schema newer than the binary")
	}
	if _, err := admin.Exec(`DELETE FROM gateway_activity_schema_migrations WHERE version=999`); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(`INSERT INTO gateway_schema_migrations (version, name) VALUES (999, 'future')`); err != nil {
		t.Fatal(err)
	}
	if code, _ := ready(); code != http.StatusServiceUnavailable {
		t.Fatal("readyz is ready on a schema newer than the binary")
	}
	if err := Run(context.Background(), []string{"migrate"}, env(values), &out); err == nil {
		t.Fatal("migrate accepted a newer schema")
	}
}

func sqlOpen(dsn string) (*sql.DB, error) { return sql.Open("postgres", dsn) }

func TestCompositionRunsAfterIdentityValidationAndStopsBeforeListening(t *testing.T) {
	calls := 0
	refusal := errors.New("composition refused")
	configure := func(_ context.Context, db *sql.DB, config *admission.Config) error {
		calls++
		if db == nil || len(config.Adapters) == 0 {
			t.Fatal("existing gateway configuration not supplied")
		}
		return refusal
	}
	args := []string{"serve", "--dev-insecure-listen", "127.0.0.1:0"}
	if err := Run(t.Context(), args, env(nil), io.Discard, configure); err == nil || calls != 0 {
		t.Fatal("composition ran without identity")
	}
	values := with(identityEnv, map[string]string{"HELM_GATEWAY_DATABASE_URL": "postgres://127.0.0.1:1/none?sslmode=disable"})
	if err := Run(t.Context(), args, env(values), io.Discard, configure); err == nil || !strings.Contains(err.Error(), envReceiptSigningKeyFile) || calls != 0 {
		t.Fatalf("composition ran without a receipt key: err=%v calls=%d", err, calls)
	}
	values = with(values, receiptKeyEnv(t))
	if err := Run(t.Context(), args, env(values), io.Discard, configure); !errors.Is(err, refusal) || calls != 1 {
		t.Fatalf("err=%v calls=%d", err, calls)
	}
}

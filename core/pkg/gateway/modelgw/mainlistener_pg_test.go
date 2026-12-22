package modelgw

// quantum_posture: throwaway classical ECDSA P-256 test certificates for a
// loopback mTLS listener and fake token claims; nothing here is a production
// credential, and no post-quantum claim is made.

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/auth/jwks"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/contracts"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/admission"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/effectargs"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/server"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/kernel/authority/authorityrows"
)

// TestPostgresMainListenerAdmitsOnlyMandatedMTLSCallers serves the model routes
// on the main listener alone, as the chart does when no worker or executor
// listener is enabled: TLS with a required client certificate and tokens bound
// to that certificate (cnf), the Control Plane compiler's path. Holding the
// certificate is not authority. A workload whose principal holds no
// model.inference mandate, or is not registered, is refused before any
// provider call and holds no budget, and a mandated caller whose call does not
// fit its usd_micros limit is denied BUDGET_EXCEEDED before dispatch.
func TestPostgresMainListenerAdmitsOnlyMandatedMTLSCallers(t *testing.T) {
	e := newEnv(t, 1_000_000)
	e.anthropic.on(sseHandler(anthropicStream))
	ctx := context.Background()

	// A registered service with no mandate, and a service whose mandate caps
	// model spend at 1000 usd_micros for its lifetime.
	must(t, e.rows.CreatePrincipal(ctx, tenantA, "svc:no-mandate", authorityrows.PrincipalService))
	must(t, e.rows.CreatePrincipal(ctx, tenantA, "svc:capped", authorityrows.PrincipalService))
	capped, err := e.rows.CreateMandate(ctx, tenantA, "svc:capped", authorityrows.Terms{
		EffectTypes: []string{effectargs.ModelInference}, ValidFrom: e.now.Add(-time.Hour), ValidUntil: e.now.Add(24 * time.Hour),
		Targets: []string{routeSonnet},
	}, authorityrows.WideningApproval{RequesterID: "human-a", ApproverID: "human-b"})
	must(t, err)
	_, err = e.rows.CreateLimit(ctx, tenantA, authorityrows.LimitSpec{MandateID: &capped.ID, Unit: admission.UnitUSDMicros, Measure: "sum", Window: "none", Value: 1000, Span: 1})
	must(t, err)

	ca, caKey := mtlsCA(t)
	clientCert, clientLeaf := mtlsLeaf(t, ca, caKey, "helm-control-plane", x509.ExtKeyUsageClientAuth)
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	sum := sha256.Sum256(clientLeaf.Raw)
	bound := func(subject string) *jwks.OAuthTokenClaims {
		c := claims(subject, "helm-gateway:test", server.ScopePropose, nil)
		c.CertificateThumbprint = base64.RawURLEncoding.EncodeToString(sum[:])
		return c
	}
	tokens := testValidator{}
	for token, subject := range map[string]string{
		"mtls-compiler": "svc:helm-org-compiler", "mtls-no-mandate": "svc:no-mandate",
		"mtls-unregistered": "svc:unregistered", "mtls-capped": "svc:capped",
	} {
		tokens[token] = bound(subject)
	}
	other := claims("svc:helm-org-compiler", "helm-gateway:test", server.ScopePropose, nil)
	otherSum := sha256.Sum256([]byte("another workload certificate"))
	other.CertificateThumbprint = base64.RawURLEncoding.EncodeToString(otherSum[:])
	tokens["mtls-other-cert"] = other
	auth := &server.Authenticator{Validator: tokens, Actor: cpActor, RequireCNF: true}
	srv := httptest.NewUnstartedServer(server.WithTLSState(e.gw.Handler(Listener{Name: "main", Auth: auth})))
	srv.TLS = &tls.Config{ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool, MinVersion: tls.VersionTLS13}
	srv.StartTLS()
	t.Cleanup(srv.Close)

	// httptest's own client trusts the server; each caller gets a copy of its
	// transport, one with the workload certificate and one without.
	client := func(certs ...tls.Certificate) *http.Client {
		transport := srv.Client().Transport.(*http.Transport).Clone()
		transport.TLSClientConfig.Certificates = certs
		return &http.Client{Transport: transport}
	}
	withCert, noCert := client(clientCert), client()
	call := func(client *http.Client, token, body string) (int, string, string, error) {
		t.Helper()
		req, err := http.NewRequest(http.MethodPost, srv.URL+"/v1/messages", strings.NewReader(body))
		must(t, err)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("X-Helm-Idempotency-Scope", "compile-"+token)
		res, err := client.Do(req)
		if err != nil {
			return 0, "", "", err
		}
		defer func() { _ = res.Body.Close() }()
		raw, _ := io.ReadAll(res.Body)
		return res.StatusCode, res.Header.Get("X-Helm-Reason-Code"), string(raw), nil
	}

	// No client certificate: the handshake fails, whatever the token.
	if _, _, _, err := call(noCert, "mtls-compiler", messagesRequest); err == nil {
		t.Fatal("a caller without a client certificate reached the model endpoint")
	}

	// A token bound to another certificate: refused by the token check.
	status, _, body, err := call(withCert, "mtls-other-cert", messagesRequest)
	must(t, err)
	if status != http.StatusUnauthorized {
		t.Fatalf("a token bound to another certificate: got %d %s, want 401", status, body)
	}

	// A certificate-bound token of a principal with no mandate, and of one that
	// is not registered: denied by the ledger, no provider call, nothing held.
	for token, want := range map[string]contracts.ReasonCode{
		"mtls-no-mandate":   contracts.ReasonMandateInactive,
		"mtls-unregistered": contracts.ReasonPrincipalInactive,
	} {
		status, reason, body, err := call(withCert, token, messagesRequest)
		must(t, err)
		if status != http.StatusForbidden || reason != string(want) {
			t.Fatalf("%s: got %d %q %s, want 403 %s", token, status, reason, body, want)
		}
	}
	if n := e.anthropic.calls.Load(); n != 0 {
		t.Fatalf("an unmandated caller reached the provider %d times", n)
	}
	denied := map[string]string{}
	for _, a := range e.attempts() {
		if a.State != "DENIED" || a.ModelCall != nil {
			t.Fatalf("an unmandated call left attempt %+v", a)
		}
		denied[a.RequesterPrincipalID] = a.ReasonCode
	}
	if denied["svc:no-mandate"] != string(contracts.ReasonMandateInactive) || denied["svc:unregistered"] != string(contracts.ReasonPrincipalInactive) || len(denied) != 2 {
		t.Fatalf("denied attempts by principal = %v", denied)
	}
	if used, reserved := e.counters(); used != 0 || reserved != 0 {
		t.Fatalf("refusals held budget: used %d reserved %d", used, reserved)
	}

	// A mandated caller whose explicit worst case exceeds its lifetime limit is
	// denied before dispatch.
	over := strings.Replace(messagesRequest, `"stream":true`, `"max_tokens":8192,"stream":true`, 1)
	status, reason, body, err := call(withCert, "mtls-capped", over)
	must(t, err)
	if status != http.StatusForbidden || reason != string(contracts.ReasonBudgetExceeded) {
		t.Fatalf("over the limit: got %d %q %s, want 403 BUDGET_EXCEEDED", status, reason, body)
	}
	if n := e.anthropic.calls.Load(); n != 0 {
		t.Fatalf("a call over its limit reached the provider %d times", n)
	}
	if used, reserved := e.counters(); used != 0 || reserved != 0 {
		t.Fatalf("a call over its limit held budget: used %d reserved %d", used, reserved)
	}

	// The control: the mandated compiler on the same listener and certificate
	// is served.
	status, _, body, err = call(withCert, "mtls-compiler", messagesRequest)
	must(t, err)
	if status != http.StatusOK || e.anthropic.calls.Load() != 1 {
		t.Fatalf("the mandated compiler: got %d %s with %d provider calls", status, body, e.anthropic.calls.Load())
	}
	e.ledgerBalances()
}

func mtlsCA(t *testing.T) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test identity CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	raw, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	must(t, err)
	cert, err := x509.ParseCertificate(raw)
	must(t, err)
	return cert, key
}

func mtlsLeaf(t *testing.T, ca *x509.Certificate, caKey *ecdsa.PrivateKey, name string, usage x509.ExtKeyUsage) (tls.Certificate, *x509.Certificate) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage},
	}
	raw, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	must(t, err)
	leaf, err := x509.ParseCertificate(raw)
	must(t, err)
	return tls.Certificate{Certificate: [][]byte{raw}, PrivateKey: key, Leaf: leaf}, leaf
}

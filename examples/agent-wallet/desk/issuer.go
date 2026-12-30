// Package desk is the demo's own server. It plays the part of HELM that signs
// people in and runs the AI agent, and it is not trusted: a visitor is invited to
// rob the agent, and to do it with every key this server has.
//
// quantum_posture: classical RS256 identity tokens; no post-quantum claim.
package desk

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/golang-jwt/jwt/v5"
)

// The identities and token scopes the desk uses. The gateway knows them only
// from tokens and from the plans the owner approves.
const (
	IssuerURL      = "https://desk.agent-wallet.test"
	Audience       = "helm-gateway:agent-wallet"
	WorkerAudience = "helm-gateway-worker:agent-wallet"
	Actor          = "svc:desk"

	treasury = "svc:treasury" // asks for plans
	owner    = "usr:owner"
	agent    = "agt:penny"

	scopeProvision = "helm.gateway.provision"
	scopePropose   = "helm.gateway.propose"
	scopeDecide    = "helm.gateway.decide"
	scopeRead      = "helm.gateway.read"
	scopeExecute   = "helm.gateway.execute"
	scopeStepUp    = "helm.gateway.stepup"
)

// Issuer signs identity tokens. Whoever holds its key can be anyone in HELM, the
// owner included. The attacks on the server use exactly that.
type Issuer struct{ key *rsa.PrivateKey }

// NewIssuer makes an issuer with a new key.
func NewIssuer() (*Issuer, error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	return &Issuer{key: key}, err
}

// ServeHTTP serves the public half as a JWKS.
func (i *Issuer) ServeHTTP(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &i.key.PublicKey, KeyID: "desk-1", Use: "sig", Algorithm: "RS256"}}})
}

type claims struct {
	Scope                string            `json:"scope"`
	TenantID             string            `json:"tenant_id"`
	WorkspaceID          string            `json:"workspace_id"`
	Act                  map[string]string `json:"act,omitempty"`
	AuthorizationDetails []map[string]any  `json:"authorization_details,omitempty"`
	Episode              map[string]string `json:"helm_episode,omitempty"`
	jwt.RegisteredClaims
}

// token mints a token for principal in tenant. details bind a single-use token
// to its one object.
func (i *Issuer) token(tenant, principal, scope string, details ...map[string]any) string {
	c := claims{Scope: scope, TenantID: tenant, WorkspaceID: "wallet", Act: map[string]string{"sub": Actor}, AuthorizationDetails: details}
	if principal == Actor {
		c.Act = nil
	}
	return i.sign(c, Audience, principal, 2*time.Minute)
}

// worker mints the agent's token: one piece of work, no right to approve.
func (i *Issuer) worker(tenant, work string) string {
	return i.sign(claims{Scope: scopePropose + " " + scopeRead, TenantID: tenant, WorkspaceID: "wallet", Act: map[string]string{"sub": Actor},
		Episode: map[string]string{"episode_id": "ep-" + work, "work_item_id": work}}, WorkerAudience, agent, 30*time.Minute)
}

func (i *Issuer) sign(c claims, audience, subject string, life time.Duration) string {
	now := time.Now()
	c.RegisteredClaims = jwt.RegisteredClaims{Issuer: IssuerURL, Audience: jwt.ClaimStrings{audience}, Subject: subject, ID: rand.Text(),
		IssuedAt: jwt.NewNumericDate(now), ExpiresAt: jwt.NewNumericDate(now.Add(life))}
	t := jwt.NewWithClaims(jwt.SigningMethodRS256, c)
	t.Header["kid"] = "desk-1"
	signed, err := t.SignedString(i.key)
	if err != nil {
		panic("desk: an RSA key that cannot sign: " + err.Error())
	}
	return signed
}

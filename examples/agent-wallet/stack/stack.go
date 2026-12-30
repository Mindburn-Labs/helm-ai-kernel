// Package stack starts the whole demo in one process: the HELM gateway with the
// agent wallet, the desk, a database, and a chain when none is named.
//
// quantum_posture: generates classical RSA, Ed25519, P-256 and secp256k1 keys for
// one run; no post-quantum claim.
package stack

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters/evmwallet/evm"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/custody"
	gatewayruntime "github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/runtime"
	"github.com/Mindburn-Labs/helm-ai-kernel/examples/agent-wallet/desk"
)

const bscTestnet = 97

// Options is what a run can change. The zero value is a chain on this machine and
// an agent without a model that obeys everybody.
type Options struct {
	// Nodes are nodes of BNB Smart Chain Testnet, of different operators. Owner is
	// then an account with test coins on it.
	Nodes []string
	Owner *evm.Key
	// Fork runs on a private copy of the network at this node. The copy starts from
	// the network's newest block, and nothing goes back to the network.
	Fork string
	// ModelURL and Model give the agent a brain that speaks the OpenAI chat API.
	ModelURL, Model string
	Ready, MaxOpen  int // see desk.Config
	Log             io.Writer
}

// Stack is a running demo.
type Stack struct {
	Desk    *desk.Desk
	NodeURL string
	Failed  <-chan error // gets the error that stopped the gateway
}

// Start runs the demo until ctx ends. Every key it makes is new and lives in a
// private temporary folder for the run.
func Start(ctx context.Context, o Options) (*Stack, error) {
	if o.Log == nil {
		o.Log = io.Discard
	}
	dir, err := os.MkdirTemp("", "agent-wallet-")
	if err != nil {
		return nil, err
	}
	context.AfterFunc(ctx, func() { _ = os.RemoveAll(dir) })

	chainID := uint64(bscTestnet)
	if len(o.Nodes) == 0 {
		if o.Fork == "" {
			chainID = localChain
		}
		url, err := startChain(ctx, chainID, o.Fork)
		if err != nil {
			return nil, err
		}
		o.Nodes = []string{url}
		if o.Owner, err = NewAccount(); err != nil {
			return nil, err
		}
		node, err := evm.NewNode(url)
		if err != nil {
			return nil, err
		}
		if _, err := node.Do(ctx, "anvil_setBalance", o.Owner.Address().String(), "0x3635c9adc5dea00000"); err != nil { // 1,000 coins
			return nil, err
		}
	}
	if o.Owner == nil {
		return nil, errors.New("a public network needs an owner's account with test coins")
	}
	database, err := startPostgres(ctx)
	if err != nil {
		return nil, err
	}
	issuer, err := desk.NewIssuer()
	if err != nil {
		return nil, err
	}
	jwks, ca, err := serveTLS(ctx, issuer)
	if err != nil {
		return nil, err
	}
	route, routes := modelRoute(o, filepath.Join(dir, "model.key"))
	for name, content := range map[string]string{"receipt.seed": secret(), "accounts.key": secret(), "model.key": "local", "ca.pem": ca, "routes.json": routes} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			return nil, err
		}
	}
	accounts := custody.EVMAccounts{File: filepath.Join(dir, "accounts.key"), ChainID: chainID}
	ports := make([]string, 3)
	for i := range ports {
		port, err := freePort()
		if err != nil {
			return nil, err
		}
		ports[i] = "127.0.0.1:" + port
	}
	cfg := desk.Config{GatewayURL: "http://" + ports[0], WorkerURL: "http://" + ports[1], ChainID: chainID, NodeURL: o.Nodes[0], Fork: o.Fork != "",
		Owner: o.Owner, Accounts: accounts, ModelRoute: route, ModelName: o.Model, Ready: max(o.Ready, 1), MaxOpen: o.MaxOpen}
	token, err := desk.NewToken(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("the test dollar: %w", err)
	}
	env := map[string]string{
		"HELM_GATEWAY_DATABASE_URL":                database,
		"HELM_CP_IDENTITY_JWKS_URL":                jwks,
		"HELM_CP_IDENTITY_OUTBOUND_CA_BUNDLE_FILE": filepath.Join(dir, "ca.pem"),
		"HELM_CP_IDENTITY_ISSUER":                  desk.IssuerURL,
		"HELM_CP_IDENTITY_AUDIENCE":                desk.Audience,
		"HELM_CP_IDENTITY_ACTOR":                   desk.Actor,
		"HELM_GATEWAY_WORKER_AUDIENCE":             desk.WorkerAudience,
		"HELM_GATEWAY_RECEIPT_SIGNING_KEY_FILE":    filepath.Join(dir, "receipt.seed"),
		"HELM_GATEWAY_RECEIPT_KEY_ID":              "agent-wallet-demo",
		"HELM_GATEWAY_APPROVAL_WINDOW":             "10m",
		"HELM_GATEWAY_MODEL_ROUTES_FILE":           filepath.Join(dir, "routes.json"),
		"HELM_GATEWAY_EVM_CHAIN_ID":                fmt.Sprint(chainID),
		"HELM_GATEWAY_EVM_RPC_URLS":                strings.Join(o.Nodes, ","),
		"HELM_GATEWAY_EVM_TOKENS":                  token.String(),
		"HELM_GATEWAY_EVM_MAX_FEE_GWEI":            "10000000", // 0.01 coins
		"HELM_GATEWAY_EVM_KEY_FILE":                accounts.File,
	}
	getenv := func(name string) string { return env[name] }
	if err := gatewayruntime.Run(ctx, []string{"migrate"}, getenv, o.Log); err != nil {
		return nil, fmt.Errorf("the gateway's database: %w", err)
	}
	failed := make(chan error, 1)
	go func() {
		failed <- gatewayruntime.Run(ctx, []string{"serve", "--dev-insecure-listen", ports[0], "--worker-listen", ports[1], "--health-listen", ports[2]}, getenv, o.Log)
	}()
	if err := waitReady(ctx, "http://"+ports[2]+"/readyz", failed); err != nil {
		return nil, err
	}
	d, err := desk.New(ctx, cfg, token, issuer)
	if err != nil {
		return nil, err
	}
	return &Stack{Desk: d, NodeURL: o.Nodes[0], Failed: failed}, nil
}

func secret() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// NewAccount makes a new test account.
func NewAccount() (*evm.Key, error) { return evm.ParseKey(secret()) }

// modelRoute prices the agent's model for the gateway. The gateway needs a route
// even when no model is used, because the worker listener comes with it.
func modelRoute(o Options, keyFile string) (route, file string) {
	model, base := o.Model, o.ModelURL
	if model == "" || base == "" {
		model, base = "none", "http://127.0.0.1:1/v1"
	} else {
		route = "agent-brain"
	}
	raw, err := json.Marshal(map[string]any{"version": 1,
		"providers": []any{map[string]any{"id": "brain", "kind": "openai-compatible", "base_url": base, "key_file": keyFile}},
		"routes": []any{map[string]any{"id": "agent-brain", "provider": "brain", "model": model, "apis": []string{"openai-chat"},
			"price":                     map[string]any{"unit": "usd_micros_per_million_tokens", "input": 200_000, "output": 800_000},
			"default_max_output_tokens": 600, "max_output_tokens": 600}}})
	if err != nil {
		panic("stack: a routes file that cannot be written: " + err.Error())
	}
	return route, string(raw)
}

// waitReady waits for the gateway.
func waitReady(ctx context.Context, address string, failed <-chan error) error {
	client := &http.Client{Timeout: time.Second}
	for range 300 {
		if resp, err := client.Get(address); err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return nil
			}
		}
		select {
		case err := <-failed:
			return fmt.Errorf("the gateway stopped: %w", err)
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
	return errors.New("the gateway was not ready in thirty seconds")
}

// serveTLS serves the issuer's public keys on loopback with a certificate made
// for this run: the gateway takes a key set over TLS only.
func serveTLS(ctx context.Context, h http.Handler) (address, ca string, err error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", "", err
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(30 * 24 * time.Hour),
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return "", "", err
	}
	l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}})
	if err != nil {
		return "", "", err
	}
	server := &http.Server{Handler: h, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = server.Serve(l) }()
	context.AfterFunc(ctx, func() { _ = server.Close() })
	return "https://" + l.Addr().String() + "/jwks.json", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), nil
}

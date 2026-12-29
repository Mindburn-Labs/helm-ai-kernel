// Command helm-gateway is the effect gateway (Zone C, HELM-751): the server
// of the gateway effect API, helm.gateway.v1.EffectGatewayService, its
// authority administration API, and the read-only ActivityTrailService on the
// same listener.
//
//	helm-gateway migrate   apply the gateway schema and River's to HELM_GATEWAY_DATABASE_URL
//	helm-gateway serve     serve the API on :8443 (TLS) and health on :8081
//	helm-gateway db scram-verifier
//	                       print a PostgreSQL SCRAM-SHA-256 verifier of a password
//	helm-gateway receipt-key
//	                       print the receipt public key as <key_id>=<hex>
//
// serve requires TLS (HELM_TLS_CERT_FILE, HELM_TLS_KEY_FILE, and for mutual
// TLS HELM_TLS_CLIENT_AUTH=require with HELM_TLS_CLIENT_CA_FILE) and the
// ADR-0005 token configuration (HELM_CP_IDENTITY_*, with the gateway's own
// audience, helm-gateway:<env>). --dev-insecure-listen serves plain HTTP on a
// loopback address instead, for local development only; it relaxes nothing
// else.
//
// Every decision serve records is signed (helm-tracker#276): serve refuses to
// start without HELM_GATEWAY_RECEIPT_SIGNING_KEY_FILE, a file holding a
// 32-byte Ed25519 seed (hex or base64), and the key id the receipts carry:
// HELM_GATEWAY_RECEIPT_KEY_ID verbatim, or HELM_GATEWAY_RECEIPT_KEY_ID_PREFIX
// with a fingerprint of the public key appended. The chart mounts the seed
// into the gateway Pod only (R8); `helm-gateway receipt-key` prints the
// public half a verifier trusts.
//
// With HELM_GATEWAY_TON_ACTON_BIN and HELM_GATEWAY_TON_ACTON_WORKSPACE (both
// absolute) the gateway performs the Acton operations that do not run over
// tenant files (version, doctor, env, doc, project new and init). Acton can
// execute tenant-written code, so every other operation also needs
// HELM_GATEWAY_TON_ACTON_ISOLATION_CMD, a JSON array that is the command prefix
// running Acton under another uid or in a container with no access to the
// gateway's credential files; without it they are not declared. The testnet
// operations additionally need HELM_GATEWAY_TON_TESTNET_RPC_URL and
// HELM_GATEWAY_TON_TESTNET_WALLETS_FILE (tenant, wallet_ref and an owner-only
// file per testnet secret, outside the workspace), and take
// HELM_GATEWAY_TON_TESTNET_MAX_SPEND as their per-action ceiling. These
// settings are operator-provided; the chart does not mount them yet. Every
// mainnet operation, and script.testnet, is refused at admission.
//
// HELM_GATEWAY_EVM_CHAIN_ID, _RPC_URLS, _TOKENS, _MAX_FEE_GWEI and _KEY_FILE, all
// or none, let agents pay from an owner's on-chain wallet contract
// (adapters/evmwallet) on a test network: the chain's number (97 is BNB Smart
// Chain Testnet), node URLs separated by commas, which all have to agree on an
// outcome, the dollar tokens that are counted, the highest fee one transaction may
// name, and an owner-only file with 32 bytes in hexadecimal from which each
// tenant's account is derived. That account needs a little of the chain's coin for
// fees and can hold nothing else of value: the money stays in the owner's contract.
// GET /v1/agent-wallet on the main listener tells an owner the account to name.
//
// Dispatch and Observe act on GitHub through the GitHub App whose files the
// chart mounts into the gateway Pod only (R8): HELM_GATEWAY_GITHUB_APP_ID_FILE
// and HELM_GATEWAY_GITHUB_APP_PRIVATE_KEY_FILE, both or neither, and optionally
// HELM_GATEWAY_GITHUB_API_URL. The installation is the one the workspace
// connected for the repository's owner. Without the App every GitHub dispatch is
// NOT_SENT (PROVIDER_CREDENTIAL_REJECTED).
//
// Owners connect accounts (docs/architecture/gateway-connections.md) when
// HELM_GATEWAY_CONNECT_FILE names the providers, HELM_GATEWAY_KEY_FILE the
// keystore that seals their tokens and --connect-listen the public listener
// providers return the browser to. The keystore must exist; the gateway does
// not start without it.
// HELM_GATEWAY_ACTIVITY_SOURCES_FILE optionally supplies operator-bound
// tenant/workspace/repository scopes for provider polling. An optional
// HELM_GATEWAY_ACTIVITY_WEBHOOK_SECRET_FILE mounts signed push ingress on the
// main listener; neither path accepts tenant identity from provider content.
//
// HELM_GATEWAY_OWNER_ASSERTION_REQUIRED=true (default off) makes the owner's
// passkey the only proof that satisfies the step-up of a helm.authority.*
// widening, requires a new tenant's genesis to register its passkey owner,
// refuses every human EnsurePrincipals is asked for on a tenant that exists
// (helm-tracker#334), and requires the passkey of the person who connects an
// account. Owner assertions that are present are verified either way. The setting
// is recorded in the database and holds for every gateway of it.
//
// HELM_GATEWAY_TENANT_LIFETIME_USD and HELM_GATEWAY_TENANT_MONTHLY_USD limit
// what one whole tenant spends, in whole dollars, whatever its organizations'
// own limits add up to.
//
// With HELM_GATEWAY_MODEL_ROUTES_FILE the gateway also serves the model
// gateway (package modelgw) under /v1/ on its main listener, for the Control
// Plane, and each provider's API key is read from the key file that routes file
// names. With --worker-listen it serves the same endpoints on a second
// listener for episode workers: server TLS without client certificates, the
// worker audience HELM_GATEWAY_WORKER_AUDIENCE (helm-gateway-worker:<env>) and
// tokens of up to HELM_GATEWAY_WORKER_MAX_TTL (at most one hour). A token minted
// for one listener is not valid on the other. The worker listener also serves
// the gateway's effect types as MCP tools at /mcp (package mcpserver), to the
// same episode tokens.
// --executor-listen serves /v1/ and /mcp for public executors only, using
// HELM_GATEWAY_EXECUTOR_AUDIENCE=helm-gateway-executor:<env> and a maximum
// HELM_GATEWAY_EXECUTOR_MAX_TTL of 15m. It never accepts internal worker tokens.
package runtime

// quantum_posture: the listener serves classical TLS 1.2+ (pkg/servetls),
// verifies classical RS256 tokens (pkg/auth/jwks) and signs decision receipts
// with classical Ed25519 (receiptkey.go); no hybrid or post-quantum claim.

import (
	"context"
	"crypto/tls"
	"database/sql"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	_ "github.com/lib/pq"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/auth/jwks"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/activitytrail"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters/github"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters/lift"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters/provision"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters/reassignment"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/admission"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/custody"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/jobs"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/mcpserver"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/modelgw"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/server"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/kernel/authority/authorityrows"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/pgdsn"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/servetls"
)

const (
	envDatabaseURL     = "HELM_GATEWAY_DATABASE_URL"
	envPermitTTL       = "HELM_GATEWAY_PERMIT_TTL"
	envApprovalWindow  = "HELM_GATEWAY_APPROVAL_WINDOW"
	envDispatchTimeout = "HELM_GATEWAY_DISPATCH_TIMEOUT"
	// The worker listener's token audience and lifetime (HELM-752 K7).
	envWorkerAudience   = "HELM_GATEWAY_WORKER_AUDIENCE"
	envWorkerMaxTTL     = "HELM_GATEWAY_WORKER_MAX_TTL"
	envExecutorAudience = "HELM_GATEWAY_EXECUTOR_AUDIENCE"
	envExecutorMaxTTL   = "HELM_GATEWAY_EXECUTOR_MAX_TTL"
	// Owner assertions (helm-tracker#334): on, only the approver's own
	// verified passkey assertion satisfies the step-up of an authority
	// widening, a new tenant's genesis registers its passkey owner,
	// EnsurePrincipals takes no human on a tenant that exists, and an account is
	// connected only with a person's passkey. It holds for every gateway of the
	// database. Off by default until the Control Plane migrates.
	envOwnerAssertionRequired = "HELM_GATEWAY_OWNER_ASSERTION_REQUIRED"
	envOwnerOrigins           = "HELM_GATEWAY_OWNER_ORIGINS"
	// What one tenant may spend, in whole dollars.
	envTenantLifetimeUSD = "HELM_GATEWAY_TENANT_LIFETIME_USD"
	envTenantMonthlyUSD  = "HELM_GATEWAY_TENANT_MONTHLY_USD"
)

// Configure installs gateway-owned adapters in this same server and lifecycle.
// It runs after identity/TLS validation and opening the gateway database, before
// admission and reconciliation start. It must not create another listener.
type Configure func(context.Context, *sql.DB, *admission.Config) error

// Run is the shared gateway command used by the OSS and HELM OS compositions.
func Run(ctx context.Context, args []string, getenv func(string) string, stderr io.Writer, extensions ...Configure) error {
	if len(args) == 0 {
		return errors.New("usage: helm-gateway migrate | serve [--listen :8443] [--worker-listen :8444] [--executor-listen :8445] [--connect-listen :8446] [--health-listen :8081] [--dev-insecure-listen 127.0.0.1:PORT] | db scram-verifier | receipt-key | activate-policy --expect-generation N | unconfirmed-passkeys | confirm-passkey --tenant T --credential ID | drop-passkey-requirement")
	}
	switch args[0] {
	case "migrate":
		db, err := openDatabase(getenv)
		if err != nil {
			return err
		}
		defer func() { _ = db.Close() }()
		if err := admission.Migrate(ctx, db); err != nil {
			return err
		}
		if err := activitytrail.Migrate(ctx, db); err != nil {
			return fmt.Errorf("activity trail migration: %w", err)
		}
		if err := jobs.Migrate(ctx, db); err != nil {
			return fmt.Errorf("river migration: %w", err)
		}
		timers, err := jobs.New(db, jobs.Config{})
		if err != nil {
			return err
		}
		stale, err := admission.EnqueueStalePermits(ctx, db, timers)
		if err != nil {
			return fmt.Errorf("end the permits of the previous policy: %w", err)
		}
		if stale > 0 {
			fmt.Fprintf(stderr, "%d admitted attempts were not sent before this upgrade: they end as CANCELLED with AUTHORITY_CHANGED and can be proposed again\n", stale)
		}
		fmt.Fprintf(stderr, "gateway schema at version %d\n", admission.HeadVersion())
		return nil
	case "activate-policy":
		fs := flag.NewFlagSet("activate-policy", flag.ContinueOnError)
		fs.SetOutput(stderr)
		expected := fs.Int64("expect-generation", 0, "required current policy generation")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if *expected < 1 || fs.NArg() != 0 {
			return errors.New("usage: helm-gateway activate-policy --expect-generation N")
		}
		rules, err := disclosureRulesFromEnv(getenv)
		if err != nil {
			return err
		}
		db, err := openDatabase(getenv)
		if err != nil {
			return err
		}
		defer func() { _ = db.Close() }()
		generation, err := admission.ActivatePolicy(ctx, db, *expected, rules)
		if err != nil {
			return fmt.Errorf("activate gateway policy: %w", err)
		}
		fmt.Fprintf(stderr, "activated gateway policy generation %d\n", generation)
		return nil
	case "unconfirmed-passkeys":
		return unconfirmedPasskeys(ctx, args[1:], getenv, os.Stdout, stderr)
	case "confirm-passkey":
		return confirmPasskey(ctx, args[1:], getenv, stderr)
	case "drop-passkey-requirement":
		return dropPasskeyRequirement(ctx, args[1:], getenv, stderr)
	case "serve":
		return serve(ctx, args[1:], getenv, stderr, extensions...)
	case "db":
		return runDB(args[1:], os.Stdin, os.Stdout, stderr)
	case "receipt-key":
		return runReceiptKey(args[1:], getenv, os.Stdout)
	}
	return fmt.Errorf("unknown command %q", args[0])
}

type serveConfig struct {
	listen, healthListen, devInsecureListen string
	// workerListen is the worker listener's address; empty serves none. With
	// --dev-insecure-listen it is plain HTTP on a loopback address, and
	// otherwise TLS without client certificates.
	workerListen   string
	executorListen string
	// connectListen is the address providers return an owner's browser to; it
	// is set exactly when the gateway connects accounts.
	connectListen string
}

func parseServeFlags(args []string, stderr io.Writer) (serveConfig, error) {
	var c serveConfig
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&c.listen, "listen", ":8443", "API listener (TLS)")
	fs.StringVar(&c.healthListen, "health-listen", ":8081", "health listener (/healthz, /readyz)")
	fs.StringVar(&c.devInsecureListen, "dev-insecure-listen", "", "serve the API over plain HTTP on this loopback address instead of TLS (development only)")
	fs.StringVar(&c.workerListen, "worker-listen", "", "worker listener for episode workers (TLS without client certificates; plain HTTP on a loopback address with --dev-insecure-listen)")
	fs.StringVar(&c.executorListen, "executor-listen", "", "public executor listener (executor episode tokens only; TLS, or loopback HTTP with --dev-insecure-listen)")
	fs.StringVar(&c.connectListen, "connect-listen", "", "public listener for /connect/callback (TLS without client certificates; loopback HTTP with --dev-insecure-listen)")
	if err := fs.Parse(args); err != nil {
		return c, err
	}
	if fs.NArg() != 0 {
		return c, fmt.Errorf("unexpected arguments %v", fs.Args())
	}
	if c.devInsecureListen != "" {
		if err := requireLoopback("--dev-insecure-listen", c.devInsecureListen); err != nil {
			return c, err
		}
		if c.workerListen != "" {
			if err := requireLoopback("--worker-listen (plain HTTP with --dev-insecure-listen)", c.workerListen); err != nil {
				return c, err
			}
		}
		if c.executorListen != "" {
			if err := requireLoopback("--executor-listen (plain HTTP with --dev-insecure-listen)", c.executorListen); err != nil {
				return c, err
			}
		}
		if c.connectListen != "" {
			if err := requireLoopback("--connect-listen (plain HTTP with --dev-insecure-listen)", c.connectListen); err != nil {
				return c, err
			}
		}
	}
	return c, nil
}

// requireLoopback accepts only a literal loopback IP: a name could resolve
// anywhere.
func requireLoopback(flagName, address string) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return fmt.Errorf("%s %q: %w", flagName, address, err)
	}
	if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("%s %q must be a loopback IP such as 127.0.0.1:8443; plain HTTP never listens beyond this host", flagName, address)
	}
	return nil
}

func serve(ctx context.Context, args []string, getenv func(string) string, stderr io.Writer, extensions ...Configure) error {
	cfg, err := parseServeFlags(args, stderr)
	if err != nil {
		return err
	}
	identity, err := jwks.ControlPlaneIdentityFromEnv(getenv)
	if err != nil {
		return err
	}
	if identity == nil {
		return fmt.Errorf("%s, %s, %s and %s are required: the gateway takes identity only from tokens",
			jwks.EnvCPIdentityJWKSURL, jwks.EnvCPIdentityIssuer, jwks.EnvCPIdentityAudience, jwks.EnvCPIdentityActor)
	}
	var tlsConfig *tls.Config
	if cfg.devInsecureListen == "" {
		if tlsConfig, err = servetls.ConfigFromEnv(getenv); err != nil {
			return err
		}
		if tlsConfig == nil {
			return fmt.Errorf("%s and %s are required; use --dev-insecure-listen on a loopback address for local development",
				servetls.EnvCertFile, servetls.EnvKeyFile)
		}
	}
	admissionConfig, err := admissionConfigFromEnv(getenv)
	if err != nil {
		return err
	}
	models, err := modelsFromEnv(getenv, cfg, identity)
	if err != nil {
		return err
	}
	tenantLimits, err := tenantLimitsFromEnv(getenv)
	if err != nil {
		return err
	}
	pools, err := openDatabases(getenv)
	if err != nil {
		return err
	}
	defer pools.close()
	db := pools.acts
	admissionConfig.Fences = pools.fences
	connections := custody.NewConnections(db, pools.accounts)
	if err := effectsFromEnv(getenv, &admissionConfig, connections); err != nil {
		return err
	}
	// The activity trail reads GitHub alone. An extension below may wrap the
	// credentials, so its source is taken here.
	router, _ := admissionConfig.Credentials.(custody.Router)
	githubTokens := router["github"]
	if connections.Offering() != (cfg.connectListen != "") {
		return fmt.Errorf("set --connect-listen together with %s: providers return the owner's browser to it", custody.EnvConnectFile)
	}
	// Every decision is recorded with a signed receipt: no key, no gateway.
	if admissionConfig.ReceiptSigner, err = receiptSignerFromEnv(getenv); err != nil {
		return err
	}
	// The gateway's own authority effects (helm.authority.provision.v1 and
	// narrow.v1) act on its own database, so their adapter needs no credential.
	provisioner, err := provision.New(db)
	if err != nil {
		return err
	}
	lifter, err := lift.New(provisioner.Store())
	if err != nil {
		return err
	}
	admissionConfig.Adapters = append(admissionConfig.Adapters, provisioner, lifter)
	reassignmentAdapter, err := reassignment.New(db)
	if err != nil {
		return err
	}
	admissionConfig.Adapters = append(admissionConfig.Adapters, reassignmentAdapter)
	// Public pages, when an operator configures the bucket the page edge reads.
	if err := pagesFromEnv(getenv, db, &admissionConfig); err != nil {
		return err
	}
	// The on-chain agent wallet, when an operator configures a test network.
	agentWallet, err := evmWalletFromEnv(getenv, db, &admissionConfig)
	if err != nil {
		return err
	}
	// The sandbox effects, when an operator configures a provider (P17).
	if err := sandboxFromEnv(getenv, &admissionConfig); err != nil {
		return err
	}
	for _, configure := range extensions {
		if configure != nil {
			if err := configure(ctx, db, &admissionConfig); err != nil {
				return fmt.Errorf("gateway composition: %w", err)
			}
		}
	}
	activity, err := newActivityRuntime(db, getenv, githubTokens)
	if err != nil {
		return err
	}
	models.install(&admissionConfig)
	// River works the expiry and reconciliation jobs in this process, from
	// the same database: one deployable, and a leader-elected client, so
	// replicas share the queue (TA §6.1).
	runner, err := jobs.New(db, jobs.Config{})
	if err != nil {
		return err
	}
	admissionConfig.Jobs = runner
	svc, err := admission.New(db, admissionConfig)
	if err != nil {
		return err
	}
	connections.ActThrough(svc.Act)
	// The setting holds for every gateway of this database from here on. Where
	// the database does not answer yet, or is not migrated, /readyz tries again;
	// until that succeeds this gateway proposes, approves, sends and connects
	// nothing. Stops work.
	if err := requireOwnerPasskeys(ctx, svc); errors.Is(err, admission.ErrRuntimeRoleTooWide) {
		return fmt.Errorf("%s: %w", envOwnerAssertionRequired, err)
	} else if err != nil {
		slog.Warn("the gateways of this database are not told yet to require owners' passkeys; /readyz tries again", "error", err)
	}
	runner.Bind(svc)
	go runner.Run(ctx, 5*time.Second)
	defer func() {
		stopping, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		_ = runner.Stop(stopping)
	}()
	// Every adapter is configured by now, the compositions' included: the
	// catalog lists what this process performs.
	catalog, err := server.BuildCatalog(admissionConfig.Adapters)
	if err != nil {
		return fmt.Errorf("effect-type catalog: %w", err)
	}
	api := &server.Server{
		Admission: svc,
		Auth:      &server.Authenticator{Validator: identity.Validator(false), Actor: identity.Actor, RequireCNF: identity.RequireCNF},
	}
	admin := &server.AdminServer{Rows: provisioner.Store(), Auth: api.Auth, Admission: svc, Catalog: catalog,
		OwnerAssertionRequired: admissionConfig.OwnerAssertionRequired, OwnerOrigins: admissionConfig.OwnerOrigins,
		TenantLimits: tenantLimits, Connections: connections}
	mux := http.NewServeMux()
	mux.Handle(api.Handler())
	mux.Handle(admin.Handler())
	mux.Handle((&server.ActivityServer{Trail: activity.trail, Auth: api.Auth}).Handler())
	if activity.webhook != nil {
		mux.Handle("POST /internal/github/activity", activity.webhook)
	}
	mux.Handle(admin.TeamCounterHandler())
	if agentWallet != nil {
		mux.Handle(admin.AgentWalletHandler(*agentWallet))
	}
	// The public half of the receipt key, where the Kernel publishes its own.
	keyringPattern, keyring, err := receiptKeyringHandler(admissionConfig.ReceiptSigner)
	if err != nil {
		return err
	}
	mux.Handle(keyringPattern, keyring)
	plain := cfg.devInsecureListen != ""

	// The model gateway: on the main listener for the Control Plane's calls,
	// and on the worker listener for episode workers. One gateway, two
	// authentications: a token is valid on the listener its audience names.
	// The worker listener also serves the effect types as MCP tools (package
	// mcpserver) at /mcp, to the same episode tokens, so a worker has one
	// network exit for its model calls and its effects.
	var workerServer, executorServer *http.Server
	if models != nil {
		gateway := &modelgw.Gateway{Config: models.config, Ledger: svc, Keys: models.keys}
		mux.Handle("/v1/", server.WithTLSState(gateway.Handler(modelgw.Listener{Name: "main", Auth: api.Auth})))
		for _, profile := range []struct {
			name      string
			validator *jwks.JWKSValidator
			target    **http.Server
		}{{"worker", models.worker, &workerServer}, {"executor", models.executor, &executorServer}} {
			if profile.validator == nil {
				continue
			}
			workerAuth := &server.Authenticator{Validator: profile.validator, Actor: identity.Actor, RequireEpisode: true}
			tools, err := mcpserver.NewGateway(svc, admissionConfig.Adapters)
			if err != nil {
				return fmt.Errorf("MCP tools: %w", err)
			}
			workerMux := http.NewServeMux()
			workerMux.Handle("/v1/", gateway.Handler(modelgw.Listener{Name: profile.name, Auth: workerAuth, Worker: true}))
			workerMux.Handle("/mcp", &mcpserver.Handler{Authenticate: mcpAuthenticate(workerAuth), Backend: tools})
			*profile.target = newAPIServer(workerMux, workerTLS(tlsConfig), plain)
		}
	}

	apiServer := newAPIServer(mux, tlsConfig, plain)
	address := cfg.listen
	if plain {
		address = cfg.devInsecureListen
		slog.Warn("serving the gateway API over plain HTTP on loopback; never use this outside development", "address", address)
	}
	healthServer := &http.Server{Addr: cfg.healthListen, Handler: healthHandler(db, svc), ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: 60 * time.Second}

	listener, err := net.Listen("tcp", address)
	if err != nil {
		return err
	}
	defer listener.Close()
	var connectServer *http.Server
	if connections.Offering() {
		connectServer = newAPIServer(server.ConnectHandler(connections), workerTLS(tlsConfig), plain)
	}
	extras := []struct {
		server   *http.Server
		address  string
		listener net.Listener
	}{{server: workerServer, address: cfg.workerListen}, {server: executorServer, address: cfg.executorListen},
		{server: connectServer, address: cfg.connectListen}}
	// Bind every extra listener before serving any request. Partial startup
	// must not leave an API or health listener behind on an error.
	for i := range extras {
		if extras[i].server == nil {
			continue
		}
		if extras[i].listener, err = net.Listen("tcp", extras[i].address); err != nil {
			return err
		}
		defer extras[i].listener.Close()
	}
	if len(activity.sources) > 0 {
		pollContext, stopPolling := context.WithCancel(ctx)
		defer stopPolling()
		go activity.poll(pollContext)
	}
	defer apiServer.Close()
	defer healthServer.Close()
	errs := make(chan error, 5)
	go func() {
		if tlsConfig != nil {
			errs <- apiServer.ServeTLS(listener, "", "")
		} else {
			errs <- apiServer.Serve(listener)
		}
	}()
	go func() { errs <- healthServer.ListenAndServe() }()
	for _, extra := range extras {
		if extra.server == nil {
			continue
		}
		defer extra.server.Close()
		go func() {
			if tlsConfig != nil {
				errs <- extra.server.ServeTLS(extra.listener, "", "")
			} else {
				errs <- extra.server.Serve(extra.listener)
			}
		}()
	}
	slog.Info("helm-gateway serving", "api", listener.Addr().String(), "worker", cfg.workerListen, "executor", cfg.executorListen, "connect", cfg.connectListen, "health", cfg.healthListen, "tls", tlsConfig != nil)

	select {
	case <-ctx.Done():
	case err := <-errs:
		if !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	stopped := []error{apiServer.Shutdown(shutdown), healthServer.Shutdown(shutdown)}
	for _, extra := range extras {
		if extra.server != nil {
			stopped = append(stopped, extra.server.Shutdown(shutdown))
		}
	}
	return errors.Join(stopped...)
}

// newAPIServer serves handler over HTTP/1.1 and HTTP/2 (h2c without TLS, which
// gRPC needs in development).
func newAPIServer(handler http.Handler, tlsConfig *tls.Config, plain bool) *http.Server {
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	protocols.SetHTTP2(true)
	if plain {
		protocols.SetUnencryptedHTTP2(true)
	}
	return &http.Server{Handler: handler, TLSConfig: tlsConfig, Protocols: protocols, ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout: 30 * time.Second, WriteTimeout: 60 * time.Second, IdleTimeout: 120 * time.Second}
}

// mcpAuthenticate is the MCP endpoint's token check: the worker listener's own,
// for a token that proposes or reads. The endpoint takes its identity from
// nothing else.
func mcpAuthenticate(auth *server.Authenticator) mcpserver.Authenticate {
	return func(ctx context.Context, header http.Header) (mcpserver.Caller, error) {
		id, err := auth.Authenticate(ctx, header, server.ScopePropose, server.ScopeRead)
		if err != nil {
			return mcpserver.Caller{}, err
		}
		return mcpserver.Caller{Caller: id.Caller, Scope: id.Scope}, nil
	}
}

// workerTLS is the worker listener's TLS configuration: the same serving
// certificate, and no client certificate. Unmodified agent frameworks cannot
// present one, so the worker listener authenticates by token alone and the
// chart's NetworkPolicy admits only the workers' namespace.
func workerTLS(main *tls.Config) *tls.Config {
	if main == nil {
		return nil
	}
	c := main.Clone()
	c.ClientAuth, c.ClientCAs = tls.NoClientCert, nil
	return c
}

// models is the model gateway's startup configuration: the routes, the custody
// of the provider keys and, with --worker-listen, the worker token validator.
type models struct {
	config   *modelgw.Config
	keys     *custody.ProviderKeys
	worker   *jwks.JWKSValidator
	executor *jwks.JWKSValidator
}

// install declares model.inference to admission, so the effect type is in the
// gateway's catalog and a call left UNKNOWN is reconciled. A gateway with no
// model routes declares nothing.
func (m *models) install(c *admission.Config) {
	if m != nil {
		c.Adapters = append(c.Adapters, modelgw.NewAdapter())
	}
}

// modelsFromEnv reads the routes file and the worker profile. It returns nil
// when no routes file is set, and refuses a configuration that would serve the
// worker listener with nothing to serve or a token audience it cannot check.
func modelsFromEnv(getenv func(string) string, cfg serveConfig, identity *jwks.ControlPlaneIdentity) (*models, error) {
	path := strings.TrimSpace(getenv(modelgw.EnvRoutesFile))
	audience := strings.TrimSpace(getenv(envWorkerAudience))
	executorAudience := strings.TrimSpace(getenv(envExecutorAudience))
	for _, profile := range []struct{ listen, audience, ttl, flag, env string }{
		{cfg.workerListen, audience, getenv(envWorkerMaxTTL), "--worker-listen", envWorkerAudience},
		{cfg.executorListen, executorAudience, getenv(envExecutorMaxTTL), "--executor-listen", envExecutorAudience},
	} {
		if path == "" && profile.audience != "" && profile.listen == "" {
			return nil, fmt.Errorf("%s is set without %s", profile.env, modelgw.EnvRoutesFile)
		}
		if profile.listen == "" && (profile.audience != "" || profile.ttl != "") {
			return nil, fmt.Errorf("%s profile is set without %s", profile.env, profile.flag)
		}
		if profile.listen != "" {
			if path == "" {
				return nil, fmt.Errorf("%s needs %s", profile.flag, modelgw.EnvRoutesFile)
			}
			if profile.audience == "" {
				return nil, fmt.Errorf("%s is required with %s", profile.env, profile.flag)
			}
			if identity == nil {
				return nil, errors.New("episode listeners require Control Plane identity")
			}
		}
	}
	if path == "" {
		return nil, nil
	}
	if executorAudience != "" && executorAudience == audience {
		return nil, errors.New("executor and worker audiences must differ")
	}
	config, err := modelgw.LoadConfig(path)
	if err != nil {
		return nil, err
	}
	keys, err := custody.NewProviderKeys(config.KeyFiles())
	if err != nil {
		return nil, err
	}
	m := &models{config: config, keys: keys}
	for _, profile := range []struct {
		listen, audience, ttlEnv string
		ceiling                  time.Duration
		validator                func(string, time.Duration) (*jwks.JWKSValidator, error)
		target                   **jwks.JWKSValidator
	}{
		{cfg.workerListen, audience, envWorkerMaxTTL, jwks.WorkerTokenMaxTTLCeiling, identity.WorkerValidator, &m.worker},
		{cfg.executorListen, executorAudience, envExecutorMaxTTL, jwks.ExecutorTokenMaxTTLCeiling, identity.ExecutorValidator, &m.executor},
	} {
		if profile.listen == "" {
			continue
		}
		ttl := profile.ceiling
		if raw := strings.TrimSpace(getenv(profile.ttlEnv)); raw != "" {
			if ttl, err = time.ParseDuration(raw); err != nil {
				return nil, fmt.Errorf("%s must be a duration: %w", profile.ttlEnv, err)
			}
		}
		if *profile.target, err = profile.validator(profile.audience, ttl); err != nil {
			return nil, err
		}
	}
	return m, nil
}

func requireOwnerPasskeys(ctx context.Context, svc *admission.Service) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	return svc.RequireOwnerPasskeys(ctx)
}

// healthHandler serves /healthz (the process is up) and /readyz (the
// database answers and its gateway schema is at this binary's head).
func healthHandler(db *sql.DB, svc *admission.Service) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "ok\n")
	})
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
		defer cancel()
		version, err := admission.SchemaVersion(ctx, db)
		var required error
		if err == nil && version == admission.HeadVersion() {
			required = svc.RequireOwnerPasskeys(ctx)
		}
		switch {
		case err != nil:
			http.Error(w, "database unreachable", http.StatusServiceUnavailable)
		case version != admission.HeadVersion():
			http.Error(w, fmt.Sprintf("gateway schema at version %d, want %d: run helm-gateway migrate", version, admission.HeadVersion()), http.StatusServiceUnavailable)
		case errors.Is(required, admission.ErrRuntimeRoleTooWide):
			http.Error(w, required.Error(), http.StatusServiceUnavailable)
		case required != nil:
			http.Error(w, "the database does not record yet that owners' passkeys are required", http.StatusServiceUnavailable)
		case svc.CheckPolicy(ctx) != nil:
			http.Error(w, "gateway policy differs from the active one: its generation, its rules, or "+envOwnerAssertionRequired, http.StatusServiceUnavailable)
		case jobs.Ready(ctx, db) != nil:
			http.Error(w, "the job tables are not current: run helm-gateway migrate", http.StatusServiceUnavailable)
		case activitytrail.Ready(ctx, db) != nil:
			http.Error(w, "the activity trail tables are not current: run helm-gateway migrate", http.StatusServiceUnavailable)
		default:
			_, _ = io.WriteString(w, "ready\n")
		}
	})
	return mux
}

// databases are the gateway's pools on its one database, apart so that one kind
// of work cannot take the connections of another.
type databases struct {
	// acts serves everything but what the other two are for.
	acts *sql.DB
	// fences is kept for stops and recovery fences.
	fences *sql.DB
	// accounts renews and ends the grants of connected accounts, which waits
	// for a provider with a connection in hand.
	accounts *sql.DB
}

func (d databases) close() {
	for _, db := range []*sql.DB{d.acts, d.fences, d.accounts} {
		if db != nil {
			_ = db.Close()
		}
	}
}

// openDatabases opens the pools. Two gateways side by side, as in a rolling
// update, stay under the 100 connections that PostgreSQL allows by default.
func openDatabases(getenv func(string) string) (databases, error) {
	var d databases
	for _, pool := range []struct {
		db   **sql.DB
		open int
	}{{&d.acts, 36}, {&d.fences, 6}, {&d.accounts, 2}} {
		db, err := openDatabase(getenv)
		if err != nil {
			d.close()
			return databases{}, err
		}
		db.SetMaxOpenConns(pool.open)
		*pool.db = db
	}
	return d, nil
}

func openDatabase(getenv func(string) string) (*sql.DB, error) {
	dsn := strings.TrimSpace(getenv(envDatabaseURL))
	if dsn == "" {
		return nil, fmt.Errorf("%s is required", envDatabaseURL)
	}
	utcDSN, err := pgdsn.WithUTCTimeZone(dsn)
	if err != nil {
		return nil, err
	}
	return sql.Open("postgres", utcDSN)
}

func admissionConfigFromEnv(getenv func(string) string) (admission.Config, error) {
	var c admission.Config
	for name, target := range map[string]*time.Duration{envPermitTTL: &c.PermitTTL, envApprovalWindow: &c.ApprovalWindow,
		envDispatchTimeout: &c.DispatchTimeout} {
		raw := strings.TrimSpace(getenv(name))
		if raw == "" {
			continue
		}
		d, err := time.ParseDuration(raw)
		if err != nil || d <= 0 {
			return c, fmt.Errorf("%s must be a positive duration", name)
		}
		*target = d
	}
	required, err := ownerAssertionRequiredFromEnv(getenv)
	if err != nil {
		return c, err
	}
	c.OwnerAssertionRequired = required
	c.ProjectionDirectory = getenv("HELM_GATEWAY_PROJECTION_DIRECTORY")
	if raw := strings.TrimSpace(getenv(envPolicyGeneration)); raw != "" {
		c.PolicyGeneration, err = strconv.ParseInt(raw, 10, 64)
		if err != nil || c.PolicyGeneration < 1 {
			return c, fmt.Errorf("%s must be a positive integer", envPolicyGeneration)
		}
	}
	c.DisclosureRules, err = disclosureRulesFromEnv(getenv)
	if err != nil {
		return c, err
	}
	if raw := strings.TrimSpace(getenv(envOwnerOrigins)); raw != "" {
		for _, origin := range strings.Split(raw, ",") {
			c.OwnerOrigins = append(c.OwnerOrigins, strings.TrimSpace(origin))
		}
		if err := admission.CheckOwnerOrigins(c.OwnerOrigins); err != nil {
			return c, fmt.Errorf("%s: %w", envOwnerOrigins, err)
		}
	}
	return c, nil
}

// tenantLimitsFromEnv reads what one tenant may spend: over its lifetime, in a
// month, both, or no limit.
func tenantLimitsFromEnv(getenv func(string) string) ([]authorityrows.LimitSpec, error) {
	var limits []authorityrows.LimitSpec
	for _, setting := range []struct{ name, window string }{{envTenantLifetimeUSD, "none"}, {envTenantMonthlyUSD, "month"}} {
		raw := strings.TrimSpace(getenv(setting.name))
		if raw == "" {
			continue
		}
		dollars, err := strconv.ParseUint(raw, 10, 32)
		if err != nil {
			return nil, fmt.Errorf("%s must be a whole number of dollars, not %q", setting.name, raw)
		}
		limits = append(limits, authorityrows.LimitSpec{Unit: admission.UnitUSDMicros, Measure: "sum", Window: setting.window, Span: 1, Value: int64(dollars) * 1_000_000})
	}
	return limits, nil
}

// ownerAssertionRequiredFromEnv reads HELM_GATEWAY_OWNER_ASSERTION_REQUIRED
// (helm-tracker#334): "true" or "1" turns it on, unset, "false" or "0" leaves
// it off, and anything else refuses to start rather than guess.
func ownerAssertionRequiredFromEnv(getenv func(string) string) (bool, error) {
	switch raw := strings.TrimSpace(getenv(envOwnerAssertionRequired)); raw {
	case "", "false", "0":
		return false, nil
	case "true", "1":
		return true, nil
	default:
		return false, fmt.Errorf("%s must be true, 1, false or 0, not %q", envOwnerAssertionRequired, raw)
	}
}

// effectsFromEnv wires the GitHub and TON adapters and the custody of every
// credential: the GitHub App through the installations workspaces connected, the
// TON wallets, and the accounts the connect file offers.
func effectsFromEnv(getenv func(string) string, c *admission.Config, connections *custody.Connections) error {
	apiURL, err := custody.GitHubAPIURL(getenv)
	if err != nil {
		return err
	}
	opts := []github.Option{github.WithBaseURL(apiURL)}
	var githubTransport http.RoundTripper
	const mode = "HELM_GATEWAY_GITHUB_WINDOWED_PUBLISHER"
	switch raw := strings.TrimSpace(getenv(mode)); raw {
	case "", "false", "0":
	case "true", "1":
		base, ok := http.DefaultTransport.(*http.Transport)
		if !ok {
			return fmt.Errorf("%s requires a configurable HTTP transport", mode)
		}
		// HTTP/1.1 does not send idle HTTP/2 control frames. Both token
		// issuance and API calls use this pool and its configured proxy.
		transport := github.WindowedTransport(base)
		githubTransport = transport
		opts = append(opts, github.WithWindowedPublisher(transport, slog.New(slog.NewJSONHandler(os.Stderr, nil))))
		c.BoundGitHubPublishReadback = true
	default:
		return fmt.Errorf("%s must be true, 1, false or 0, not %q", mode, raw)
	}
	c.Adapters = []adapters.Adapter{github.New(opts...)}
	app, err := custody.GitHubAppFromEnvWithTransport(getenv, connections.GitHubInstallation, githubTransport)
	if err != nil {
		return err
	}
	if app == nil {
		slog.Warn("no GitHub App is configured; every GitHub dispatch is NOT_SENT", "set", custody.EnvGitHubAppIDFile)
	}
	ton, wallets, err := tonActonFromEnv(getenv)
	if err != nil {
		return err
	}
	if ton != nil {
		c.Adapters = append(c.Adapters, ton)
	}
	router := custody.Router{}
	if app != nil {
		router["github"] = app
	}
	if wallets != nil {
		router["ton"] = wallets
	}
	if err := connections.OfferFromEnv(getenv, app); err != nil {
		return err
	}
	connections.Routes(router)
	if len(router) > 0 {
		c.Credentials = router
	}
	return nil
}

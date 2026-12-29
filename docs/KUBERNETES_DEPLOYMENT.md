---
title: Kubernetes Deployment
last_reviewed: 2026-09-26
---

<!-- quantum_posture: this page describes classical TLS, keyless cosign image signing and SCRAM-SHA-256 database passwords; it adds no post-quantum cryptographic control. -->

# Kubernetes Deployment

This page documents the repository-owned HELM AI Kernel chart for self-hosted
evaluation and staging smoke tests. It is not a managed-service runbook and it
does not publish tenant, control-plane, signing, or operator-secret procedures.

## Audience

Kubernetes operators who need to render the chart, understand the Kernel
runtime boundary, and run a staging smoke path for health, receipts, and
evidence persistence.

## Outcome

After this page you should be able to lint the chart, render manifests, install
a staging release with local test material, and verify that health and receipt
persistence behave as expected.

## Source Truth

The chart source is `deploy/helm-chart`. Runtime container wiring is in
`deploy/helm-chart/templates/deployment.yaml`; values are in
`deploy/helm-chart/values.yaml`.

## Validate The Chart

```bash
make helm-chart-smoke
helm lint deploy/helm-chart
helm template helm-ai-kernel deploy/helm-chart
```

Expected output: lint succeeds, `helm template` emits Deployment, Service,
ConfigMap, Secret, PVC, and optional ServiceMonitor manifests, and
`make helm-chart-smoke` completes without rendering a protected chart that lacks
required local test material.

## Policy Authority Boundary

Kubernetes objects do not become HELM execution authority. The chart deploys the
runtime and configures a `policy.source` backend. The runtime reconciler owns
policy truth: it reads the active head, loads the canonical bundle, verifies the
expected hash and signature/provenance, compiles a snapshot, validates it, then
atomically swaps the per-scope `EffectivePolicySnapshot`.

## Staging Install Skeleton

Use existing Kubernetes Secrets for any sensitive values. Do not put real keys
in shell history or public issues.

```bash
kubectl create secret generic helm-auth \
  --from-literal=HELM_ADMIN_API_KEY='<local-test-admin-key>' \
  --from-literal=HELM_SERVICE_API_KEY='<local-test-service-key>'

helm upgrade --install helm-ai-kernel deploy/helm-chart \
  --set helm.auth.existingSecret=helm-auth \
  --set persistence.enabled=true
```

## Values That Control Runtime Behavior

| Value | Default | Source-backed behavior |
| --- | --- | --- |
| `image.repository` | `ghcr.io/mindburn-labs/helm-ai-kernel` | Container image used by the Deployment. |
| `image.tag` | chart `appVersion` | The source target is `v0.16.0` from `Chart.yaml`. It is not a published image until the tag-driven release workflow publishes and verifies it; use only a source-owned image tag (or local override) you can verify. |
| `helm.bindAddr` | `0.0.0.0` | Required because the pod must bind beyond loopback. |
| `service.port` | `8080` | Runtime HTTP port passed to `helm-ai-kernel serve --port`. |
| `service.healthPort` | `8081` | Health probe port via `HELM_HEALTH_PORT`. |
| `helm.dataDir` | `/data` | Mounted from the chart PVC or `emptyDir`. |
| `helm.proxy.enabled` | `true` | Sets `HELM_ENABLE_OPENAI_PROXY=1` and `HELM_UPSTREAM_URL`. |
| `helm.storage.type` | `sqlite` | Uses local SQLite unless another supported store is configured. |
| `persistence.enabled` | `true` | Creates or reuses a PVC for receipts, state, and artifacts. A chart-created PVC is annotated `helm.sh/resource-policy: keep` and survives `helm uninstall`. |
| `ingress.enabled` | `false` | Optional ingress; provide TLS and ingress class explicitly. |
| `helm.tls.existingSecret` | empty | `kubernetes.io/tls` Secret whose `tls.crt` and `tls.key` serve the API listener over HTTPS (`HELM_TLS_CERT_FILE`, `HELM_TLS_KEY_FILE`). Empty keeps plain HTTP. |
| `helm.tls.clientAuth` | empty | `require` or `verify-if-given` client certificates against the Secret's `ca.crt` (`HELM_TLS_CLIENT_AUTH`, `HELM_TLS_CLIENT_CA_FILE`). Needs `helm.tls.existingSecret`. |
| `helm.auth.organizationRuntimeAPIKeySecretKey` | `HELM_ORGANIZATION_RUNTIME_API_KEY` | Key read from `helm.auth.existingSecret` into `HELM_ORGANIZATION_RUNTIME_API_KEY`. Wired only together with `helm.auth.controlPlaneActivationPublicKey`. Empty stops reading it. |
| `helm.auth.controlPlaneActivationPublicKey` | `""` | The Control Plane activation public key (`HELM_CONTROL_PLANE_ACTIVATION_PUBLIC_KEY`), 64 lowercase hex characters. The Kernel needs it together with the organization-runtime key, so the chart refuses to render one without the other. |

## Native TLS For In-Cluster Callers

The Control Plane reaches the Kernel over HTTPS inside the cluster without an
Ingress. Issue a certificate for the Kernel Service name, for example with a
cert-manager `Certificate` whose `secretName` is `helm-kernel-tls`, then:

```bash
helm upgrade --install helm-ai-kernel deploy/helm-chart \
  --set helm.auth.existingSecret=helm-auth \
  --set helm.tls.existingSecret=helm-kernel-tls
```

The Secret is mounted whole at `/var/run/secrets/helm-tls`, so a rotated
certificate reaches the running Kernel without a restart. The liveness and
readiness probes use the plain-HTTP health port and do not change. The chart
refuses TLS together with the config-reloader sidecar, which wakes the API
listener over plain HTTP. An Ingress in front of a TLS listener needs its
controller's HTTPS-backend setting.

Add `--set helm.tls.clientAuth=require` to demand a client certificate signed
by the Secret's `ca.crt`. Put `HELM_ORGANIZATION_RUNTIME_API_KEY` in the
`helm-auth` Secret to open the organization-runtime route to the Control
Plane. The Control Plane pins the receipt signer from
`GET /api/v1/receipt-keyring`; see [HTTP API](reference/http-api.md#receipt-keyring).

## Effect gateway (helm-gateway)

The release image carries `/usr/local/bin/helm-gateway` next to
`helm-ai-kernel`, so both run from one tag under one cosign identity.
`gateway.enabled=true` deploys `helm-gateway serve` from that image; it is off
by default and the default render does not change. The value table is in the
[chart README](../deploy/helm-chart/README.md#effect-gateway-gateway).

What renders:

- a Deployment running `helm-gateway serve`, with its own ServiceAccount and
  no Kubernetes API token, the kernel's Pod and container security contexts,
  and probes on the health port (`/healthz`; `/readyz` answers only when the
  database schema is at the binary's head version);
- a Service on 8443 (TLS, or mutual TLS with `gateway.tls.clientAuth`);
- a NetworkPolicy, described below;
- a pre-install/pre-upgrade hook Job that migrates the database before the new
  Pods start.

Required values fail the render with a message naming them:
`gateway.tls.existingSecret` (or `gateway.tls.devInsecureLoopback=true`
outside production), the four `gateway.controlPlaneIdentity.*` values,
`gateway.database.existingSecret`, the receipt signing key
(`gateway.receipts.existingSecret` or `gateway.receipts.autoSeed=true`), and,
with the NetworkPolicy on, a Control Plane selector and
`gateway.networkPolicy.database.to`.

### Receipt signing key

The gateway signs a receipt for every decision it records and does not start
without its key: a 32-byte Ed25519 seed, hex or standard base64, mounted at
`/var/run/secrets/helm-gateway-receipts/seed` in the gateway Pod and no other
(R8). Choose one source:

- `gateway.receipts.existingSecret` (key `gateway.receipts.existingSecretKey`,
  default `seed`): a Secret you create and back up, for example with
  `head -c 32 /dev/urandom | base64`;
- `gateway.receipts.autoSeed=true`: the chart creates
  `<release>-helm-ai-kernel-gateway-receipts` with a random 32-byte seed,
  stored base64-encoded, on the first install. It reads the Secret back with
  `lookup` on every upgrade and keeps it on uninstall
  (`helm.sh/resource-policy: keep`). It needs a real Helm install
  or upgrade (Flux's helm-controller is one); a pipeline that renders with
  `helm template` mints a new key on every render, so use `existingSecret`
  there.

The release chart's `autoSeed` is false; the development chart published from
`main` to charts-dev sets it true, so a development install that names no key
keeps starting.

`gateway.receipts.keyId` sets the `key_id` receipts carry, verbatim. By default
the chart sets the prefix `helm-gateway:<namespace>:<gateway name>`, and the
gateway appends the first 16 hex characters of SHA-256 of the public key, so a
new seed gets a new key id. Record the public key
once, out of band, with `helm-gateway receipt-key` in the gateway Pod: it
prints `<key_id>=<public key hex>`, the form `receipt_verify --key` takes.
Replacing the seed starts a new key; receipts signed before verify only under
the old public key.

Upgrading to the schema with receipts (migration 15) adds a database fence:
an attempt that becomes a decision without its signed receipt fails at
commit. The migrate hook runs before the new Pods start. Until the previous
Pods are replaced, their decisions fail with `decision_receipt_missing`, and
callers retry.

Upgrading to the schema with disclosure rules (migrations 18 to 23), and to the
one with migration 28, fences the permits of older gateway replicas, and there is
no down migration. A schema from
24 on also needs the older replicas gone: their workers would drop the timers of
new permits. Scale the
gateway Deployment to 0, wait until its Pods are gone, back up the database, and
then run `helm upgrade`. If `gateway.serving.image` is set, point it at a build
of the new version in the same upgrade. These migrations need PostgreSQL 14 or
newer.

A permit that was not used before the migration is refused: nothing is sent
under it. You need not cancel its attempt. `helm-gateway migrate` prints how many
attempts that is and queues their end. Soon after the new gateway starts they are
`CANCELLED` with the reason `AUTHORITY_CHANGED`, and their holds are released.
`GetAttempt` and `ListAttempts` show them. Propose the same work again with a new
idempotency key; a person who had approved it is asked again. Attempts that
still wait for a person are not touched. A call that was sent before the upgrade
is read back and recorded as usual.

`gateway.ownerAssertionRequired` holds for the whole database: set it on every
gateway, and confirm the passkeys that no person stands behind before you turn it
on ([Confirming
passkeys](architecture/gateway-provisioning-api.md#confirming-passkeys)).

To roll back, disconnect the accounts that owners connected since the backup: it
does not know them, and their access at the provider stays. Leave a GitHub
installation that the previous version's `gateway.github.installationsFile`
lists, because disconnecting uninstalls the App. Then stop the new gateway,
restore the backup into an empty database,
and reinstall the previous chart with any earlier `gateway.serving.image`. Do
not restore over the migrated database: its new tables and later rows stay, and
the next upgrade fails. A rollback loses every attempt, receipt and budget entry
made since the backup, so reconcile those effects with their providers before
you resend anything.

Without `gateway.database.bootstrap`, grant the runtime role these privileges
after migrating:

- `SELECT, INSERT` on `authority_receipts`;
- `SELECT, INSERT` on `authority_ended_episodes`, and no `UPDATE`: with it the
  role could open an ended session again;
- `SELECT, INSERT, UPDATE` on `authority_connections` and `authority_page_names`;
- `SELECT, INSERT` on `authority_disclosure_sources`,
  `authority_disclosure_restrictions`, `authority_projection_scopes` and
  `authority_projection_bindings`;
- `SELECT` on `gateway_policy_generation` and `authority_confirmed_passkeys`,
  and nothing more there: with `HELM_GATEWAY_OWNER_ASSERTION_REQUIRED` on, `serve`
  refuses to start with a right to change them;
- `SELECT, INSERT, UPDATE` on `authority_receipt_chains`. Verification is described in
[the gateway effect API note](architecture/gateway-effect-api.md#signed-decision-receipts).

### Database roles: owner and runtime

ADR-0004 separates the role that owns the schema from the role that serves.
`helm-gateway migrate` creates the tables; whoever runs it owns them, and a
table owner can turn row-level security off. So migrate runs as the owner and
`serve` runs as a role with DML grants only:

| Role | Attributes | Does |
| --- | --- | --- |
| `helm_owner` | NOLOGIN | Owns the `helm_gateway` schema and every table. The migrate and grant steps `SET ROLE` to it through `PGOPTIONS`. |
| `helm_gateway` | LOGIN | The runtime DSN. `SELECT, INSERT, UPDATE` on the `authority_*` tables that are not named here; only `SELECT` on `authority_confirmed_passkeys`; only `SELECT, INSERT` on `authority_postings`, `authority_provision_limits`, `authority_distinct_values`, `authority_receipts` (signed receipts are append-only), `authority_disclosure_sources`, `authority_disclosure_restrictions`, `authority_projection_scopes`, `authority_projection_bindings`, `authority_recovery_fences`, `authority_recovery_members`, `authority_recovery_checkpoints` and `authority_ended_episodes`; `SELECT, INSERT, DELETE` on `authority_token_replay`; `SELECT` on `gateway_schema_migrations`, `gateway_activity_schema_migrations` and `gateway_policy_generation`; `SELECT, INSERT, UPDATE` on `gateway_activity_sources`, `gateway_activity_observations` and `gateway_activity_evidence`. River's job tables, once `helm-gateway migrate` has created them: `SELECT, INSERT, UPDATE, DELETE` on `river_job`, `river_leader`, `river_queue` and `river_notification`, `SELECT` on `river_migration`, and `USAGE` on the `river_*` sequences. |

Neither role has SUPERUSER, BYPASSRLS, CREATEROLE, CREATEDB or REPLICATION,
and the runtime role must not be a member of the owner role.

With `gateway.database.bootstrap.enabled=true` the hook Job runs, in order:

1. `helm-gateway db scram-verifier` in its own container reads the runtime
   password from the Secret key `HELM_GATEWAY_ROLE_PASSWORD`, mounted as a
   file, and writes a SCRAM-SHA-256 verifier to an in-memory volume. No other
   container sees the plaintext, and PostgreSQL receives only the verifier,
   so the password is not on the wire or in a statement log;
2. `files/gateway-db/001_roles.sql` with `psql` as the administrator from
   `gateway.database.bootstrap.existingSecret`. It creates or converges both
   roles, grants the administrator membership in the owner, creates the schema
   owned by the owner, sets the runtime role's `search_path`, sets its
   password from the verifier (a plaintext value is refused), and closes the
   gateway database: `REVOKE CONNECT, TEMPORARY ... FROM PUBLIC`, then
   `GRANT CONNECT` to the runtime role only. The owner role is NOLOGIN and
   never connects;
3. `helm-gateway migrate` with the administrator DSN and
   `PGOPTIONS=-c role=helm_owner -c search_path=helm_gateway`, so every table
   is created by the owner;
4. `files/gateway-db/002_grants.sql` as the owner. It revokes and re-grants the
   runtime set in one transaction. The rules cover only the tables that exist,
   so the same file is right before and after River's tables arrive. The run
   fails on any table, or any sequence that is not an identity sequence, that
   has no rule.

The Deployment then connects with `PGOPTIONS=-c search_path=helm_gateway`. The
runtime role may change its own default path, so with
`gateway.ownerAssertionRequired` the gateway refuses to start on a path that the
connection did not set. A connection pooler in between must pass `PGOPTIONS` on;
if it does not, set `search_path` in the database URL.

Each step is idempotent. The administrator may be a superuser, or a role with
CREATEROLE that owns the gateway database, as on a managed database. A drifted
attribute that the administrator is not allowed to reset, such as BYPASSRLS
without holding it, fails the Job before migrate runs.
`core/pkg/gateway/admission/chart_roles_postgres_test.go` runs these files
against PostgreSQL 16 in both administrator modes, twice each, in a database
of their own with `log_statement = 'all'`. It checks the role attributes,
ownership and exact grants; that the plaintext password is absent from the
server log while a plaintext `ALTER ROLE ... PASSWORD` control is present;
and that a stand-in Control Plane role cannot connect to the gateway
database. It then serves admission as the runtime role.

On QA and the pilot production tier the gateway database shares its
PostgreSQL instance with the Control Plane's. The bootstrap closes the gateway
database only. Closing the other databases to the gateway role is the
operator's job, because PostgreSQL grants CONNECT on every new database to
PUBLIC: run `REVOKE CONNECT ON DATABASE <control plane db> FROM PUBLIC` and
grant CONNECT to the roles that need it. The bootstrap logs a warning for
each other database the runtime role can still connect to.

Without the bootstrap, the hook runs `helm-gateway migrate` with
`gateway.database.migrate.existingSecret`, the owner's DSN. The operator
creates the roles and grants. If that value is empty, migrate runs with the
runtime DSN and the serving role owns the tables. That is acceptable for
development only, and `helm.production=true` refuses to render it.

### Network policy

- **Ingress:** TCP 8443, only from the peers selected by
  `gateway.networkPolicy.controlPlane` (a namespace selector, a Pod selector,
  or both combined). TCP 8446, when `gateway.connect` is set, only from
  `gateway.networkPolicy.connect`. The health port 8081 (`/healthz`, `/readyz`, no secrets)
  is open to any peer, so kubelet probes pass under a CNI that applies
  NetworkPolicy to node traffic.
- **Egress:**
  - DNS on UDP and TCP 53 to `gateway.networkPolicy.dns.to`;
  - the database on `gateway.networkPolicy.database.port` to
    `gateway.networkPolicy.database.to`;
  - TCP 443 to any address.

The gateway calls `api.github.com` and fetches the JWKS on 443. A
NetworkPolicy cannot name a host, so this rule is port-only and does not stop
the Pod from reaching other hosts on 443. For a JWKS endpoint on another port,
add a rule under `gateway.networkPolicy.extraEgress`. Enforcement also depends
on a CNI that implements NetworkPolicy.

### GitHub App credentials

`gateway.github.existingSecret` is mounted into the gateway Pod and no other
Pod (R8), with mode 0400. The Pod's `fsGroup` (65534) is what lets the non-root
user read it, because kubelet adds group read for that group. The Secret is
mounted as:

- `/var/run/secrets/helm-gateway-github/app-id`
  (`HELM_GATEWAY_GITHUB_APP_ID_FILE`);
- `/var/run/secrets/helm-gateway-github/private-key.pem`
  (`HELM_GATEWAY_GITHUB_APP_PRIVATE_KEY_FILE`).

The custody reads both files, or neither: `helm-gateway serve` refuses one
alone. Without them, every GitHub dispatch is refused with
`PROVIDER_CREDENTIAL_REJECTED`. Which installations a workspace uses is what its
owner connected (see [Connected accounts](architecture/gateway-connections.md));
with `gateway.connect` set, the Pod also serves `/connect/callback` on 8446
behind the `<gateway name>-connect` Service, and mounts the keystore Secret.
`gateway.github.apiURL` points the custody at GitHub Enterprise Server, and
`gateway.dispatchTimeout` bounds one dispatch (2m by default).

### Example (qa)

```bash
helm upgrade --install helm-ai-kernel deploy/helm-chart \
  --set gateway.enabled=true \
  --set gateway.tls.existingSecret=helm-gateway-tls \
  --set gateway.controlPlaneIdentity.jwksURL=https://cp.example.internal/.well-known/jwks.json \
  --set gateway.controlPlaneIdentity.issuer=https://cp.example.internal \
  --set gateway.controlPlaneIdentity.audience=helm-gateway:qa \
  --set gateway.controlPlaneIdentity.actor=spiffe://helm/control-plane \
  --set gateway.database.existingSecret=helm-gateway-db \
  --set gateway.database.bootstrap.enabled=true \
  --set gateway.database.bootstrap.existingSecret=helm-gateway-db-admin \
  --set gateway.networkPolicy.controlPlane.namespaceSelector.matchLabels.kubernetes\.io/metadata\.name=helm-control-plane \
  --set gateway.networkPolicy.database.to[0].ipBlock.cidr=10.0.0.10/32
```

For development without a certificate, set
`gateway.tls.devInsecureLoopback=true` and reach the API with
`kubectl port-forward deploy/helm-ai-kernel-gateway 8443:8443`.

## Smoke Checks

```bash
kubectl rollout status deploy/helm-ai-kernel
kubectl port-forward svc/helm-ai-kernel 8080:8080
curl -fsS http://127.0.0.1:8080/health
```

Then run a governed request through the public API or OpenAI-compatible proxy
and verify that receipts persist after pod restart when `persistence.enabled`
is true.

## Not Covered

Managed deployments, tenant migrations, SSO, SIEM, retention controls, private
control-plane wiring, and operator key ceremonies belong outside the anonymous
public Kernel docs.

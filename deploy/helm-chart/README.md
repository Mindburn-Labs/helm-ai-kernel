# HELM Chart

<!-- quantum_posture: Helm values can configure classical Ed25519 policy
verification; chart rendering makes no post-quantum resistance claim. -->

<!-- quantum_posture: Emergency-stop replay configuration carries only pinned
Ed25519 public verification material. It never supplies a private signing key,
creates a cryptographic fallback, or changes the Kernel acknowledgement profile. -->

This chart deploys the retained OSS kernel from source in this repository.
The chart name is `helm-ai-kernel`. Values remain under the `.Values.helm`
root for one compatibility window.

## Validate

```bash
make helm-chart-smoke
helm lint deploy/helm-chart
helm template helm-ai-kernel deploy/helm-chart
```

`make helm-chart-smoke` uses `scripts/ci/helm_chart_smoke.sh`. Set
`KUBE_HELM_CMD` to an explicit Kubernetes Helm binary, or let the script use
the pinned containerized Helm runner.

## Install

```bash
helm install helm-ai-kernel deploy/helm-chart \
  --values ./production-network-policy.yaml \
  --set image.digest="$KERNEL_IMAGE_DIGEST" \
  --set helm.production=true \
  --set helm.signing.key=<64-char-ed25519-seed-hex> \
  --set helm.auth.adminAPIKey=<admin-api-key> \
  --set helm.auth.serviceAPIKey=<service-api-key> \
  --set helm.auth.tenantID=<runtime-tenant-id> \
  --set helm.auth.principalID=<runtime-principal-id>
```

Review `values.yaml` before use in a real environment.

`KERNEL_IMAGE_DIGEST` must be the promoted release's immutable
`sha256:<64-lowercase-hex>` digest. `helm.production=true` refuses mutable tag-
only Kernel images; when a digest is set, `image.tag` is ignored.

`production-network-policy.yaml` must set `networkPolicy.enabled=true` and
provide explicit ingress and egress rules. Production rendering rejects empty
rules, implicit all-port peers, empty selectors, and non-host `ipBlock` ranges;
use `/32` for an IPv4 dependency or `/128` for IPv6. Prefer namespace/pod
selectors for in-cluster Control Plane, database-proxy, telemetry, and egress-
broker dependencies.

## Runtime Contract

```mermaid
flowchart TD
  cp["Control Plane or CRD policy source"] --> runtime["runtime reconciler"]
  cm["ConfigMap/Secret mounted-file delivery"] --> runtime
  hint["reload hints"] --> runtime
  runtime --> snapshot["verified EffectivePolicySnapshot"]
  snapshot --> pod["helm-ai-kernel serve pod"]
  signing["signing-key Secret"] --> pod
  auth["admin/service API-key Secret"] --> pod
  github["optional GitHub token Secret"] --> pod
  pvc["data volume"] --> pod
  pod --> service["ClusterIP Service"]
  service --> ingress["optional Ingress"]
  service --> metrics["optional ServiceMonitor"]
```

## Values That Matter

| Value | Default | Effect |
| --- | --- | --- |
| `image.repository` | `ghcr.io/mindburn-labs/helm-ai-kernel` | Container image repository. |
| `image.tag` | chart `appVersion` | Container image tag. |
| `image.digest` | empty | Immutable `sha256` digest; required in production and takes precedence over `image.tag`. |
| `imagePullSecrets` | `[]` | Pull secrets applied to the kernel and gateway Pods and Jobs. |
| `networkPolicy.enabled` | `false` | Renders the Kernel Pod NetworkPolicy; required in production. |
| `networkPolicy.ingress` | `[]` | Explicit production ingress peers and ports. Empty or broad selectors fail production rendering. |
| `networkPolicy.egress` | `[]` | Explicit production egress peers and ports. `ipBlock` peers must be exact `/32` or `/128` hosts. |
| `replicaCount` | `1` | Kernel pod count. Production is single-writer until policy replay watermarks move to a distributed transactional store. |
| `helm.*` | retained | Legacy values root retained for one compatibility window. |
| `helm.bindAddr` | `0.0.0.0` | Required inside Kubernetes pods. |
| `helm.production` | `false` | Refuses generated signing/auth material when set to `true`. |
| `helm.signing.key` | empty | 64-char hex Ed25519 seed when not using an existing secret. |
| `helm.signing.existingSecret` | empty | Existing secret containing `signing-key`. |
| `helm.auth.adminAPIKey` | empty | Admin API key written to the generated auth secret. |
| `helm.auth.serviceAPIKey` | empty | Service API key written to the generated auth secret. |
| `helm.auth.existingSecret` | empty | Existing secret containing auth key entries. |
| `helm.auth.organizationRuntimeAPIKeySecretKey` | `HELM_ORGANIZATION_RUNTIME_API_KEY` | Key in `helm.auth.existingSecret` rendered as `HELM_ORGANIZATION_RUNTIME_API_KEY`, only together with `helm.auth.controlPlaneActivationPublicKey`. Empty disables it. |
| `helm.auth.controlPlaneActivationPublicKey` | `""` | The Control Plane activation public key (`HELM_CONTROL_PLANE_ACTIVATION_PUBLIC_KEY`), 64 lowercase hex characters. Requires the organization-runtime key; the chart refuses one without the other. |
| `helm.tls.existingSecret` | empty | `kubernetes.io/tls` Secret (cert-manager compatible) whose `tls.crt` and `tls.key` serve the API listener over HTTPS; re-read on rotation. Health and metrics listeners stay plain HTTP. |
| `helm.tls.clientAuth` | empty | `require` or `verify-if-given`: verify client certificates against the Secret's `ca.crt`. Needs `helm.tls.existingSecret`. |
| `helm.githubEffects.existingSecret` | empty | Existing Secret containing the GitHub token; non-empty activates the shipped signed-permit `github.*` runtime. |
| `helm.githubEffects.tokenSecretKey` | `HELM_GITHUB_TOKEN` | Key inside the GitHub effects Secret. Raw tokens are not accepted in chart values. |
| `helm.githubEffects.apiURL` | empty | Optional GitHub-compatible API base URL; requires `existingSecret`. Empty uses github.com. |
| `helm.auth.tenantID` | `default` | Server-bound tenant for tenant-scoped runtime routes; request tenant headers must match. |
| `helm.auth.principalID` | `system-admin` | Server-bound principal for tenant-scoped runtime routes; request principal headers must match. |
| `helm.emergencyStop.commandReplayKeyring` | empty | Optional strict JSON FENCE replay-authority keyring. Use only during a deliberate command key/audience rotation. |
| `helm.emergencyStop.commandReplayKeyringSecretKey` | empty | Optional key in `helm.emergencyStop.existingSecret` containing the replay keyring; choose this or the direct value, not both. |
| `helm.storage.type` | `sqlite` | `sqlite` or `postgres`. |
| `helm.storage.postgres.existingSecret` | empty | Existing secret containing `DATABASE_URL`; required for production Postgres. |
| `helm.storage.postgres.sslMode` | `require` | PostgreSQL TLS mode. Production requires `require`, `verify-ca`, or `verify-full`. |
| `helm.storage.postgres.maxOpenConns` | `25` | PostgreSQL pool open-connection ceiling. |
| `helm.storage.postgres.maxIdleConns` | `10` | PostgreSQL pool idle-connection ceiling. |
| `helm.storage.postgres.connMaxLifetime` | `30m` | PostgreSQL pooled connection lifetime. |
| `helm.limits.global.rps` | `60` | Process-wide per-client request rate. |
| `helm.limits.global.burst` | `120` | Process-wide per-client burst. |
| `helm.limits.actor.rps` | `60` | Actor/resource request rate. |
| `helm.limits.actor.burst` | `120` | Actor/resource burst. |
| `helm.limits.concurrency.max` | `0` | Process in-flight request cap; `0` disables. |
| `helm.limits.loadShed.enabled` | `false` | Enable low-priority load shedding. |
| `helm.guardian.semanticThreatEscalationBP` | `0` | Semantic ESCALATE threshold in basis points; `0` is advisory-only, while a positive value fails closed when assessment is unavailable or truncated. |
| `helm.policy.source.kind` | `mountedFile` | `controlplane`, `crd`, or non-production `mountedFile`; Kubernetes delivery is not policy truth. |
| `helm.policy.source.controlplane.auth.mode` | `serviceAccountJWT` | `serviceAccountJWT` uses a rotating projected token; `bearerToken` requires explicit static Secret material. |
| `helm.policy.source.controlplane.auth.serviceAccountJWT.audience` | `helm-control-plane` | Audience required from the policy authority's Kubernetes TokenReview verifier. |
| `helm.policy.source.controlplane.auth.serviceAccountJWT.expirationSeconds` | `600` | Projected token TTL, constrained to 600–3600 seconds. |
| `helm.policy.source.pollInterval` | `10s` | Runtime reconciler polling interval. Lost hints are recovered by polling. |
| `helm.policy.failClosed.onInvalidUpdate` | `keepLastKnownGood` | Retain only a snapshot with a fresh successful source verification after a fault, or `deny` to invalidate immediately. |
| `helm.policy.failClosed.lastKnownGoodMaxAge` | `10m` | Positive maximum age since the last successful source verification after a source fault. |
| `helm.policy.signature.required` | `false` | Rejects unsigned policy heads during reconciliation when enabled. |
| `helm.policy.signature.publicKey` | empty | 64-char hex Ed25519 public key for versioned complete policy-head signatures. |
| `helm.policy.signature.existingSecret` | empty | Existing secret containing `HELM_POLICY_TRUST_PUBLIC_KEY`. |
| `helm.policy.runtimeActions` | `[]` | Explicit mounted-file rules compiled into the chart-managed reference pack; empty remains fail-closed. Prefer signed control-plane/CRD policy in production. |
| `helm.policy.reloadHints.httpWakeEndpoint` | `/internal/policy/reconcile` | Wake-only internal endpoint for sidecars/operators. |
| `helm.policy.reloadHints.configReloaderSidecar.enabled` | `false` | Optional mounted-file wake hint; disabled by default. |
| `persistence.enabled` | `true` | Creates or uses a PVC for `/data`; required in production so policy replay watermarks survive restarts. A chart-created claim carries `helm.sh/resource-policy: keep`, so `helm uninstall` leaves it and its receipts in place; delete it yourself once a backup exists. |
| `ingress.enabled` | `false` | Enables Kubernetes ingress. |
| `helm.metrics.enabled` | `false` | Enables `/metrics` on `service.metricsPort`. |
| `helm.metrics.bearerTokenSecret.name` | empty | Existing Secret holding the `/metrics` bearer token, rendered as `HELM_METRICS_BEARER_TOKEN`. Empty keeps `/metrics` loopback-only. |
| `helm.metrics.bearerTokenSecret.key` | `token` | Key inside that Secret. |
| `helm.metrics.serviceMonitor.enabled` | `false` | Emits a Prometheus Operator `ServiceMonitor` that scrapes with the bearer token; requires `helm.metrics.bearerTokenSecret.name`. |
| `telemetry.enabled` | `false` | Renders the OTLP variables into the kernel container. Enable per stand, never in a chart default. |
| `telemetry.metricsExporter` | `none` | Independent OTLP metric push switch. `none` keeps metrics on the Prometheus scrape surface only; `otlp` additionally pushes metric batches to `telemetry.endpoint`. |
| `telemetry.syntheticLifecycleEvents` | `false` | Renders `HELM_ENV=synthetic` so the kernel publishes governed lifecycle events from a synthetic stand. Requires `telemetry.enabled=true`; never enable for pilot or customer namespaces. |
| `telemetry.endpoint` | empty | OTLP gRPC target, e.g. `http://telemetry-gateway.telemetry-system.svc.cluster.local:4317`. Required when `telemetry.enabled=true`; keep the `http://` prefix. |
| `telemetry.serviceName` | empty | `service.name` on exported spans, rendered as `OTEL_SERVICE_NAME` when `telemetry.enabled=true`. Empty renders nothing and the kernel reports `helm-sovereign-os`. No leading or trailing whitespace. |

### Effect gateway (`gateway.*`)

`gateway.enabled=true` adds `helm-gateway serve` (the Zone C effect gateway)
using the shared Kernel image by default: a Deployment with its own
ServiceAccount (no API token), a Service on 8443, a NetworkPolicy, and a
pre-install/pre-upgrade hook Job that runs `helm-gateway migrate`. With the
default `gateway.enabled=false` the chart renders exactly what it rendered
before. See [Kubernetes Deployment](../../docs/KUBERNETES_DEPLOYMENT.md#effect-gateway-helm-gateway).

For a source-owned composition that installs extension adapters into the same
Kernel runtime, set `gateway.serving.image.repository`, exactly one of its
`tag` or `digest`, and `gateway.serving.executable` together. The executable is
one absolute path, for example `/app/helm-model-gateway`, and must accept the
existing `serve` arguments and retain the Kernel admission boundary. Production
requires the serving image's own immutable digest. No shared tag or digest is
inherited. This changes only the serving container's image and executable;
the shared pull policy, arguments, identity, TLS, security, listeners and
database role stay intact. The Kernel workload and migration hook always use
the shared Kernel image and their existing commands. Selecting a composition
does not configure its adapters or activate a native profile.

| Value | Default | Contract |
| --- | --- | --- |
| `gateway.enabled` | `false` | Render the gateway objects. |
| `gateway.replicaCount` | `1` | Gateway replicas; admission state lives in Postgres. |
| `gateway.serving.image.repository` | empty | Serving-only image repository, without tag or digest; set with an explicit selector and executable. |
| `gateway.serving.image.tag` / `digest` | empty / empty | Exactly one own selector when overriding; production requires immutable `sha256` digest. |
| `gateway.serving.executable` | empty | Serving-only absolute executable path accepting the unchanged `serve` arguments; empty defaults to `/usr/local/bin/helm-gateway` with the shared image. |
| `gateway.service.port` | `8443` | Service port of the Connect/gRPC API. |
| `gateway.approvalWindow` | empty | `HELM_GATEWAY_APPROVAL_WINDOW` (Go duration); empty keeps 24h. |
| `gateway.tenantLimit.lifetimeUsd` | empty | `HELM_GATEWAY_TENANT_LIFETIME_USD`: what one tenant may spend from the moment the limit is made, in whole dollars, beside its organizations' own limits. Empty makes no limit and leaves one that was made before. Set it before the first organization opens: see "The RPCs" in `docs/architecture/gateway-provisioning-api.md`. |
| `gateway.tenantLimit.monthlyUsd` | empty | `HELM_GATEWAY_TENANT_MONTHLY_USD`: the same for a calendar month in UTC. |
| `gateway.ownerAssertionRequired` | `false` | `true` sets `HELM_GATEWAY_OWNER_ASSERTION_REQUIRED`: only the approver's own passkey assertion approves an effect, whatever its risk class, so the caller of `Approve` must send one, a new tenant's genesis registers its passkey owner, `EnsurePrincipals` takes no human on a tenant that exists, and `CreateConnectLink` needs the passkey assertion of the person who connects the account. It protects an open organization against its workers and against a stolen Control Plane, as long as the owner sees the true act. It does not protect against the gateway itself, its database accounts (the administrator's too), or whoever opens the organization. The setting holds for the whole database: a gateway without it is not ready. Only passkeys that a person stands behind count; see [Confirming passkeys](../../docs/architecture/gateway-provisioning-api.md#confirming-passkeys) before you turn it on or off. |
| `gateway.ownerOrigins` | `[]` | Exact browser origins accepted for genesis, approval and connecting. Empty accepts only `https://<credential rp_id>`; configured entries replace this default. Local HTTP needs an explicit loopback origin. |
| `gateway.permitTTL` | empty | `HELM_GATEWAY_PERMIT_TTL` (Go duration); empty keeps 10m. |
| `gateway.dispatchTimeout` | empty | `HELM_GATEWAY_DISPATCH_TIMEOUT` (Go duration); empty keeps 2m. |
| `gateway.tls.existingSecret` | empty | **Required.** `kubernetes.io/tls` Secret: `tls.crt`, `tls.key`, and `ca.crt` when `clientAuth` is set. Mounted whole at `/var/run/secrets/helm-gateway-tls`. |
| `gateway.tls.clientAuth` | `require` | `require`, `verify-if-given` or empty (`HELM_TLS_CLIENT_AUTH`). |
| `gateway.tls.devInsecureLoopback` | `false` | Development only: `--dev-insecure-listen=127.0.0.1:8443`, reachable through `kubectl port-forward` only, instead of TLS. Refused with `helm.production=true`. |
| `gateway.controlPlaneIdentity.jwksURL` | empty | **Required.** `HELM_CP_IDENTITY_JWKS_URL`. |
| `gateway.controlPlaneIdentity.issuer` | empty | **Required.** `HELM_CP_IDENTITY_ISSUER`. |
| `gateway.controlPlaneIdentity.audience` | empty | **Required.** `HELM_CP_IDENTITY_AUDIENCE`, `helm-gateway:<deployment id>`. |
| `gateway.controlPlaneIdentity.actor` | empty | **Required.** `HELM_CP_IDENTITY_ACTOR`, the Control Plane workload identity. |
| `gateway.controlPlaneIdentity.requireCNF` | `false` | `HELM_CP_IDENTITY_REQUIRE_CNF`; needs `gateway.tls.clientAuth`. |
| `gateway.controlPlaneIdentity.caBundleConfigMap` / `caBundleKey` | empty / `ca.crt` | Pinned CA for the JWKS endpoint (`HELM_CP_IDENTITY_OUTBOUND_CA_BUNDLE_FILE`). |
| `gateway.database.existingSecret` / `existingSecretKey` | empty / `HELM_GATEWAY_DATABASE_URL` | **Required.** The serving role's DSN (`helm_gateway`). |
| `gateway.receipts.existingSecret` / `existingSecretKey` | empty / `seed` | The receipt signing key: a Secret holding a 32-byte Ed25519 seed (hex or base64), mounted into the gateway Pod only (mode 0400) at `/var/run/secrets/helm-gateway-receipts/seed`. **Required** unless `autoSeed` is set; wins when both are. |
| `gateway.receipts.autoSeed` | `false` | Create `<gateway name>-receipts` holding a random 32-byte seed, base64-encoded (the mounted file is the base64 text), read back with `lookup` on every upgrade and kept on uninstall. Needs a real Helm install or upgrade; a `helm template` pipeline mints a new key per render. The development chart on charts-dev sets it to `true`. |
| `gateway.receipts.keyId` | empty | `HELM_GATEWAY_RECEIPT_KEY_ID`, the `key_id` every receipt carries, used verbatim. Empty sets `HELM_GATEWAY_RECEIPT_KEY_ID_PREFIX=helm-gateway:<namespace>:<gateway name>`, and helm-gateway appends `:` and the first 16 hex of SHA-256 of the public key, so a new seed gets a new key id. `helm-gateway receipt-key` prints `<key_id>=<public key hex>`. |
| `gateway.database.migrate.existingSecret` / `existingSecretKey` | empty / `HELM_GATEWAY_MIGRATE_DATABASE_URL` | Owner DSN for the migrate hook when the bootstrap is off. Empty migrates with the runtime DSN, which `helm.production=true` refuses. |
| `gateway.database.bootstrap.enabled` | `false` | Create the ADR-0004 roles, schema and grants in the migrate hook (`files/gateway-db`), and close the gateway database to PUBLIC so only the runtime role connects. Mutually exclusive with `migrate.existingSecret`. |
| `gateway.database.bootstrap.existingSecret` | empty | Secret with the administrator DSN (superuser, or a `CREATEROLE` role that owns the gateway database). |
| `gateway.database.bootstrap.adminDatabaseURLKey` | `HELM_GATEWAY_ADMIN_DATABASE_URL` | Key of the administrator DSN. |
| `gateway.database.bootstrap.runtimePasswordKey` | `HELM_GATEWAY_ROLE_PASSWORD` | Key of the runtime role's password (printable ASCII), required in the Secret when set. `helm-gateway db scram-verifier` turns it into a SCRAM-SHA-256 verifier in its own container; PostgreSQL never receives the plaintext. Empty leaves the password unmanaged. |
| `gateway.database.bootstrap.ownerRole` | `helm_owner` | NOLOGIN owner of the schema and tables; migrate and the grants run as it. |
| `gateway.database.bootstrap.runtimeRole` | `helm_gateway` | LOGIN role of the runtime DSN; DML grants only. |
| `gateway.database.bootstrap.schema` | `helm_gateway` | Schema of the gateway tables and the runtime role's `search_path`. The gateway also gets it as `PGOPTIONS`, because `gateway.ownerAssertionRequired` accepts only a path that the connection sets. |
| `gateway.database.bootstrap.image` | `postgres:16-alpine@sha256:…` | Digest-pinned `psql` image for the role and grant steps. |
| `gateway.github.existingSecret` | empty | GitHub App id and private key, mounted into the gateway Pod only (mode 0400) at `/var/run/secrets/helm-gateway-github/{app-id,private-key.pem}`. Which installations a workspace uses is what its owner connected. |
| `gateway.github.appIdKey` / `privateKeyKey` | `app-id` / `private-key.pem` | Keys in `gateway.github.existingSecret`. |
| `gateway.github.apiURL` | empty | `HELM_GATEWAY_GITHUB_API_URL`, a GitHub Enterprise Server API root (https); empty uses `https://api.github.com`. Needs `existingSecret`. |
| `gateway.connect.configMap` / `secret` | empty | [Connected accounts](../../docs/architecture/gateway-connections.md), on only when both are set. The ConfigMap holds `connect.json`; the Secret holds `keys.json` (`helm-ai-kernel credential-keys init`) and the client secrets the file names, mounted at `/var/run/secrets/helm-gateway-connect/`. Adds the `<gateway name>-connect` Service on 8446 for `/connect/*`. |
| `gateway.evmWallet.enabled` | `false` | Enable the [agent wallet](../../docs/architecture/gateway-effect-api.md#on-chain-agent-wallet) on the gateway only. Set all four fields below. |
| `gateway.evmWallet.chainId` / `tokens` / `maxFeeGwei` | `0` / `[]` / `0` | Local chain `31337` or BNB Smart Chain Testnet `97`, a list of quoted dollar token contract addresses and a fee ceiling per act of 1–1,000,000,000 gwei. |
| `gateway.evmWallet.existingSecret` | empty | Secret with `rpc-urls` (comma-separated HTTPS endpoints, preferably two independent operators) and `accounts-key` (32 random bytes, not all zero, encoded as 64 hex digits). Keep both out of values. The gateway Pod copies the key to an owner-only file in memory. Restart the Pods after a Secret change. Changing the key changes every tenant's agent account and requires new wallet sessions. |
| `gateway.pages.endpoint` / `bucket` / `recordsBucket` / `domain` / `publicKeys` / `existingSecret` | empty | [Public pages](../../docs/architecture/gateway-effect-api.md#public-pages), on only when all six are set. The Secret holds the buckets' `<access key id>:<secret>` under `credential` and the 32-byte Ed25519 seed under `signing-key`, mounted at `/var/run/secrets/helm-gateway-pages/`. |
| `gateway.policyGeneration` | `1` | Cluster policy generation pinned on serving pods. Use the schema owner's `helm-gateway activate-policy --expect-generation N` to install rule changes. |
| `gateway.informationFlowPolicyFile` | empty | JSON resource disclosure policy. Mounted read-only into the gateway at `/etc/helm-gateway/information-flow/policy.json`. [Policy format and enforcement](../../docs/architecture/gateway-effect-api.md#resource-disclosure-policy). |
| `gateway.projectionExistingClaim` | empty | Operator-managed claim of projection descriptors and snapshots. Mounted read-only into the gateway at `/var/run/helm-gateway-projection`. [Owner-authorized computed output](../../docs/architecture/gateway-effect-api.md#owner-authorized-computed-output). |
| `gateway.activity.sourcesFile` | empty | JSON with `sources` entries containing `tenant_id`, `workspace_id`, canonical `repository`, and explicit `enabled`. Mounted into the gateway for provider polling. |
| `gateway.activity.pollInterval` | `1m` | Poll interval, from `15s` to `1h`. |
| `gateway.activity.webhookSecretKey` | empty | Optional key in the GitHub App Secret used to verify signed push deliveries at `/internal/github/activity`. |
| `gateway.networkPolicy.enabled` | `true` | Render the gateway NetworkPolicy; `helm.production=true` requires it. |
| `gateway.networkPolicy.controlPlane.namespaceSelector` / `podSelector` | `{}` | **Required (one of).** The only peers admitted to port 8443. The health port 8081 is open to any peer for kubelet probes. |
| `gateway.networkPolicy.connect.namespaceSelector` / `podSelector` | `{}` | **Required (one of) with `gateway.connect`.** The only peers admitted to port 8446. |
| `gateway.networkPolicy.database.to` / `port` | `[]` / `5432` | **Required.** Database egress peers and port. |
| `gateway.networkPolicy.dns.to` | kube-system `k8s-app: kube-dns` | DNS egress peers (UDP and TCP 53). |
| `gateway.networkPolicy.extraEgress` | `[]` | Extra egress rules, e.g. a JWKS endpoint on a port other than 443. |

## Production Notes

- Set `helm.production=true` and provide `helm.signing.key` or
  `helm.signing.existingSecret`.
- Keep `persistence.enabled=true` and `replicaCount=1`. Production writes a
  private, atomic policy replay watermark under `helm.dataDir` before activating
  a snapshot and uses a `Recreate` rollout so old and new writers cannot overlap;
  zero-downtime or multi-writer deployment requires a distributed transactional
  watermark store first.
- Enable `networkPolicy` and supply explicit ingress/egress allowlists. This is
  a rendered contract only until the target cluster proves a CNI that enforces
  `networking.k8s.io/v1` NetworkPolicy and records prohibited-egress denial.
- Provide `helm.auth.adminAPIKey` and `helm.auth.serviceAPIKey`, or
  `helm.auth.existingSecret`; production rendering fails closed without auth
  material.
- Set `helm.auth.tenantID` and `helm.auth.principalID` to the runtime identity
  expected by tenant-scoped API clients. Caller-supplied tenant and principal
  headers are accepted only when they match these server-bound values.
- For a `controlplane` policy source, prefer `serviceAccountJWT`. The chart
  keeps general ServiceAccount automount disabled and projects only a
  short-lived, audience-bound token into the Kernel container. The policy
  authority must verify that token and bind its namespace/ServiceAccount to the
  requested tenant and workspace.
- Keep `helm.emergencyStop.commandReplayKeyring` empty unless the Control Plane
  has queued signed FENCE envelopes across a deliberate key or audience
  rotation. Prefer `helm.emergencyStop.existingSecret` plus
  `commandReplayKeyringSecretKey` for deployment configuration; the chart
  rejects a direct value and secret key together.
- Production rejects `helm.policy.source.kind=mountedFile` because filesystem
  timestamps are not source-owned monotonic publication epochs. Use
  `helm.policy.source.kind=controlplane` for the shipped runtime.
  The chart configures where policy truth is published; the runtime still
  polls, verifies hash/signature/provenance, compiles, and atomically swaps
  immutable snapshots. Production control-plane renders require
  `helm.policy.signature.required=true` plus `helm.policy.signature.publicKey`
  or `helm.policy.signature.existingSecret`.
- Use `helm.policy.source.kind=crd` for Kubernetes-native self-hosted control
  in runtime builds that include a CRD `PolicySource`. The OSS chart renders
  the optional `HelmPolicyBundle` CRD and RBAC only in CRD mode.
- `mountedFile` mode is retained only for OSS/local/bootstrap/demo use. ConfigMap
  or Secret bytes are delivery backends only and the sidecar, when enabled,
  only calls `/internal/policy/reconcile`. Signed mounted-file policies can
  provide a companion `serve-policy.toml.sig`; it must sign the versioned
  unsigned-head envelope returned by `PolicyHeadSignatureMaterial`, whose
  `policy_hash` commits the exact policy bytes.
- Keep connector credentials in Kubernetes Secrets or an external secret
  manager. Policy bundles should reference credentials, not embed raw secrets.
- Set `helm.githubEffects.existingSecret` only when the release should register
  the shipped `github.*` tools. Read operations dispatch under signed,
  single-use permits and return authoritative execution receipts; bounded
  writes remain fail-closed and do not dispatch in this runtime. Use `apiURL`
  only for an explicitly trusted GitHub-compatible endpoint.
- Use a persistent volume or external PostgreSQL for durable receipts and
  evidence.
- Keep `serviceAccount.automountServiceAccountToken=false` unless CRD mode is
  enabled or another integration explicitly requires Kubernetes API access.
- Leave `telemetry.enabled=false` in every values file and turn it on per
  stand. The endpoint and `service.name` are the only things the application
  declares: the gateway strips the data-class, environment, cluster, and
  namespace resource keys from whatever a client sends and re-derives them from
  namespace labels, so attributes set here would be dropped without a trace.
  `service.name` is not re-derived, so set `telemetry.serviceName` to the name
  you query the backend by; left empty the stand reports `helm-sovereign-os`
  and a query for anything else returns empty, which is indistinguishable from
  no spans arriving.
- Use `make kind-smoke` to prove install, health, receipt persistence,
  evidence export, replay verification, and signing-key stability across pod
  restart.

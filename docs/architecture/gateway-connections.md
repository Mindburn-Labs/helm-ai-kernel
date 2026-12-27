# Connected accounts

An owner connects a provider account once, in the browser. From then on the
gateway holds the grant, and effects on that account run under the
organization's mandates like any other effect. Nobody pastes a key.

The code is `core/pkg/gateway/custody` (`connections.go`, `githubconnect.go`,
`oauth.go`, `connectfile.go`) and `core/pkg/gateway/server/connect.go`, with
their tests beside them.

## One connection

A connection is a row of `authority_connections` under forced row security:
tenant, workspace, provider, state, the provider's account number and name, and,
for providers that work with tokens, the tokens sealed with AES-256-GCM to that
tenant and connection. A sealed value copied into another row does not open.

| State | Meaning |
| --- | --- |
| `PENDING` | a link is open; a workspace has one per provider |
| `CONNECTED` | effects may use the account |
| `REVOKED` | no more tokens, or a link that was ended; `provider_revoked_at` is set once the provider has dropped the grant |

A GitHub account is held by one connection, across all tenants, until GitHub has
dropped it. Connecting one that the same workspace already holds keeps its
connection ID and takes the new grant. An `oauth` provider does not name the
account, so neither holds for it (see the last section).

## Connecting

1. The product calls `CreateConnectLink` with the provider, a `return_url` on
   the callback's origin and `browser_binding`, the SHA-256 of a random value it
   has set as the `__Host-helm_connect` cookie (`Secure`, `HttpOnly`,
   `SameSite=Lax`, `Path=/`) on that origin, and with the passkey assertion of
   the person who connects the account (next section).
2. The browser opens the returned URL. The link lasts ten minutes.
3. The provider returns the browser to `/connect/callback`, served by the
   gateway's `--connect-listen` listener, which has no other route. The link
   opens once, and only in the browser that holds the cookie: a link one person
   made cannot connect another person's account.
4. The gateway redirects to `return_url` with `connection=<id>`, or with
   `connect_error=denied`, `account_taken` or `failed`. A link that is unknown,
   used or expired gets `410 Gone`.

`ListConnections` returns a workspace's connections without any secret. A link
that is still open is listed as well, `PENDING` and without `connected_at`.

## Whose act it is

A new account is something new for agents to act on, so it joins by a person's
own act: the press of their passkey, which the gateway verifies itself as it
does for an approval
([Humans and passkeys](gateway-provisioning-api.md#humans-and-passkeys)). Being
signed in to the product is not consent. The person is the one whose passkey it
is, and the rule is the one for an approval: an active human of the tenant, not
stopped, and carried by a service that is not stopped. The service token stays
necessary beside the press.

The link ends with what allowed it. While a stop covers the tenant, no link is
made. The connection keeps who asked for it. When the provider returns the
browser, the gateway checks in the tenant's queue that no stop covers the tenant
or that person and that the person is active. It checks before it asks the
provider for the grant and again before it stores it. Otherwise nothing is
connected (`connect_error=failed`). A grant that the provider gave in between is
dropped here and not revoked there, because that could end another connection of
the same account: remove the access at the provider.

`owner_assertion` is a WebAuthn assertion over the connect challenge: SHA-256
over these fields in this order, each prefixed with its length as a big-endian
uint64.

| Field | Content |
| --- | --- |
| domain tag | `helm.gateway.v1.connect-link.v1` |
| tenant | the service token's own |
| workspace | the service token's own |
| person | the principal id of the human whose passkey signs |
| `provider` | byte for byte as sent |
| `return_url` | byte for byte as sent |
| `browser_binding` | its 32 bytes |
| `owner_assertion_expires_at` | RFC 3339 UTC text in whole seconds, `2026-09-26T12:00:00Z` |

Test vector: tenant `tenant-a`, workspace `ws-a`, person `usr_owner`, provider
`github`, return URL `https://app.example.com/connections`, a binding of 32
bytes of `0x07` and the time above give
`2084978def94fd210b7c923c8d889fa15e3b0c9fd4576b60d44382b656f8efa2`.

The product knows all of them, so it needs no call before the press. The gateway
accepts a time later than its database's and at most ten minutes after it; five
minutes leaves room for the press and for a clock that is off. Use a new cookie
value for each link: a synced passkey sends no counter, so two presses for the
same terms in the same second are the same bytes, and count as one.

One assertion makes at most one link. It is recorded as used in the transaction
that makes the link, so a refused request uses nothing up, and of several
requests with one assertion, at once or later, one makes a link. The record is
kept until the signed time is over, and then the time refuses it: the gateway
reads its database's clock after it has recorded the use, so a request that
waited past the time makes no link either. If the answer with the link was
lost, the person signs again, and the new link replaces the old.

`HELM_GATEWAY_OWNER_ASSERTION_REQUIRED` decides about a request without an
assertion: on, it is refused (`OWNER_ASSERTION_REQUIRED`); off, the default, the
service token alone makes the link, unless that service or its tenant is
stopped. An assertion that is present is verified either way. A link that was
made without one connects nothing once the setting is on.

## Using

Custody is one router by effect family (the first segment of an effect type).
An effect on a connected account has the target `<family>/<connection_id>`, so a
mandate names the connection it may act on. The connection must belong to the
caller's tenant and workspace and be `CONNECTED`, and its provider must serve
the effect's family. A lapsed access token is refreshed under the row's lock,
so concurrent callers refresh it once. That call, and the one that ends a grant,
keep a database connection until the provider answers, so they have two of
their own, at most one for each tenant, and take none from acts. The refresh finishes and is stored even
if its caller has gone: many providers accept a refresh token only once. If the
database fails at that moment, the store is tried again for up to a minute. A
gateway that dies before it succeeds, or a provider that is shown the old token
meanwhile, ends the access, and the owner connects the account again. A
disconnect in that time stands: no token is given, and the new grant is ended at
the provider too. If the provider does not answer, `revoked_at_provider` turns
false again, and one more disconnect ends it.

GitHub is different: an effect's target stays the repository, and the gateway
mints an installation token of its own App for the installation the workspace
connected for the repository's owner. Without one, `Propose` refuses with
`PROVIDER_CREDENTIAL_REJECTED` and says to connect the account. Which
repositories the installation reaches is chosen on GitHub; which of them an
agent may act on is the mandate's targets.

GitHub puts the installation ID in the callback, where anyone can write one. So
the person who returns must be signed in to GitHub as an owner of the account
it names: an admin of the organization, or the user the personal account is.

## Disconnecting

An open link is ended by its own ID, and with the workspace's connection to the
same provider: nothing comes back through it.

`RevokeConnection` needs no passkey: like a stop, it only takes away. It does
three things in this order:

1. The connection becomes `REVOKED`. From that commit no token is given.
2. Admitted attempts that would act with it are cancelled and their permits
   void (`PRECONDITION_FAILED`). The same act can be proposed again later.
3. The provider is asked to drop the grant (GitHub: the App is uninstalled).
   Once it has, the stored tokens are deleted.

If the provider does not answer, the response has `revoked_at_provider` false
and the call is repeated later. An attempt that was already sent keeps its
state: without a token it cannot be observed until the account is connected
again, and for an OAuth provider, whose new connection has a new ID, it is left
to a person.

## Configuration

Set both or neither; with neither, nothing can be connected and existing rows
are still read.

| Variable or flag | Content |
| --- | --- |
| `HELM_GATEWAY_CONNECT_FILE` | the providers, below |
| `HELM_GATEWAY_KEY_FILE` | the keystore that seals tokens. `helm-ai-kernel credential-keys init` creates it once, as `<data-dir>/keys/credentials.keystore.json`; the chart expects it in its Secret under `keys.json`. The gateway does not start without it, and never makes one |
| `--connect-listen` | required with the connect file; TLS without client certificates |

In the chart this is `gateway.connect` (see the
[chart README](../../deploy/helm-chart/README.md#effect-gateway-gateway)).

```json
{
  "callback_url": "https://app.example.com/connect/callback",
  "github": {
    "app_slug": "example-helm",
    "client_id": "Iv23liEXAMPLE",
    "client_secret_file": "/var/run/secrets/helm-gateway-connect/github-client-secret"
  },
  "oauth": {
    "google": {
      "authorize_url": "https://accounts.google.com/o/oauth2/v2/auth",
      "authorize_params": {"access_type": "offline", "prompt": "consent"},
      "token_url": "https://oauth2.googleapis.com/token",
      "revoke_url": "https://oauth2.googleapis.com/revoke",
      "client_id": "EXAMPLE.apps.googleusercontent.com",
      "client_secret_file": "/var/run/secrets/helm-gateway-connect/google-client-secret",
      "scopes": ["https://www.googleapis.com/auth/business.manage"],
      "families": ["business_profile"]
    }
  }
}
```

The `github` entry needs the GitHub App (`HELM_GATEWAY_GITHUB_APP_ID_FILE` and
`HELM_GATEWAY_GITHUB_APP_PRIVATE_KEY_FILE`) with:

- "Request user authorization (OAuth) during installation" on;
- the callback URL above as its callback URL;
- the organization permission "Members: read", for the owner check.

An `oauth` provider speaks the authorization code flow with PKCE, takes its
client credentials in the request body and revokes as RFC 7009 says. The
families `github`, `helm`, `model`, `sandbox` and `ton` take their credentials
elsewhere and cannot be named.

## What this does not cover

- A press names the provider and the browser, not the account, which only the
  provider's page asks for. The product sets the cookie and receives the link,
  so the gateway relies on it to send the person there, and to show which
  account was connected (`account_name`).
- The assertion is verified and not kept. The connection keeps the person who
  asked for it, but no proof of their press.
- One gateway renews or ends two grants at a time, and one for each tenant.
  While a provider does not answer, the other renewals of that tenant, and the
  ending of its grants, wait for it and fail when their time is over. The
  accounts of the others wait only when two tenants' providers are silent at
  once. Acts, stops, and accounts whose token is still good do not wait.
- No adapter uses an `oauth` family yet; those come with their hands.
- An `oauth` connection does not know which account it holds. The same account
  can be connected twice, also by two tenants, and where a provider keeps one
  grant for each user and client, disconnecting one ends the other. A hand that
  uses an `oauth` family has to add the account's identity first.
- A provider without a revocation endpoint or with its own token exchange needs
  its own `Provider`.
- Activity sources are still the operator's file
  (`HELM_GATEWAY_ACTIVITY_SOURCES_FILE`); their tokens come from connections.
- The keystore serves one gateway deployment; rotating it is not automated.

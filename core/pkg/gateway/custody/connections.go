package custody

// quantum_posture: connect-link secrets and PKCE verifiers are 256 random bits
// compared by SHA-256 digest; stored tokens are sealed with the keystore's
// AES-256-GCM. No signature and no key exchange is added here.

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/contracts"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/kernel/authority/mandates"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/kms"
)

const (
	// BrowserCookie binds a connect link to the browser that asked for it. The
	// product sets it, on the origin that serves CallbackPath, before it sends
	// the owner to the provider: without it, a link made by one person and
	// completed by another would connect the second one's account to the first
	// one's organization.
	BrowserCookie = "__Host-helm_connect"
	// CallbackPath is where providers return the browser.
	CallbackPath = "/connect/callback"

	linkLifetime = 10 * time.Minute
	// A token is refreshed this long before it lapses.
	expirySkew = time.Minute
	// refreshTimeout bounds the wait for a refresh in another process, and then
	// again the provider's answer. Both outlive the caller that needs the token.
	refreshTimeout = 30 * time.Second
	// storeTimeout bounds one try to store a renewed grant.
	storeTimeout = 5 * time.Second
)

var (
	// ErrInvalid is a connect request the caller must change.
	ErrInvalid = errors.New("invalid connect request")
	// ErrNotFound is a connection the tenant's workspace does not hold.
	ErrNotFound = errors.New("no such connection in this workspace")
	// ErrLink is a callback for no open link of this browser.
	ErrLink = errors.New("this connect link has expired, was already used, or was opened in another browser; start again from the connections screen")
	// ErrDenied is the owner, or the provider, saying no.
	ErrDenied = errors.New("the provider did not grant access")
	// ErrAccountTaken is an account another connection still holds.
	ErrAccountTaken = errors.New("that account is already connected elsewhere, or is still being disconnected; disconnect it there first")
	// ErrWithdrawn is a link whose tenant or person was stopped, or whose person
	// was disabled, before the account was connected.
	ErrWithdrawn = errors.New("the organization or the person who asked for this connection was stopped or disabled meanwhile; nothing was connected")

	errDisconnected = errors.New("is disconnected")
)

// Provider is one system whose accounts an owner can connect.
type Provider interface {
	// Families are the effect families, the first segment of an effect type,
	// that may use its tokens.
	Families() []string
	// AuthorizeURL is the provider's page that asks the owner.
	AuthorizeURL(state, verifier, callback string) string
	// Exchange turns the callback into the grant to keep.
	Exchange(ctx context.Context, query url.Values, verifier, callback string) (Grant, error)
	// Refresh renews a lapsed access token.
	Refresh(ctx context.Context, grant Grant) (Grant, error)
	// Revoke ends the grant at the provider. One already ended is success.
	Revoke(ctx context.Context, account string, grant Grant) error
}

// Grant is what a provider gave: an account and, where the provider works with
// them, tokens. Only the tokens are sealed.
type Grant struct {
	Account      string    `json:"-"`
	AccountName  string    `json:"-"`
	AccessToken  string    `json:"access_token,omitempty"`
	RefreshToken string    `json:"refresh_token,omitempty"`
	Expires      time.Time `json:"-"`
}

// Connection is a connected or disconnected account, or an open link to connect
// one, which has no ConnectedAt. It carries no secret.
type Connection struct {
	ID, Provider, AccountName string
	ConnectedAt, RevokedAt    time.Time
	// RevokedAtProvider is false while the provider still has to drop a
	// disconnected grant.
	RevokedAtProvider bool
}

// Reaches reports whether an effect on target acts with this connection.
func (c Connection) Reaches(target string) bool {
	if c.Provider == providerGitHub {
		repository, ok := strings.CutPrefix(target, "github.com/")
		owner, _, found := strings.Cut(repository, "/")
		return ok && found && strings.EqualFold(owner, c.AccountName)
	}
	_, id, ok := strings.Cut(target, "/")
	return ok && id == c.ID
}

// Link is one open connect link.
type Link struct {
	ConnectionID, URL string
	Expires           time.Time
}

// Connections is the custody of the accounts owners connect: one row per
// connection in authority_connections, its tokens sealed to its tenant and
// connection. A token leaves only toward its provider.
type Connections struct {
	db *sql.DB
	// calls are the connections of the transactions that wait for a provider
	// (asking), so that a silent one takes none of db's.
	calls     *sql.DB
	keys      kms.Manager
	providers map[string]Provider
	callback  *url.URL
	// act runs a transaction that connects an account: with a place in the
	// tenant's queue, so that a stop has answered before it, and is seen, or
	// waits for it (mandates.SharePlace).
	act func(ctx context.Context, tenantID string, fn func(*sql.Tx) error) error
	// asks leaves each tenant one of calls' connections, so that the accounts of
	// one tenant at a silent provider do not hold up another tenant's.
	asks mandates.TenantSlots

	refreshTimeout time.Duration
}

// NewConnections reads the connections already made. Offer adds the providers
// owners can connect. calls is a second pool on the same database for renewing
// and ending grants: each holds its connection until the provider has answered.
func NewConnections(db, calls *sql.DB) *Connections {
	c := &Connections{db: db, calls: calls, asks: mandates.TenantSlots{Each: 1}, refreshTimeout: refreshTimeout}
	c.act = func(ctx context.Context, tenantID string, fn func(*sql.Tx) error) error {
		return c.inTenant(ctx, tenantID, func(tx *sql.Tx) error {
			if err := mandates.SharePlace(ctx, tx, tenantID); err != nil {
				return err
			}
			return fn(tx)
		})
	}
	return c
}

// ActThrough gives what connects an account the lane of the tenant's other acts,
// admission's Act, so that one tenant's waiting requests leave the others
// connections.
func (c *Connections) ActThrough(act func(ctx context.Context, tenantID string, fn func(*sql.Tx) error) error) {
	c.act = act
}

// Offer lets owners connect providers: their links return to callbackURL, and
// their tokens are sealed with keys.
func (c *Connections) Offer(callbackURL string, keys kms.Manager, providers map[string]Provider) error {
	u, err := url.Parse(callbackURL)
	if err != nil || !secureURL(u) || u.Path != CallbackPath || u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("the callback URL must be https://<host>%s (http only on a loopback address)", CallbackPath)
	}
	if keys == nil || len(providers) == 0 {
		return errors.New("connecting needs a keystore and at least one provider")
	}
	c.callback, c.keys, c.providers = u, keys, providers
	return nil
}

// Offering reports whether this gateway can connect accounts at all.
func (c *Connections) Offering() bool { return len(c.providers) > 0 }

// Routes adds to router the effect families the offered providers serve.
func (c *Connections) Routes(router Router) {
	for _, p := range c.providers {
		for _, family := range p.Families() {
			router[family] = c
		}
	}
}

func secureURL(u *url.URL) bool {
	return u.Host != "" && u.User == nil && (u.Scheme == "https" || (u.Scheme == "http" && loopback(u.Hostname())))
}

// CreateLink opens a one-time link to connect provider to the tenant's
// workspace. browserDigest is the SHA-256 of the BrowserCookie value; the link
// completes only in the browser that holds it. A workspace has one open link
// per provider: a new one replaces the last.
//
// consent runs first in the transaction that makes the link: its error is
// returned and no link is made, and a consent it uses up is used up only with
// the link. It returns the person who consents, or "" when none has to, and the
// link connects nothing once that person is stopped or disabled.
func (c *Connections) CreateLink(ctx context.Context, tenantID, workspaceID, provider, returnURL string, browserDigest []byte,
	consent func(context.Context, *sql.Tx) (person string, err error)) (Link, error) {
	p, ok := c.providers[provider]
	if !ok {
		return Link{}, fmt.Errorf("%w: this gateway connects %s", ErrInvalid, strings.Join(slices.Sorted(maps.Keys(c.providers)), ", "))
	}
	ret, err := url.Parse(returnURL)
	if err != nil || ret.Scheme != c.callback.Scheme || ret.Host != c.callback.Host || ret.User != nil || ret.Fragment != "" || len(returnURL) > 2048 {
		return Link{}, fmt.Errorf("%w: return_url must be on %s://%s and have no fragment", ErrInvalid, c.callback.Scheme, c.callback.Host)
	}
	if len(browserDigest) != sha256.Size {
		return Link{}, fmt.Errorf("%w: browser_binding is the SHA-256 of the %s cookie", ErrInvalid, BrowserCookie)
	}
	secret, verifier := random(), base64.RawURLEncoding.EncodeToString(random())
	digest := sha256.Sum256(secret)
	id, err := uuid.NewV7()
	if err != nil {
		return Link{}, err
	}
	var link Link
	err = c.act(ctx, tenantID, func(tx *sql.Tx) error {
		person, err := consent(ctx, tx)
		if err != nil {
			return err
		}
		if err := tx.QueryRowContext(ctx, `INSERT INTO authority_connections
				(tenant_id, connection_id, workspace_id, provider, state, link_digest, browser_digest, link_expires_at, return_url, linked_by)
			VALUES ($1, $2, $3, $4, 'PENDING', $5, $6, now() + $7 * interval '1 second', $8, NULLIF($9, ''))
			ON CONFLICT (tenant_id, workspace_id, provider) WHERE state = 'PENDING' DO UPDATE SET
				link_digest = EXCLUDED.link_digest, browser_digest = EXCLUDED.browser_digest,
				link_expires_at = EXCLUDED.link_expires_at, return_url = EXCLUDED.return_url, linked_by = EXCLUDED.linked_by
			RETURNING connection_id, link_expires_at`,
			tenantID, id, workspaceID, provider, digest[:], browserDigest, linkLifetime.Seconds(), returnURL, person).
			Scan(&link.ConnectionID, &link.Expires); err != nil {
			return err
		}
		sealed, err := c.keys.Encrypt(verifier, binding(tenantID, link.ConnectionID))
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `UPDATE authority_connections SET sealed = $3
			WHERE tenant_id = $1 AND connection_id = $2`, tenantID, link.ConnectionID, sealed)
		return err
	})
	if err != nil {
		return Link{}, err
	}
	state := base64.RawURLEncoding.EncodeToString([]byte(tenantID)) + "." + base64.RawURLEncoding.EncodeToString(secret)
	link.URL = p.AuthorizeURL(state, verifier, c.callback.String())
	return link, nil
}

// pendingLink is a link this callback has just used up.
type pendingLink struct {
	tenantID, connectionID, workspaceID, provider, returnURL, sealed, person string

	digest []byte
}

// Complete finishes a connect from the provider's callback in the browser that
// holds cookie. It returns where to send that browser, which is "" only when
// no open link matched; with it, an error says why nothing was connected.
func (c *Connections) Complete(ctx context.Context, query url.Values, cookie string) (returnURL, connectionID string, err error) {
	link, err := c.useLink(ctx, query.Get("state"), cookie)
	if err != nil {
		return "", "", err
	}
	if query.Get("error") != "" {
		return link.returnURL, "", ErrDenied
	}
	p, ok := c.providers[link.provider]
	if !ok {
		return link.returnURL, "", fmt.Errorf("this gateway no longer connects %s", link.provider)
	}
	verifier, err := c.keys.Decrypt(link.sealed, binding(link.tenantID, link.connectionID))
	if err != nil {
		return link.returnURL, "", err
	}
	// A link that a stop already ended spends no code, so the provider grants
	// nothing. store asks again for a stop that comes while the provider answers.
	// That grant is dropped, not revoked: a provider may end every grant of the
	// account with it (GitHub uninstalls the App), also one that is in use.
	if err := c.act(ctx, link.tenantID, func(tx *sql.Tx) error {
		return stillWanted(ctx, tx, link.tenantID, link.person)
	}); err != nil {
		return link.returnURL, "", err
	}
	grant, err := p.Exchange(ctx, query, verifier, c.callback.String())
	if err != nil {
		return link.returnURL, "", err
	}
	id, err := c.store(ctx, link, grant)
	return link.returnURL, id, err
}

// useLink spends the link state names, once: whatever happens next, the same
// link opens nothing again.
func (c *Connections) useLink(ctx context.Context, state, cookie string) (pendingLink, error) {
	tenant, secret, _ := strings.Cut(state, ".")
	tenantID, errTenant := base64.RawURLEncoding.DecodeString(tenant)
	raw, errSecret := base64.RawURLEncoding.DecodeString(secret)
	if errTenant != nil || errSecret != nil || len(tenantID) == 0 || len(raw) != sha256.Size || cookie == "" || c.callback == nil {
		return pendingLink{}, ErrLink
	}
	digest, browser := sha256.Sum256(raw), sha256.Sum256([]byte(cookie))
	link := pendingLink{tenantID: string(tenantID), digest: digest[:]}
	err := c.inTenant(ctx, link.tenantID, func(tx *sql.Tx) error {
		return tx.QueryRowContext(ctx, `UPDATE authority_connections SET link_expires_at = '-infinity'
			WHERE tenant_id = $1 AND link_digest = $2 AND browser_digest = $3 AND link_expires_at > now() AND state = 'PENDING'
			RETURNING connection_id, workspace_id, provider, return_url, sealed, COALESCE(linked_by, '')`, link.tenantID, link.digest, browser[:]).
			Scan(&link.connectionID, &link.workspaceID, &link.provider, &link.returnURL, &link.sealed, &link.person)
	})
	if errors.Is(err, sql.ErrNoRows) {
		return pendingLink{}, ErrLink
	}
	return link, err
}

// store turns the pending row into the connection, and returns its ID. An
// account the workspace already holds keeps its connection, which takes the new
// grant: mandates name it by ID, and connecting again is how a lapsed grant is
// repaired. What allowed the link must still hold: the provider's answer took its
// time.
func (c *Connections) store(ctx context.Context, link pendingLink, grant Grant) (string, error) {
	id := link.connectionID
	err := c.act(ctx, link.tenantID, func(tx *sql.Tx) error {
		if err := stillWanted(ctx, tx, link.tenantID, link.person); err != nil {
			return err
		}
		if err := tx.QueryRowContext(ctx, `SELECT 1 FROM authority_connections
			WHERE tenant_id = $1 AND connection_id = $2 AND link_digest = $3 AND state = 'PENDING' FOR UPDATE`,
			link.tenantID, link.connectionID, link.digest).Scan(new(int)); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrLink // a newer link replaced this one, or it was ended
			}
			return err
		}
		if grant.Account != "" {
			err := tx.QueryRowContext(ctx, `SELECT connection_id FROM authority_connections
				WHERE tenant_id = $1 AND workspace_id = $2 AND provider = $3 AND account = $4 AND state = 'CONNECTED' FOR UPDATE`,
				link.tenantID, link.workspaceID, link.provider, grant.Account).Scan(&id)
			if err != nil && !errors.Is(err, sql.ErrNoRows) {
				return err
			}
		}
		sealed, err := c.seal(link.tenantID, id, grant)
		if err != nil {
			return err
		}
		if id != link.connectionID {
			_, err = tx.ExecContext(ctx, `UPDATE authority_connections
				SET account_name = NULLIF($3, ''), sealed = NULLIF($4, ''), token_expires_at = $5
				WHERE tenant_id = $1 AND connection_id = $2`, link.tenantID, id, grant.AccountName, sealed, nullTime(grant.Expires))
			return err
		}
		_, err = tx.ExecContext(ctx, `UPDATE authority_connections SET state = 'CONNECTED',
				link_digest = NULL, browser_digest = NULL, link_expires_at = NULL, return_url = NULL,
				account = NULLIF($3, ''), account_name = NULLIF($4, ''), sealed = NULLIF($5, ''),
				token_expires_at = $6, connected_at = now()
			WHERE tenant_id = $1 AND connection_id = $2`,
			link.tenantID, id, grant.Account, grant.AccountName, sealed, nullTime(grant.Expires))
		return err
	})
	if taken, ok := errors.AsType[*pq.Error](err); ok && taken.Constraint == "authority_connections_account" {
		return "", ErrAccountTaken
	}
	return id, err
}

// stillWanted refuses to connect an account for a tenant or a person whom a stop
// covers, or for a person who is no active human any more. person is "" when none
// had to press, which allows nothing once this database requires the owners'
// passkeys (admission.Service.RequireOwnerPasskeys).
func stillWanted(ctx context.Context, tx *sql.Tx, tenantID, person string) error {
	if _, err := tx.ExecContext(ctx, `SELECT 1 FROM authority_principals WHERE tenant_id = $1 AND principal_id = $2 FOR SHARE`, tenantID, person); err != nil {
		return err
	}
	var wanted bool
	if err := tx.QueryRowContext(ctx, `SELECT
		NOT EXISTS (SELECT 1 FROM authority_stops WHERE tenant_id = $1 AND lifted_at IS NULL AND (expires_at IS NULL OR expires_at > now())
			AND ((scope_kind = 'tenant' AND scope_key = $1) OR (scope_kind = 'principal' AND scope_key = $2)))
		AND CASE WHEN $2 = '' THEN gateway_lock_policy_binding() NOT LIKE '%:owner-passkeys'
			ELSE EXISTS (SELECT 1 FROM authority_principals WHERE tenant_id = $1 AND principal_id = $2 AND kind = 'human' AND status = 'active') END`,
		tenantID, person).Scan(&wanted); err != nil {
		return err
	}
	if !wanted {
		return ErrWithdrawn
	}
	return nil
}

const connectionColumns = `connection_id, provider, COALESCE(account_name, ''), connected_at, revoked_at, provider_revoked_at IS NOT NULL`

// scanConnection scans connectionColumns, then any columns after them into more.
func scanConnection(row interface{ Scan(...any) error }, more ...any) (Connection, error) {
	var out Connection
	var connected, revoked sql.NullTime
	err := row.Scan(append([]any{&out.ID, &out.Provider, &out.AccountName, &connected, &revoked, &out.RevokedAtProvider}, more...)...)
	out.ConnectedAt, out.RevokedAt = connected.Time, revoked.Time
	return out, err
}

// List returns the workspace's connections, connected and disconnected, and its
// open links.
func (c *Connections) List(ctx context.Context, tenantID, workspaceID string) ([]Connection, error) {
	var out []Connection
	err := c.inTenant(ctx, tenantID, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT `+connectionColumns+` FROM authority_connections
			WHERE tenant_id = $1 AND workspace_id = $2 AND (state <> 'PENDING' OR link_expires_at > now()) ORDER BY connected_at, connection_id`, tenantID, workspaceID)
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			connection, err := scanConnection(rows)
			if err != nil {
				return err
			}
			out = append(out, connection)
		}
		return rows.Err()
	})
	return out, err
}

// Disconnect ends the connection here: from its commit on, no token is given
// for it. RevokeAtProvider then ends it at the provider. The workspace's open
// link to that provider ends with it, also one whose browser is at the provider:
// it would bring the account back. A repeated call leaves a link made since then.
// The ID of an open link ends that link alone.
func (c *Connections) Disconnect(ctx context.Context, tenantID, workspaceID, connectionID string) (Connection, error) {
	if _, err := uuid.Parse(connectionID); err != nil {
		return Connection{}, ErrNotFound
	}
	var out Connection
	err := c.inTenant(ctx, tenantID, func(tx *sql.Tx) error {
		// No link has an empty digest, so one that is under way stores nothing.
		// The link's row is locked before the account's, as store does.
		if _, err := tx.ExecContext(ctx, `UPDATE authority_connections SET link_digest = '', link_expires_at = '-infinity'
			WHERE tenant_id = $1 AND workspace_id = $2 AND state = 'PENDING'
				AND provider = (SELECT provider FROM authority_connections
					WHERE tenant_id = $1 AND workspace_id = $2 AND connection_id = $3 AND state <> 'REVOKED')`,
			tenantID, workspaceID, connectionID); err != nil {
			return err
		}
		var err error
		out, err = scanConnection(tx.QueryRowContext(ctx, `UPDATE authority_connections
			SET state = 'REVOKED', revoked_at = COALESCE(revoked_at, now())
			WHERE tenant_id = $1 AND workspace_id = $2 AND connection_id = $3 AND state <> 'PENDING'
			RETURNING `+connectionColumns, tenantID, workspaceID, connectionID))
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		// A link connected nothing, so its provider has nothing to drop.
		return tx.QueryRowContext(ctx, `SELECT connection_id, provider, now(), true FROM authority_connections
			WHERE tenant_id = $1 AND workspace_id = $2 AND connection_id = $3`, tenantID, workspaceID, connectionID).
			Scan(&out.ID, &out.Provider, &out.RevokedAt, &out.RevokedAtProvider)
	})
	if errors.Is(err, sql.ErrNoRows) {
		return Connection{}, ErrNotFound
	}
	return out, err
}

// RevokeAtProvider ends a disconnected grant at its provider and then forgets
// its tokens. It may be called again until the provider has answered.
func (c *Connections) RevokeAtProvider(ctx context.Context, tenantID, connectionID string) (Connection, error) {
	var out Connection
	err := c.asking(ctx, tenantID, func(tx *sql.Tx) error {
		var account, sealed string
		var err error
		out, err = scanConnection(tx.QueryRowContext(ctx, `SELECT `+connectionColumns+`, COALESCE(account, ''), COALESCE(sealed, '')
			FROM authority_connections WHERE tenant_id = $1 AND connection_id = $2 AND state = 'REVOKED' FOR UPDATE`, tenantID, connectionID),
			&account, &sealed)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil || out.RevokedAtProvider {
			return err
		}
		p, ok := c.providers[out.Provider]
		if !ok {
			return fmt.Errorf("this gateway no longer connects %s; remove its access at %s", out.Provider, out.Provider)
		}
		grant, err := c.open(tenantID, connectionID, sealed)
		if err != nil {
			return err
		}
		if err := p.Revoke(ctx, account, grant); err != nil {
			return fmt.Errorf("revoking at %s: %w", out.Provider, err)
		}
		if _, err := tx.ExecContext(ctx, `UPDATE authority_connections SET provider_revoked_at = now(), sealed = NULL
			WHERE tenant_id = $1 AND connection_id = $2`, tenantID, connectionID); err != nil {
			return err
		}
		out.RevokedAtProvider = true
		return nil
	})
	return out, err
}

// Token implements admission.Credentials for effects on a connected account:
// the target is "<family>/<connection_id>". A lapsed access token is refreshed
// under the row's lock, so concurrent callers refresh it once.
func (c *Connections) Token(ctx context.Context, tenantID string, effect adapters.Effect) (string, error) {
	if effect.Invocation == nil || effect.Invocation.WorkspaceID == "" {
		return "", errors.New("custody: a connected account is used only inside a workspace")
	}
	family, _, _ := strings.Cut(effect.EffectType, ".")
	_, id, _ := strings.Cut(effect.Target, "/")
	if _, err := uuid.Parse(id); err != nil {
		return "", fmt.Errorf("custody: target %q does not name a connection", effect.Target)
	}
	held := heldGrant{tenantID: tenantID, workspaceID: effect.Invocation.WorkspaceID, connectionID: id, family: family}
	if err := c.inTenant(ctx, tenantID, func(tx *sql.Tx) error { return c.readGrant(ctx, tx, &held, "") }); err != nil {
		return "", err
	}
	if !held.lapsed {
		return held.grant.AccessToken, nil
	}
	if err := c.renew(context.WithoutCancel(ctx), &held); err != nil {
		return "", err
	}
	return held.grant.AccessToken, nil
}

// heldGrant is a workspace's connection, opened for one effect family.
type heldGrant struct {
	tenantID, workspaceID, connectionID, family string

	provider string
	sealed   string // the grant as it is stored
	grant    Grant
	lapsed   bool
}

// readGrant opens the connection's grant. lock is the row lock to take.
func (c *Connections) readGrant(ctx context.Context, tx *sql.Tx, held *heldGrant, lock string) error {
	var state string
	err := tx.QueryRowContext(ctx, `SELECT provider, state, COALESCE(sealed, ''),
			COALESCE(token_expires_at < now() + $4 * interval '1 second', false)
		FROM authority_connections WHERE tenant_id = $1 AND connection_id = $2 AND workspace_id = $3`+lock,
		held.tenantID, held.connectionID, held.workspaceID, expirySkew.Seconds()).Scan(&held.provider, &state, &held.sealed, &held.lapsed)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if state != "CONNECTED" {
		return fmt.Errorf("custody: connection %s %w; connect the account again", held.connectionID, errDisconnected)
	}
	if p, ok := c.providers[held.provider]; !ok || !slices.Contains(p.Families(), held.family) {
		return fmt.Errorf("custody: a %s connection does not serve %s effects", held.provider, held.family)
	}
	held.grant, err = c.open(held.tenantID, held.connectionID, held.sealed)
	return err
}

// renew refreshes a lapsed grant at its provider under the row's lock, and
// stores it. A provider that rotates refresh tokens has spent the old one as soon
// as it answers, so from then on the new one is stored whatever happens to the
// caller or to the database connection.
func (c *Connections) renew(ctx context.Context, held *heldGrant) error {
	locking, giveUp := context.WithCancel(ctx)
	defer giveUp()
	waited := time.AfterFunc(c.refreshTimeout, giveUp)
	defer waited.Stop()

	var store func(context.Context, *sql.Tx) error
	err := c.asking(locking, held.tenantID, func(tx *sql.Tx) error {
		if err := c.readGrant(locking, tx, held, " FOR UPDATE"); err != nil || !held.lapsed {
			return err
		}
		if !waited.Stop() {
			return context.DeadlineExceeded
		}
		answer, cancel := context.WithTimeout(ctx, c.refreshTimeout)
		defer cancel()
		grant, err := c.providers[held.provider].Refresh(answer, held.grant)
		if err != nil {
			return fmt.Errorf("custody: %s did not renew connection %s; connect the account again: %w", held.provider, held.connectionID, err)
		}
		sealed, err := c.seal(held.tenantID, held.connectionID, grant)
		if err != nil {
			return err
		}
		// It replaces the grant it came from and no newer one. A connection that
		// was ended meanwhile, and whose old grant the provider has dropped, takes
		// it too, so that the new grant is dropped as well.
		spent := held.sealed
		store = func(ctx context.Context, tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `UPDATE authority_connections
				SET sealed = $3, token_expires_at = $4, provider_revoked_at = NULL
				WHERE tenant_id = $1 AND connection_id = $2 AND (sealed = $5 OR (state = 'REVOKED' AND sealed IS NULL))`,
				held.tenantID, held.connectionID, sealed, nullTime(grant.Expires), spent)
			return err
		}
		try, cancel := context.WithTimeout(ctx, storeTimeout)
		defer cancel()
		if err := store(try, tx); err != nil {
			return err
		}
		held.grant = grant
		return nil
	})
	if err == nil || store == nil {
		return err
	}
	// The row was free in between: the owner may have disconnected the account,
	// and another process may have renewed it.
	for pause := 100 * time.Millisecond; err != nil && pause < c.refreshTimeout; pause *= 2 {
		try, cancel := context.WithTimeout(ctx, storeTimeout)
		if err = c.inTenant(try, held.tenantID, func(tx *sql.Tx) error { return store(try, tx) }); err == nil {
			err = c.inTenant(try, held.tenantID, func(tx *sql.Tx) error { return c.readGrant(try, tx, held, "") })
		}
		cancel()
		if errors.Is(err, errDisconnected) {
			answer, cancel := context.WithTimeout(ctx, c.refreshTimeout)
			defer cancel()
			_, revoking := c.RevokeAtProvider(answer, held.tenantID, held.connectionID)
			return errors.Join(err, revoking)
		}
		if err != nil {
			time.Sleep(pause)
		}
	}
	return err
}

// GitHubInstallation is the App installation the workspace connected for a
// repository owner (Installations).
func (c *Connections) GitHubInstallation(ctx context.Context, tenantID, workspaceID, owner string) (int64, error) {
	var account string
	err := c.inTenant(ctx, tenantID, func(tx *sql.Tx) error {
		return tx.QueryRowContext(ctx, `SELECT account FROM authority_connections
			WHERE tenant_id = $1 AND workspace_id = $2 AND provider = $3 AND state = 'CONNECTED' AND lower(account_name) = lower($4)`,
			tenantID, workspaceID, providerGitHub, owner).Scan(&account)
	})
	if errors.Is(err, sql.ErrNoRows) {
		return 0, adapters.Refuse(contracts.ReasonProviderCredentialRejected,
			"this workspace has no GitHub connection for %s; connect it on the connections screen", owner)
	}
	if err != nil {
		return 0, err
	}
	return strconv.ParseInt(account, 10, 64)
}

func (c *Connections) seal(tenantID, connectionID string, grant Grant) (string, error) {
	if grant.AccessToken == "" && grant.RefreshToken == "" {
		return "", nil
	}
	body, err := json.Marshal(grant) //nolint:gosec // G117: the tokens are marshalled only to be encrypted below, and leave this function sealed.
	if err != nil {
		return "", err
	}
	return c.keys.Encrypt(string(body), binding(tenantID, connectionID))
}

func (c *Connections) open(tenantID, connectionID, sealed string) (Grant, error) {
	var grant Grant
	if sealed == "" {
		return grant, nil
	}
	body, err := c.keys.Decrypt(sealed, binding(tenantID, connectionID))
	if err != nil {
		return grant, fmt.Errorf("custody: the tokens of connection %s do not open with this key file: %w", connectionID, err)
	}
	return grant, json.Unmarshal([]byte(body), &grant)
}

// inTenant runs fn in one transaction bound to tenantID. fn asks no provider.
func (c *Connections) inTenant(ctx context.Context, tenantID string, fn func(*sql.Tx) error) error {
	return transact(ctx, c.db, tenantID, fn)
}

// asking is inTenant for a transaction that keeps a row locked while a provider
// answers. The lock is what makes one call of several: a refresh token works
// once, in whichever gateway spends it.
func (c *Connections) asking(ctx context.Context, tenantID string, fn func(*sql.Tx) error) error {
	release, err := c.asks.Hold(ctx, tenantID)
	if err != nil {
		return err
	}
	defer release()
	return transact(ctx, c.calls, tenantID, fn)
}

func transact(ctx context.Context, db *sql.DB, tenantID string, fn func(*sql.Tx) error) error {
	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `SELECT set_config('app.current_tenant', $1, true)`, tenantID); err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit()
}

func binding(tenantID, connectionID string) kms.Binding {
	return kms.Binding{Tenant: tenantID, Connection: connectionID}
}

func nullTime(t time.Time) sql.NullTime { return sql.NullTime{Time: t, Valid: !t.IsZero()} }

func random() []byte {
	b := make([]byte, 32)
	_, _ = rand.Read(b) // never fails (crypto/rand, Go 1.24)
	return b
}

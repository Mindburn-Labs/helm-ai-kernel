-- Accounts an owner connected, one row per connection (custody/connections.go).
-- A provider token is sealed to (tenant_id, connection_id) by the gateway's
-- key file: the database holds no credential in clear, and a sealed value
-- copied into another row does not open.
CREATE TABLE IF NOT EXISTS authority_connections (
    tenant_id           TEXT NOT NULL,
    connection_id       UUID NOT NULL,
    workspace_id        TEXT NOT NULL,
    provider            TEXT NOT NULL,
    state               TEXT NOT NULL CHECK (state IN ('PENDING', 'CONNECTED', 'REVOKED')),
    -- PENDING only: the one-time link and the browser it was opened in, as
    -- digests, and where that browser returns.
    link_digest         BYTEA,
    browser_digest      BYTEA,
    link_expires_at     TIMESTAMPTZ,
    return_url          TEXT,
    -- The provider's account number and name. Neither is a secret.
    account             TEXT,
    account_name        TEXT,
    -- kms ciphertext: the PKCE verifier while PENDING, then the tokens until
    -- the provider has dropped the grant.
    sealed              TEXT,
    token_expires_at    TIMESTAMPTZ,
    connected_at        TIMESTAMPTZ,
    revoked_at          TIMESTAMPTZ,
    provider_revoked_at TIMESTAMPTZ,
    PRIMARY KEY (tenant_id, connection_id),
    CHECK ((state = 'PENDING') = (connected_at IS NULL)),
    CHECK ((state = 'PENDING') = (link_digest IS NOT NULL AND browser_digest IS NOT NULL
        AND link_expires_at IS NOT NULL AND return_url IS NOT NULL)),
    CHECK ((state = 'REVOKED') = (revoked_at IS NOT NULL)),
    CHECK (provider_revoked_at IS NULL OR (state = 'REVOKED' AND sealed IS NULL))
);
-- One open link per provider and workspace: a new link replaces the last.
CREATE UNIQUE INDEX IF NOT EXISTS authority_connections_pending
    ON authority_connections (tenant_id, workspace_id, provider) WHERE state = 'PENDING';
-- An account the provider names (GitHub) is held by one connection, across all
-- tenants, until the provider has dropped it, so disconnecting one cannot cut off
-- another. An OAuth grant names no account, and this does not hold for it.
CREATE UNIQUE INDEX IF NOT EXISTS authority_connections_account
    ON authority_connections (provider, account) WHERE state <> 'PENDING' AND provider_revoked_at IS NULL;

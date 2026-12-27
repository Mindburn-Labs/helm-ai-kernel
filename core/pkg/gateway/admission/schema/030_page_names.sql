-- quantum_posture: no key and no signature; a name and who holds it.

-- Which tenant holds a public site or a host name. The page edge trusts two
-- records by the gateway's signature; this is what the gateway checks before it
-- signs one. A name is never handed on by deleting an object from the bucket.
CREATE TABLE IF NOT EXISTS authority_page_names (
    tenant_id   TEXT NOT NULL REFERENCES authority_tenants (tenant_id),
    -- 'page/{site}' or 'host/{host}'.
    name        TEXT NOT NULL CHECK (name ~ '^(page|host)/[A-Za-z0-9._-]{1,253}$'),
    attempt_id  UUID NOT NULL,
    claimed_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    released_at TIMESTAMPTZ,
    PRIMARY KEY (tenant_id, name, attempt_id)
);
-- One holder across all tenants: an index is not narrowed by row security.
CREATE UNIQUE INDEX IF NOT EXISTS authority_page_names_held
    ON authority_page_names (name) WHERE released_at IS NULL;

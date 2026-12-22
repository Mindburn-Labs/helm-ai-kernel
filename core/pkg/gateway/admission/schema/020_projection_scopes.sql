-- A retry can recover the same question. Neither a different work item nor
-- a copy of the snapshot under a second name opens another disclosure.
CREATE TABLE authority_projection_scopes (
    tenant_id TEXT NOT NULL REFERENCES authority_tenants(tenant_id),
    dataset TEXT NOT NULL CHECK (dataset ~ '^[a-z][a-z0-9_-]{0,63}$'),
    snapshot_digest TEXT NOT NULL CHECK (snapshot_digest ~ '^[a-f0-9]{64}$'),
    descriptor_digest TEXT NOT NULL CHECK (descriptor_digest ~ '^[a-f0-9]{64}$'),
    PRIMARY KEY (tenant_id, dataset),
    UNIQUE (tenant_id, snapshot_digest)
);

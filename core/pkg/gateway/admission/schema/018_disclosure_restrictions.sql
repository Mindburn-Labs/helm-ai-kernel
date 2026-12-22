-- Source policies bind immutable operator rule bytes to the attempt whose
-- result was classified. Releasing it to another reader never locks that
-- historical effect attempt again.
CREATE TABLE IF NOT EXISTS authority_disclosure_sources (
    tenant_id         TEXT NOT NULL,
    source_attempt_id UUID NOT NULL,
    rule_digest       TEXT NOT NULL CHECK (rule_digest ~ '^[0-9a-f]{64}$'),
    rule_bytes        BYTEA NOT NULL,
    PRIMARY KEY (tenant_id, source_attempt_id, rule_digest),
    FOREIGN KEY (tenant_id, source_attempt_id) REFERENCES authority_effect_attempts(tenant_id, attempt_id)
);

CREATE TABLE IF NOT EXISTS authority_disclosure_restrictions (
    tenant_id         TEXT NOT NULL,
    scope             TEXT NOT NULL CHECK (scope <> ''),
    rule_digest       TEXT NOT NULL,
    source_attempt_id UUID NOT NULL,
    PRIMARY KEY (tenant_id, scope, rule_digest),
    FOREIGN KEY (tenant_id, source_attempt_id, rule_digest)
        REFERENCES authority_disclosure_sources(tenant_id, source_attempt_id, rule_digest)
);

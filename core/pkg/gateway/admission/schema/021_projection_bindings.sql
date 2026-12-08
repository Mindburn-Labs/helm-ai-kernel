-- Only a materialized gateway invocation writes this binding. An escalation
-- recovers its verified CEL attribute here, never from supplied arguments.
CREATE TABLE authority_projection_bindings (
    tenant_id TEXT NOT NULL,
    attempt_id UUID NOT NULL,
    provision_attempt_id UUID NOT NULL,
    descriptor_digest TEXT NOT NULL CHECK (descriptor_digest ~ '^[a-f0-9]{64}$'),
    descriptor_payload BYTEA NOT NULL CHECK (octet_length(descriptor_payload) BETWEEN 1 AND 65536),
    PRIMARY KEY (tenant_id,attempt_id),
    FOREIGN KEY (tenant_id,attempt_id) REFERENCES authority_effect_attempts(tenant_id,attempt_id),
    FOREIGN KEY (tenant_id,provision_attempt_id) REFERENCES authority_effect_attempts(tenant_id,attempt_id)
);

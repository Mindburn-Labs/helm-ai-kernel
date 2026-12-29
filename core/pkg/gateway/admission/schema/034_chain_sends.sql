-- quantum_posture: no key and no signature; the hash and the number of a
-- transaction the gateway signed.

-- One signed transaction per attempt, written before it leaves the gateway. It
-- answers two questions after a crash: may this attempt have paid, and which
-- transaction is to be looked for. No row means that nothing was ever sent.
CREATE TABLE IF NOT EXISTS authority_chain_sends (
    tenant_id     TEXT NOT NULL,
    attempt_id    UUID NOT NULL,
    chain_id      BIGINT NOT NULL CHECK (chain_id > 0),
    sender        BYTEA NOT NULL CHECK (length(sender) = 20),
    nonce         BIGINT NOT NULL CHECK (nonce >= 0),
    tx_hash       BYTEA NOT NULL CHECK (length(tx_hash) = 32),
    fee_cap_wei   BIGINT NOT NULL CHECK (fee_cap_wei > 0),
    -- After this second of the chain's own time a payment does nothing, and the
    -- nonce may be given to another transaction.
    deadline      TIMESTAMPTZ NOT NULL,
    signed_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    -- A later transaction took the nonce after the deadline.
    superseded_at TIMESTAMPTZ,
    PRIMARY KEY (tenant_id, attempt_id),
    FOREIGN KEY (tenant_id, attempt_id) REFERENCES authority_effect_attempts (tenant_id, attempt_id)
);
-- Two transactions of one account never share a nonce while both can count: two
-- replicas that sign at once would otherwise lose one of the payments.
CREATE UNIQUE INDEX IF NOT EXISTS authority_chain_sends_nonce
    ON authority_chain_sends (chain_id, sender, nonce) WHERE superseded_at IS NULL;

-- An act that must not happen twice, such as one refund, holds its once-digest
-- while the owner is asked, and while it is open, unknown or done. A denial, a
-- rejection, an expiry, a cancellation and a certain failure release it. The
-- once-key itself is not stored: it can name a person.
ALTER TABLE authority_effect_attempts
    ADD COLUMN IF NOT EXISTS once_digest BYTEA CHECK (length(once_digest) = 32),
    -- The act did not happen and nobody decided against it, so the same work may
    -- propose it again. Set with an outcome of FAILED when the provider was never
    -- asked or the read-back found nothing after the dispatch fence, and with
    -- CANCELLED when the gateway itself did not send it. DENIED says the same
    -- without it.
    ADD COLUMN IF NOT EXISTS certainly_failed BOOLEAN NOT NULL DEFAULT FALSE
        CHECK (NOT certainly_failed OR state = 'CANCELLED' OR COALESCE(outcome, '') = 'FAILED');
CREATE INDEX IF NOT EXISTS authority_effect_attempts_certain_failures
    ON authority_effect_attempts (tenant_id, request_digest) WHERE certainly_failed OR state = 'DENIED';
CREATE UNIQUE INDEX IF NOT EXISTS authority_effect_attempts_once
    ON authority_effect_attempts (tenant_id, effect_type, once_digest)
    WHERE once_digest IS NOT NULL AND NOT certainly_failed
        AND state NOT IN ('DENIED', 'REJECTED', 'EXPIRED', 'CANCELLED');

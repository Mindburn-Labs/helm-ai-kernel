-- Cluster policy is operator state shared by all tenants. The runtime cannot
-- advance it. The initial identity is protocol 1 and SHA-256 of [].
CREATE TABLE IF NOT EXISTS gateway_policy_generation (
    singleton BOOLEAN PRIMARY KEY CHECK (singleton),
    generation BIGINT NOT NULL CHECK (generation > 0),
    writer_protocol INTEGER NOT NULL CHECK (writer_protocol > 0),
    policy_sha256 TEXT NOT NULL CHECK (policy_sha256 ~ '^[0-9a-f]{64}$')
);
INSERT INTO gateway_policy_generation VALUES
    (true, 1, 1, '4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945')
    ON CONFLICT (singleton) DO NOTHING;

-- FOR SHARE serializes a claim, admission, or result disclosure with an
-- operator's UPDATE. SQL-standard bodies bind the relation at creation. The
-- definer provides the row lock without granting UPDATE to the runtime.
CREATE OR REPLACE FUNCTION gateway_lock_policy_binding() RETURNS text
LANGUAGE SQL VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
BEGIN ATOMIC
    SELECT writer_protocol::text || ':' || generation::text || ':' || policy_sha256
    FROM gateway_policy_generation WHERE singleton FOR SHARE;
END;

-- The migration's table lock drains earlier permit mutations. An outstanding
-- permit from an older writer has NULL here and cannot be consumed.
ALTER TABLE authority_permits ADD COLUMN IF NOT EXISTS policy_binding TEXT;

CREATE OR REPLACE FUNCTION authority_fence_permit_policy() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    active text;
BEGIN
    IF TG_OP = 'UPDATE' THEN
        IF NEW.policy_binding IS DISTINCT FROM OLD.policy_binding THEN
            RAISE EXCEPTION 'immutable_permit_policy_binding' USING ERRCODE = '23514';
        END IF;
        IF NEW.consumed_at IS NOT DISTINCT FROM OLD.consumed_at AND
           NEW.claim_id IS NOT DISTINCT FROM OLD.claim_id THEN
            RETURN NEW;
        END IF;
        IF OLD.consumed_at IS NOT NULL THEN
            RAISE EXCEPTION 'immutable_permit_claim' USING ERRCODE = '23514';
        END IF;
    END IF;
    EXECUTE format('SELECT %I.gateway_lock_policy_binding()', TG_TABLE_SCHEMA) INTO active;
    IF active IS NULL OR current_setting('helm_gateway.policy_binding', true) IS DISTINCT FROM active THEN
        RAISE EXCEPTION 'permit_policy_writer_fenced' USING ERRCODE = '23514';
    END IF;
    IF TG_OP = 'INSERT' THEN
        NEW.policy_binding := active;
    ELSIF OLD.policy_binding IS DISTINCT FROM active THEN
        RAISE EXCEPTION 'permit_policy_generation_changed' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;
DROP TRIGGER IF EXISTS authority_fence_permit_policy ON authority_permits;
CREATE TRIGGER authority_fence_permit_policy BEFORE INSERT OR UPDATE ON authority_permits
    FOR EACH ROW EXECUTE FUNCTION authority_fence_permit_policy();

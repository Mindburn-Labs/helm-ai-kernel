-- HELM_GATEWAY_OWNER_ASSERTION_REQUIRED (helm-tracker#433): whose passkeys count
-- while it is on, and that it is on for every gateway of this database. Permit
-- writer protocol 3. And the person who asked for a connect link.
--
-- A passkey is rooted when a person stands behind its enrolment: the tenant's
-- genesis enrolled it, the operator confirmed it, or a plan enrolled it that a
-- rooted passkey approved. What the Control Plane's issuer enrolled alone is
-- not.
--
-- authority_confirmed_passkeys holds what the operator confirmed, for tenants
-- founded before a genesis enrolled a passkey. Only the schema owner writes it:
-- the runtime role reads. Forced row security is applied by schema.go.
CREATE TABLE authority_confirmed_passkeys (
    tenant_id     TEXT NOT NULL,
    credential_id BYTEA NOT NULL,
    confirmed_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, credential_id),
    FOREIGN KEY (tenant_id, credential_id) REFERENCES authority_principal_credentials (tenant_id, credential_id)
);

-- An attempt has one approval, so the walk from a passkey to its root has one
-- way. A genesis enrolment names no attempt. UNION, not UNION ALL, ends the walk
-- if rows ever form a circle.
CREATE FUNCTION authority_passkey_rooted(tenant text, passkey bytea) RETURNS boolean
LANGUAGE SQL STABLE SET search_path = pg_catalog, pg_temp
BEGIN ATOMIC
    WITH RECURSIVE enrolment(credential_id, attempt_id) AS (
        SELECT c.credential_id, c.enrolled_attempt_id
        FROM authority_principal_credentials c WHERE c.tenant_id = tenant AND c.credential_id = passkey
        UNION
        SELECT c.credential_id, c.enrolled_attempt_id
        FROM enrolment e
        JOIN authority_approvals a ON a.tenant_id = tenant AND a.attempt_id = e.attempt_id AND a.decision = 'APPROVED'
        JOIN authority_principal_credentials c ON c.tenant_id = tenant AND c.credential_id = a.owner_credential_id
    )
    SELECT EXISTS (SELECT 1 FROM enrolment e WHERE e.attempt_id IS NULL OR EXISTS (
        SELECT 1 FROM authority_confirmed_passkeys k WHERE k.tenant_id = tenant AND k.credential_id = e.credential_id));
END;

-- The operator's commands read the passkeys and the permits of all tenants.
-- Forced row security binds the schema owner too, so it reads them through a
-- policy of its own, only in a transaction that asks for it. The runtime role
-- has no such policy.
CREATE POLICY operator_reads ON authority_principal_credentials FOR SELECT TO CURRENT_USER
    USING (current_setting('helm_gateway.operator_reads', true) = 'on');
CREATE POLICY operator_reads ON authority_confirmed_passkeys FOR SELECT TO CURRENT_USER
    USING (current_setting('helm_gateway.operator_reads', true) = 'on');
CREATE POLICY operator_reads ON authority_approvals FOR SELECT TO CURRENT_USER
    USING (current_setting('helm_gateway.operator_reads', true) = 'on');
CREATE POLICY operator_reads ON authority_permits FOR SELECT TO CURRENT_USER
    USING (current_setting('helm_gateway.operator_reads', true) = 'on');
CREATE POLICY operator_reads ON authority_effect_attempts FOR SELECT TO CURRENT_USER
    USING (current_setting('helm_gateway.operator_reads', true) = 'on');

-- The setting is a fact of the database, not of one process. It is part of the
-- policy binding that every permit is issued and used under, so a gateway that
-- runs without it, or an older binary, differs from the active policy and is
-- refused as one with another disclosure policy is.
ALTER TABLE gateway_policy_generation ADD COLUMN owner_passkeys_required BOOLEAN NOT NULL DEFAULT false;

CREATE OR REPLACE FUNCTION gateway_lock_policy_binding() RETURNS text
LANGUAGE SQL VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
BEGIN ATOMIC
    SELECT writer_protocol::text || ':' || generation::text || ':' || policy_sha256
        || CASE WHEN owner_passkeys_required THEN ':owner-passkeys' ELSE '' END
    FROM gateway_policy_generation WHERE singleton FOR SHARE;
END;

-- A gateway that starts with the setting on calls this as the runtime role. It
-- sets and never clears: only the schema owner, who may update the table, turns
-- the requirement off (helm-gateway drop-passkey-requirement).
CREATE FUNCTION gateway_require_owner_passkeys() RETURNS void
LANGUAGE SQL VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
BEGIN ATOMIC
    UPDATE gateway_policy_generation SET owner_passkeys_required = true WHERE singleton AND NOT owner_passkeys_required;
END;

-- Protocol 2 admitted calls by rules that this binary no longer has. A permit
-- that such a writer issued carries the old binding: the claim cancels it. A
-- rollback must use a binary supporting protocol 3.
UPDATE gateway_policy_generation SET writer_protocol = 3 WHERE singleton AND writer_protocol < 3;
ALTER TABLE gateway_policy_generation DROP CONSTRAINT IF EXISTS gateway_policy_min_protocol;
ALTER TABLE gateway_policy_generation ADD CONSTRAINT gateway_policy_min_protocol CHECK (writer_protocol >= 3);

-- Who pressed for a connect link: the account is connected only while that
-- person is active and not stopped. NULL when no person had to.
ALTER TABLE authority_connections
    ADD COLUMN IF NOT EXISTS linked_by TEXT,
    ADD CONSTRAINT authority_connections_linked_by
        FOREIGN KEY (tenant_id, linked_by) REFERENCES authority_principals (tenant_id, principal_id);

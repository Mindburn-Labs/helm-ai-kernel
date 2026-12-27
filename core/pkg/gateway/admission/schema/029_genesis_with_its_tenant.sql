-- A tenant's genesis is over when the transaction that founds the tenant ends
-- (helm-tracker#433). EnsurePrincipals enrols a genesis passkey only there, but
-- the runtime role writes the table itself: in a tenant that was founded without
-- one it could add a genesis passkey of its own at any later time, with a proof
-- that verifies. The schema now refuses that, for every role.
--
-- now() is when the transaction began, and created_at defaults to it, so the two
-- are equal in the founding transaction and in no later one, as long as a
-- tenant's created_at never changes. Both triggers bind the table and the
-- function when they are created: no search_path or temporary table of the
-- writer's stands in for them.
CREATE FUNCTION authority_tenant_founded_now(tenant text) RETURNS boolean
LANGUAGE SQL STABLE SET search_path = pg_catalog, pg_temp
BEGIN ATOMIC
    SELECT EXISTS (SELECT 1 FROM authority_tenants t WHERE t.tenant_id = tenant AND t.created_at = now());
END;

CREATE FUNCTION authority_refuse_late_genesis() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'a genesis passkey is enrolled only in the transaction that founds its tenant, and a tenant keeps its founding time'
        USING ERRCODE = 'check_violation';
END
$$;
CREATE TRIGGER authority_genesis_with_its_tenant BEFORE INSERT ON authority_principal_credentials
    FOR EACH ROW WHEN (NEW.enrolled_by = 'genesis' AND NOT authority_tenant_founded_now(NEW.tenant_id))
    EXECUTE FUNCTION authority_refuse_late_genesis();
CREATE TRIGGER authority_tenant_keeps_founding_time BEFORE UPDATE ON authority_tenants
    FOR EACH ROW WHEN (NEW.created_at IS DISTINCT FROM OLD.created_at)
    EXECUTE FUNCTION authority_refuse_late_genesis();

-- Migration 28's rule believed the approval row and any act it named. The gateway
-- verifies the kept signatures instead (admission.credentialRooted). An older
-- gateway is not ready on this schema; one that still runs refuses a passkey it
-- cannot judge.
DROP FUNCTION authority_passkey_rooted(text, bytea);

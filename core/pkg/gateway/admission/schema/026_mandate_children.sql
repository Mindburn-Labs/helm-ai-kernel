-- Admission asks whether a service's mandate has others below it.
CREATE INDEX IF NOT EXISTS authority_mandates_parent ON authority_mandates (tenant_id, parent_id);

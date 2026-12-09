-- Only open exposure from outside the active span carries into a budget.
CREATE INDEX IF NOT EXISTS authority_open_window_exposures
    ON authority_exposures (tenant_id, limit_id, bucket_start)
    INCLUDE (kind, amount) WHERE kind IN ('held','estimated') AND amount > 0;

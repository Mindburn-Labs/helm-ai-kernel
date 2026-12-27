-- Before a try of a work item acts, admission looks for the acts of the work's
-- other tries. Without this it would read the workspace's whole history.
CREATE INDEX IF NOT EXISTS authority_effect_attempts_by_work
    ON authority_effect_attempts (tenant_id, workspace_id, case_id, effect_type)
    WHERE episode_id IS NOT NULL;

-- The nodes that plans of the organization dropped, each with the mandate it had
-- last: {"<node>": "<mandate_id>"}. A stop on that mandate still holds the node back
-- when a later plan names it again.
ALTER TABLE authority_provisions ADD COLUMN IF NOT EXISTS dropped_nodes JSONB NOT NULL DEFAULT '{}'
    CHECK (jsonb_typeof(dropped_nodes) = 'object');

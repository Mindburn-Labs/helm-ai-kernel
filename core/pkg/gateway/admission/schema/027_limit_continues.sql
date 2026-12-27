-- The limits whose budget a limit continues, recorded when a plan makes it.
-- Which ones they are depends on the plan of that moment, so a later read
-- cannot work it out from the nodes that exist now.
ALTER TABLE authority_provision_limits
    ADD COLUMN IF NOT EXISTS continues UUID[] NOT NULL DEFAULT '{}';

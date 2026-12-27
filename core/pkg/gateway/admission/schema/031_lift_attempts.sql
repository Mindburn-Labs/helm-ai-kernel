-- The attempt that ended a stop, so its read-back can tell its own work from
-- another lift's.
ALTER TABLE authority_stops ADD COLUMN IF NOT EXISTS lift_attempt_id UUID;

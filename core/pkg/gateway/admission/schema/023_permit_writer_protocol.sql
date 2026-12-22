-- Protocol 1 did not enforce closed output fields or carry unresolved rolling
-- exposure. Change the binding atomically while retaining the mounted policy
-- and operator generation. A rollback must use a binary supporting protocol 2.
UPDATE gateway_policy_generation SET writer_protocol=2 WHERE singleton AND writer_protocol=1;
ALTER TABLE gateway_policy_generation ADD CONSTRAINT gateway_policy_min_protocol CHECK (writer_protocol >= 2);

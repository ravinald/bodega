-- An override one operator released alone under override_single_operator
-- (#465). quorum keeps the override_quorum in force at the release, which the
-- CHECK on it still holds to 2 or more; this column is what says the quorum
-- was not met and did not have to be. A row on file before this migration
-- was approved by a quorum.
ALTER TABLE overrides ADD COLUMN single_operator INTEGER NOT NULL DEFAULT 0;

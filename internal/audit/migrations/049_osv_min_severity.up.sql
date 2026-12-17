-- The severity floor for the OSV advisory action. An advisory rated below it
-- is recorded as warn rather than taking the row's action; '' is no floor,
-- which is every row written before this column existed.
ALTER TABLE osv_policy ADD COLUMN min_severity TEXT NOT NULL DEFAULT ''
    CHECK(min_severity IN ('','low','medium','high','critical'));

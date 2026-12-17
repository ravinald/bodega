-- A report whose component set is the same as the previous report in its
-- chain stores no component rows of its own: components_from names the
-- report that holds them, and 0 means the report holds its own.
-- components_sha256 is the hash of the set as reported, '' on every row
-- written before this migration, so the first report after it is stored
-- whole.
--
-- A reference always names the report holding the rows, never another
-- reference, so reading a report's components is one lookup.
ALTER TABLE inventory_reports ADD COLUMN components_sha256 TEXT NOT NULL DEFAULT '';
ALTER TABLE inventory_reports ADD COLUMN components_from INTEGER NOT NULL DEFAULT 0;
CREATE INDEX IF NOT EXISTS idx_inventory_reports_components_from ON inventory_reports(components_from);

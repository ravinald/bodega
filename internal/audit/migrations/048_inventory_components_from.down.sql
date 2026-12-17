-- Copy each referenced set onto the report that referenced it, in the order
-- the holder stored it, so no report loses its components with the column.
INSERT INTO inventory_components (report_id, ecosystem, name, version, path, digest_alg, digest, origin, purl)
SELECT r.id, c.ecosystem, c.name, c.version, c.path, c.digest_alg, c.digest, c.origin, c.purl
FROM inventory_reports r JOIN inventory_components c ON c.report_id = r.components_from
WHERE r.components_from <> 0
ORDER BY r.id, c.rowid;
DROP INDEX IF EXISTS idx_inventory_reports_components_from;
ALTER TABLE inventory_reports DROP COLUMN components_from;
ALTER TABLE inventory_reports DROP COLUMN components_sha256;

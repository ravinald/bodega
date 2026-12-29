-- An older binary reads a single-operator release as an override its quorum
-- approved, so it is rejected rather than left to apply under a rule the
-- binary cannot show. It stays in the audit trail.
UPDATE overrides SET state = 'rejected', decided_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
WHERE single_operator = 1 AND state <> 'rejected';

ALTER TABLE overrides DROP COLUMN single_operator;

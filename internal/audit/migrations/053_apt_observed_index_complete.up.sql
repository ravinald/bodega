-- complete marks an observed Packages file whose versions are all recorded.
-- A large index is recorded in several short write transactions, so other
-- writers are not held behind it, and its row is written first, to give its
-- members an index_id: until the last of those transactions sets complete, the
-- file counts as not yet read. Rows from before this migration were written in
-- one transaction with all their members.
ALTER TABLE apt_observed_indexes ADD COLUMN complete INTEGER NOT NULL DEFAULT 1;

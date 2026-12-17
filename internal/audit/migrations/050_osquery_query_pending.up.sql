-- query_pending marks a node bodega wants a report from now rather than at
-- its next scheduled snapshot: a node that has just enrolled, or one an
-- operator asked to refresh. The distributed read route hands such a node
-- the package query, and the result it writes back clears the mark. Nodes
-- enrolled before this migration report on their schedule as they did.
ALTER TABLE osquery_nodes ADD COLUMN query_pending INTEGER NOT NULL DEFAULT 0;

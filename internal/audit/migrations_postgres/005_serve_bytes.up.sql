-- The sink half of SQLite migration 047.
ALTER TABLE events ADD COLUMN IF NOT EXISTS bytes BIGINT;
ALTER TABLE events ADD COLUMN IF NOT EXISTS served_from TEXT;

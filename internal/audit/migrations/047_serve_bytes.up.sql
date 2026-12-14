-- What a serve_fetch handed the client, and where those bytes came from.
--
-- bytes is NULL on every row written before this migration and on every row
-- that is not a serve_fetch, so a sum over it can tell "not measured" from
-- "served nothing". served_from is cache_hit or cache_miss for an object the
-- proxy cache answered or filled, and empty for one served from the catalog.
ALTER TABLE events ADD COLUMN bytes INTEGER;
ALTER TABLE events ADD COLUMN served_from TEXT;

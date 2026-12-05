-- A browser session stands in for one bodega token. The browser holds a random
-- session id; this table holds only its HMAC under the server pepper, so a
-- copy of the database replays no session. method names how the session
-- started ('token' for a pasted bodega token) and takes new methods without a
-- schema change. A session ends at expires_at, or earlier when its token
-- expires or is deleted: the server joins api_tokens on every request.
CREATE TABLE IF NOT EXISTS web_sessions (
    id_hash    TEXT PRIMARY KEY,
    token_id   TEXT NOT NULL,
    method     TEXT NOT NULL CHECK(method <> ''),
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_web_sessions_expires ON web_sessions(expires_at);

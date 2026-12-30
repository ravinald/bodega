-- A per-name exemption from the name-similarity check (#468): one name in one
-- ecosystem, with the operator who exempted it and why. It is the reviewed,
-- named alternative to retaking the name baseline, and unlike an exact
-- allow-list rule it does not touch the admission mode, so exempting a name
-- in an ecosystem with no rules leaves it open.
--
-- pkg_key is the name under the check's normalization for the ecosystem,
-- which is what a lookup computes from the candidate; name is as typed.
CREATE TABLE IF NOT EXISTS name_similarity_exemptions (
    ecosystem  TEXT NOT NULL,
    pkg_key    TEXT NOT NULL,
    name       TEXT NOT NULL,
    reason     TEXT NOT NULL CHECK(reason <> ''),
    actor      TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    PRIMARY KEY (ecosystem, pkg_key)
);

-- The Version: and Label: of the newest Release recorded for each mirrored
-- codename (its apt_upstreams key), so the package read routes can show noble
-- as Ubuntu 24.04 from what the archive said rather than from a table bodega
-- would have to keep current. version is '' when that Release carries none.
CREATE TABLE IF NOT EXISTS apt_release_versions (
    codename     TEXT PRIMARY KEY,
    version      TEXT NOT NULL,
    label        TEXT NOT NULL,
    release_date TEXT NOT NULL
);

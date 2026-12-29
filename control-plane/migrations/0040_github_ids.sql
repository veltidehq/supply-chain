-- The CVE that each GitHub record of the Grype DB names (Story 6.8), so that a CVE and its GitHub ID ask the
-- same question. Derived from the Grype DB: the next read replaces every row, so there is no history.
CREATE TABLE feeds.github_ids (
    id text PRIMARY KEY CHECK (id <> ''),
    cve text NOT NULL CHECK (cve LIKE 'CVE-%'),
    CHECK (id <> cve)
);
CREATE INDEX github_ids_cve ON feeds.github_ids (cve);
COMMENT ON TABLE feeds.github_ids IS
    'The one CVE that a GitHub record names: derived from the Grype DB, not evidence.';

-- One row: the DB that the rows above are from, and since when the reads fail.
CREATE TABLE feeds.github_ids_read (
    only_row boolean PRIMARY KEY DEFAULT true CHECK (only_row),
    db_version text,
    read_at timestamptz,
    -- The first failure since the last success, with the reason of the last one.
    failed_at timestamptz,
    failure text,
    CHECK ((db_version IS NULL) = (read_at IS NULL)),
    CHECK ((failed_at IS NULL) = (failure IS NULL))
);
INSERT INTO feeds.github_ids_read DEFAULT VALUES;
COMMENT ON TABLE feeds.github_ids_read IS 'State of the read of the GitHub records: operational, not evidence.';

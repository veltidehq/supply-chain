-- Stored exports (Story 6.5, FR19): the record of each file, written with its ledger entry `export.created`.
-- Rows are only inserted.
CREATE SCHEMA exports;
CREATE TABLE exports.exports (
    -- The ID in the entry's subject, `export:<id>`, and in the file.
    id uuid PRIMARY KEY,
    -- The ledger entry's ID and `seq`; the seq orders the exports, whatever the clock said.
    entry_id uuid NOT NULL UNIQUE,
    entry_seq bigint NOT NULL UNIQUE,
    view text NOT NULL CHECK (view IN ('exposure', 'findings', 'software')),
    format text NOT NULL CHECK (format IN ('csv', 'json', 'pdf')),
    -- What it is of, in words.
    title text NOT NULL CHECK (title <> ''),
    -- The question or the filters, the order and the paper.
    asked jsonb NOT NULL,
    row_count bigint NOT NULL CHECK (row_count >= 0),
    caveats text[] NOT NULL,
    -- The file is the object `sha256/<hex>`.
    digest text NOT NULL CHECK (digest ~ '^sha256:[0-9a-f]{64}$'),
    size_bytes bigint NOT NULL CHECK (size_bytes > 0),
    -- `user:<id>`, the actor of the ledger entry, and the user name at that time.
    made_by text NOT NULL CHECK (made_by <> ''),
    user_name text NOT NULL CHECK (user_name <> ''),
    made_at timestamptz NOT NULL,
    CHECK (format <> 'pdf' OR view = 'exposure')
);
SELECT evidence.enable_history('exports.exports'::regclass);

-- The fleet's licence policy and the licence findings that it gives (Story 7.3).

-- Append-only: each change is the next version. No row: version 0, empty lists, unlisted `ignore`, unknown `warning`.
CREATE TABLE license.policies (
    version bigint PRIMARY KEY CHECK (version > 0),
    -- SPDX IDs and expressions in their normal form (`license::policy::normal`), sorted.
    allow text[] NOT NULL,
    deny text[] NOT NULL,
    unlisted text NOT NULL CHECK (unlisted IN ('violation', 'warning', 'ignore')),
    "unknown" text NOT NULL CHECK ("unknown" IN ('violation', 'warning', 'ignore')),
    changed_at timestamptz NOT NULL,
    -- The user name of the admin who saved it.
    changed_by text NOT NULL CHECK (changed_by <> '')
);
SELECT evidence.enable_history('license.policies'::regclass);

-- The version that last judged this result; NULL for a failure and until the first judgement. From then on
-- `unknown_count` also counts by it: an own licence that an entry names is not unknown.
ALTER TABLE license.evaluations
    ADD COLUMN policy_version bigint CHECK (policy_version >= 0),
    ADD CHECK (policy_version IS NULL OR status = 'done');
ALTER TABLE license.evaluations_history ADD COLUMN policy_version bigint;

-- NOTE: no unique key, for the reason in 0041. Not in `scan.findings`: its triggers feed the exposure graph.
CREATE TABLE license.findings (
    artifact_id uuid NOT NULL,
    source text NOT NULL,
    name text NOT NULL CHECK (name <> ''),
    version text NOT NULL,
    package_type text NOT NULL,
    purl text NOT NULL,
    kind text NOT NULL CHECK (kind IN ('license_violation', 'license_warning')),
    -- The stored value; '' for all unknown licences of the package together.
    license text NOT NULL,
    rule text NOT NULL CHECK (rule IN ('denied', 'unlisted', 'unknown')),
    -- The deny entry, or the licence that is on neither list.
    rule_license text CHECK (rule_license <> ''),
    -- The version that first gave this finding.
    policy_version bigint NOT NULL CHECK (policy_version >= 0),
    CHECK ((rule = 'unknown') = (rule_license IS NULL)),
    CHECK ((rule = 'unknown') = (license = '')),
    FOREIGN KEY (artifact_id, source) REFERENCES license.evaluations (artifact_id, source) ON DELETE CASCADE
);
CREATE INDEX findings_evaluation ON license.findings (artifact_id, source);
SELECT evidence.enable_history('license.findings'::regclass);

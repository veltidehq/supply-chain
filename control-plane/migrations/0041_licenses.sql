-- The licences that Grant found in each stored SBOM (Story 7.1), and their work in the pipeline backlog.
CREATE SCHEMA license;
COMMENT ON SCHEMA license IS 'License: Grant evaluations of stored SBOMs (Story 7.1).';

-- One row per artifact; it answers for its `sbom_digest` only, so after a new SBOM it no longer counts.
CREATE TABLE license.evaluations (
    artifact_id uuid PRIMARY KEY REFERENCES inventory.artifacts (id),
    status text NOT NULL CHECK (status IN ('done', 'failed')),
    -- The SBOM that Grant read, also of a failure.
    sbom_digest text NOT NULL CHECK (sbom_digest ~ '^sha256:[0-9a-f]{64}$'),
    grant_version text CHECK (grant_version <> ''),
    -- Distinct packages, as the packages list counts them.
    package_count integer CHECK (package_count >= 0),
    -- Those without a licence, or with one that is not in the SPDX list.
    unknown_count integer CHECK (unknown_count >= 0),
    -- Grant's whole output, content-addressed (ARCH32).
    output_key text CHECK (output_key ~ '^sha256/[0-9a-f]{64}$'),
    evaluated_at timestamptz,
    failure_reason text,
    failed_at timestamptz,
    CHECK (unknown_count <= package_count),
    CHECK (status <> 'done' OR (grant_version IS NOT NULL AND package_count IS NOT NULL
        AND unknown_count IS NOT NULL AND output_key IS NOT NULL AND evaluated_at IS NOT NULL
        AND failure_reason IS NULL AND failed_at IS NULL)),
    CHECK (status = 'done' OR (failure_reason IS NOT NULL AND failed_at IS NOT NULL))
);
SELECT evidence.enable_history('license.evaluations'::regclass);

-- NOTE: no unique key, since a long name, version and purl do not fit one btree entry.
CREATE TABLE license.package_licenses (
    artifact_id uuid NOT NULL REFERENCES license.evaluations (artifact_id) ON DELETE CASCADE,
    name text NOT NULL CHECK (name <> ''),
    version text NOT NULL,
    package_type text NOT NULL,
    -- '' when the package has none.
    purl text NOT NULL,
    -- `[{"value": "MPL-2.0 AND MIT", "spdx": true}]`, sorted; empty when none was found.
    licenses jsonb NOT NULL CHECK (jsonb_typeof(licenses) = 'array')
);
COMMENT ON TABLE license.package_licenses IS
    'Licences per package: not evidence; rebuildable from the stored SBOM and Grant output, whose digests are in the ledger.';
CREATE INDEX package_licenses_artifact ON license.package_licenses (artifact_id);

-- As in 0013, with the stage `license`: it runs beside the scan, so each SBOM leads to one of both, and the
-- pipeline ends with the last of the three.
CREATE OR REPLACE FUNCTION scan.backlog()
RETURNS TABLE (stage text, queued bigint, running bigint, failed bigint, completed_recently bigint,
    estimate interval, pipeline_estimate interval)
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
WITH stages (stage, kind, position) AS (
    VALUES ('enumeration', 'inventory.enumerate', 1), ('sbom', 'inventory.sbom', 2),
        ('scan', 'scan.artifact', 3), ('license', 'license.artifact', 4)
), counts AS (
    SELECT s.stage, s.position,
        count(j.id) FILTER (WHERE j.state IN ('available', 'pending', 'scheduled')) AS queued,
        count(j.id) FILTER (WHERE j.state = 'running') AS running,
        count(j.id) FILTER (WHERE j.state = 'retryable') AS failed,
        count(j.id) FILTER (WHERE j.state = 'completed') AS completed_recently,
        -- The rate's window: from the earliest attempt of those completions, at most 15 min.
        extract(epoch FROM least(now() - min(j.attempted_at) FILTER (WHERE j.state = 'completed'),
            interval '15 minutes'))::float8 AS window_seconds
    FROM stages s
    LEFT JOIN river.river_job j ON j.kind = s.kind
        AND (j.state IN ('available', 'pending', 'scheduled', 'running', 'retryable')
            OR (j.state = 'completed' AND j.finalized_at > now() - interval '15 minutes'))
    GROUP BY s.stage, s.position
), remaining AS (
    -- Enumeration finds work of unknown size, so it has no estimate.
    SELECT c.*, CASE
            WHEN c.stage = 'sbom' THEN c.queued + c.running
            WHEN c.stage IN ('scan', 'license') THEN c.queued + c.running
                + (SELECT b.queued + b.running FROM counts b WHERE b.stage = 'sbom')
        END AS work
    FROM counts c
), estimates AS (
    SELECT r.*, CASE
            WHEN r.work IS NULL THEN NULL
            WHEN r.work = 0 THEN interval '0'
            WHEN r.completed_recently = 0 THEN NULL
            ELSE make_interval(secs => r.work * r.window_seconds / r.completed_recently)
        END AS estimate
    FROM remaining r
)
SELECT e.stage, e.queued, e.running, e.failed, e.completed_recently, e.estimate,
    CASE WHEN count(e.estimate) FILTER (WHERE e.stage <> 'enumeration') OVER () = 3
        THEN max(e.estimate) FILTER (WHERE e.stage <> 'enumeration') OVER ()
    END AS pipeline_estimate
FROM estimates e
ORDER BY e.position
$$;

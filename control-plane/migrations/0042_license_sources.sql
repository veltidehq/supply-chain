-- Licence results by source (Story 7.2): the stored SBOM, the image itself or an uploaded filesystem, the
-- setting that chooses one, and software of the type `filesystem`.

-- One row per artifact and source. History tables have no CHECKs (0014), so they get only the column.
ALTER TABLE license.package_licenses DROP CONSTRAINT package_licenses_artifact_id_fkey;
ALTER TABLE license.evaluations
    ADD COLUMN source text NOT NULL DEFAULT 'sbom' CHECK (source IN ('sbom', 'image', 'filesystem')),
    DROP CONSTRAINT evaluations_pkey,
    ADD PRIMARY KEY (artifact_id, source);
ALTER TABLE license.evaluations_history ADD COLUMN source text NOT NULL DEFAULT 'sbom';

DROP INDEX license.package_licenses_artifact;
ALTER TABLE license.package_licenses
    ADD COLUMN source text NOT NULL DEFAULT 'sbom',
    -- False: Grant left the package out, so its licences are unknown and not absent.
    ADD COLUMN listed boolean NOT NULL DEFAULT true,
    -- False: only this reading found the package; the stored SBOM does not have it.
    ADD COLUMN in_sbom boolean NOT NULL DEFAULT true,
    ADD CHECK (listed OR licenses = '[]'::jsonb),
    ADD CHECK (listed OR in_sbom),
    ADD FOREIGN KEY (artifact_id, source) REFERENCES license.evaluations (artifact_id, source) ON DELETE CASCADE;
CREATE INDEX package_licenses_evaluation ON license.package_licenses (artifact_id, source);

-- The fleet's setting, append-only: each change is the next version. No row: `sbom`.
CREATE TABLE license.source_settings (
    version bigint PRIMARY KEY CHECK (version > 0),
    source text NOT NULL CHECK (source IN ('sbom', 'image')),
    changed_at timestamptz NOT NULL,
    -- The user name of the admin who saved it.
    changed_by text NOT NULL CHECK (changed_by <> '')
);
SELECT evidence.enable_history('license.source_settings'::regclass);

-- NULL: the fleet's setting. `uploads` is the one built-in connection of the uploaded filesystems, which the
-- first upload makes: software without a connection is out of scope.
ALTER TABLE inventory.connections
    DROP CONSTRAINT connections_kind_check,
    ADD CONSTRAINT connections_kind_check
        CHECK (kind IN ('registry', 'npm', 'pypi', 'maven', 'cargo', 'go', 'uploads')),
    DROP CONSTRAINT connections_url_check,
    ADD CONSTRAINT connections_url_check
        CHECK (CASE WHEN kind = 'uploads' THEN url = 'uploads' ELSE url ~ '^https?://' END),
    ADD COLUMN license_source text CHECK (license_source IN ('sbom', 'image')),
    ADD CONSTRAINT connections_license_source_kind_check
        CHECK (license_source IS NULL OR kind = 'registry');
ALTER TABLE inventory.connections_history ADD COLUMN license_source text;
CREATE UNIQUE INDEX connections_one_uploads ON inventory.connections (kind) WHERE kind = 'uploads';

ALTER TABLE inventory.artifacts
    DROP CONSTRAINT artifacts_artifact_type_check,
    ADD CONSTRAINT artifacts_artifact_type_check
        CHECK (artifact_type IN ('image', 'package', 'oci_artifact', 'filesystem'));

-- NOTE: the only place with the rule of the result that counts: the image's own while its connection's setting
-- is `image` and the registry still lists it, else the SBOM's.
CREATE VIEW license.current_sources AS
SELECT a.id AS artifact_id,
    CASE WHEN a.artifact_type = 'image' AND a.removed_at IS NULL AND c.kind = 'registry'
        AND coalesce(c.license_source,
            (SELECT s.source FROM license.source_settings s ORDER BY s.version DESC LIMIT 1)) = 'image'
        THEN 'image' ELSE 'sbom' END AS source
FROM inventory.artifacts a LEFT JOIN inventory.connections c ON c.id = a.connection_id;

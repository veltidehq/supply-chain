-- The questions of `perf:blast-radius` (Story 6.7), chosen from the evaluated fleet, as one JSON object: the size of
-- the fleet, for each question its text and the software and findings that its answer must have, and a vendor's statements.
SET jit = off;
WITH fleet AS MATERIALIZED (
    SELECT a.id, a.digest FROM inventory.artifacts a JOIN scan.scans s ON s.artifact_id = a.id AND s.status = 'done'
    WHERE a.removed_at IS NULL AND a.connection_id IS NOT NULL
), found AS MATERIALIZED (
    SELECT f.artifact_id, f.vulnerability_id, f.aliases, f.package_name, f.package_version, f.package_type
    FROM scan.findings f JOIN fleet ON fleet.id = f.artifact_id
), named AS MATERIALIZED (
    -- `whole` and `short` as `question.rs` compares a version: without a leading v, and without its epoch.
    SELECT p.*, regexp_replace(version, '^[vV](?=[0-9])', '') AS whole,
        regexp_replace(regexp_replace(version, '^[0-9]+:', ''), '^[vV](?=[0-9])', '') AS short,
        CASE WHEN type = 'python' THEN regexp_replace(lower(name), '[-_.]+', '-', 'g') END AS python
    FROM (SELECT p.artifact_id, p.name, p.version, p.package_type AS type
        FROM inventory.sbom_packages p JOIN fleet ON fleet.id = p.artifact_id
        UNION SELECT artifact_id, package_name, package_version, package_type FROM found) AS p
), askable AS MATERIALIZED (
    -- Only names and versions that the form `name@version` takes.
    SELECT *, substring(short FROM '^[0-9]+') AS major FROM named
    WHERE name ~ '^[A-Za-z0-9][A-Za-z0-9._+/-]*$' AND short ~ '^[0-9]([A-Za-z0-9.+~_-]*[A-Za-z0-9])?$'
        AND short !~* '(^|\.)x?(\.|$)'
), package AS (
    SELECT min(name) AS name, lower(short) AS version FROM askable GROUP BY lower(name), lower(short)
    ORDER BY count(DISTINCT artifact_id) DESC, lower(name), lower(short) LIMIT 1
), of_package AS (
    SELECT n.* FROM named n JOIN package p ON lower(p.version) IN (lower(n.whole), lower(n.short))
        AND (lower(n.name) = lower(p.name) OR n.python = regexp_replace(lower(p.name), '[-_.]+', '-', 'g'))
), range AS (
    SELECT min(name) AS name, major FROM askable GROUP BY lower(name), major HAVING count(DISTINCT version) >= 2
    ORDER BY count(DISTINCT artifact_id) DESC, lower(name), major LIMIT 1
), of_range AS (
    SELECT n.* FROM named n JOIN range r ON substring(n.short FROM '^[0-9]+') = r.major
        AND (lower(n.name) = lower(r.name) OR n.python = regexp_replace(lower(r.name), '[-_.]+', '-', 'g'))
), spread AS MATERIALIZED (
    SELECT vulnerability_id AS id, count(DISTINCT artifact_id) AS images FROM found
    WHERE vulnerability_id ~ '^CVE-[0-9]{4}-[0-9]{4,}$' GROUP BY 1
), vulnerability AS (
    (SELECT 'rare vulnerability' AS question, id FROM spread ORDER BY images, id LIMIT 1) UNION ALL
    (SELECT 'widest vulnerability', id FROM spread ORDER BY images DESC, id LIMIT 1)
), ids AS (
    -- The IDs that share a record with it: a record of several CVEs joins none (`aliases.rs`).
    SELECT v.question, v.id, array_agg(DISTINCT alias) AS all_ids FROM vulnerability v
    CROSS JOIN LATERAL (SELECT ARRAY[v.id] AS names UNION ALL
        SELECT aliases FROM found WHERE aliases @> ARRAY[v.id] UNION ALL
        SELECT keys FROM enrichment.osv_records WHERE keys @> ARRAY[v.id] AND withdrawn IS NULL) AS record
    CROSS JOIN LATERAL unnest(record.names) AS alias
    WHERE (SELECT count(*) FROM unnest(record.names) AS one WHERE one LIKE 'CVE-%') <= 1
    GROUP BY v.question, v.id
), of_vulnerability AS (
    SELECT ids.question, ids.id, f.* FROM ids JOIN found f ON f.aliases && ids.all_ids
        AND (ids.id = ANY (f.aliases) OR NOT EXISTS (SELECT 1 FROM unnest(f.aliases) AS one WHERE one LIKE 'CVE-%'))
), image AS (
    SELECT digest FROM fleet JOIN found ON found.artifact_id = fleet.id
    GROUP BY fleet.id, digest ORDER BY count(*) DESC, digest LIMIT 1
), of_image AS (
    SELECT fleet.id AS artifact_id, f.vulnerability_id, f.package_type, f.package_name, f.package_version
    FROM fleet JOIN image USING (digest) LEFT JOIN found f ON f.artifact_id = fleet.id
), asked AS (
    SELECT 1 AS place, 'package' AS name, (SELECT name || '@' || version FROM package) AS text,
        (SELECT count(DISTINCT artifact_id) FROM of_package) AS software,
        (SELECT count(DISTINCT (f.vulnerability_id, f.package_type, f.package_name, f.package_version)) FROM found f
            JOIN of_package p ON (p.artifact_id, p.type, p.name, p.version) = (f.artifact_id, f.package_type, f.package_name, f.package_version)) AS findings
    UNION ALL
    SELECT CASE question WHEN 'rare vulnerability' THEN 2 ELSE 5 END, question, id, count(DISTINCT artifact_id),
        count(DISTINCT (vulnerability_id, package_type, package_name, package_version))
    FROM of_vulnerability GROUP BY question, id
    UNION ALL
    SELECT 3, 'version range', (SELECT name || '@' || major || '.x' FROM range),
        (SELECT count(DISTINCT artifact_id) FROM of_range),
        (SELECT count(DISTINCT (f.vulnerability_id, f.package_type, f.package_name, f.package_version)) FROM found f
            JOIN of_range p ON (p.artifact_id, p.type, p.name, p.version) = (f.artifact_id, f.package_type, f.package_name, f.package_version))
    UNION ALL
    -- Known to the Grype DB: an unknown ID answers 422, which the run counts as an error.
    SELECT 4, 'no match', (SELECT id FROM unnest(ARRAY['CVE-2021-44228', 'CVE-2022-22965',
        'CVE-2022-42889', 'CVE-2019-10744']) WITH ORDINALITY AS known (id, n)
        WHERE NOT EXISTS (SELECT 1 FROM scan.findings f WHERE f.aliases @> ARRAY[known.id]) ORDER BY n LIMIT 1), 0, 0
    UNION ALL
    SELECT 6, 'largest image', (SELECT digest FROM image), count(DISTINCT artifact_id),
        count(DISTINCT (vulnerability_id, package_type, package_name, package_version)) FILTER (WHERE vulnerability_id IS NOT NULL)
    FROM of_image
), running AS (
    SELECT k.cluster_id, k.digest FROM agentgw.containers k JOIN agentgw.clusters c ON c.id = k.cluster_id
    WHERE k.ended_at IS NULL AND c.revoked_at IS NULL
)
SELECT jsonb_build_object(
    'fleet', jsonb_build_object('images', (SELECT count(*) FROM fleet),
        'clusters', (SELECT count(DISTINCT cluster_id) FROM running), 'containers', (SELECT count(*) FROM running),
        'running', (SELECT count(*) FROM fleet WHERE digest IN (SELECT digest FROM running))),
    -- What a vendor says: a statement for each vulnerability of the image with the most findings.
    'statements', (SELECT jsonb_agg(jsonb_build_object('id', id, 'purl', purl) ORDER BY id) FROM (SELECT f.vulnerability_id AS id,
        min(split_part(f.purl, '?', 1)) AS purl FROM scan.findings f JOIN of_image i USING (artifact_id) WHERE f.purl IS NOT NULL
        GROUP BY f.vulnerability_id) AS named),
    'questions', (SELECT jsonb_agg(jsonb_build_object('name', name, 'text', text, 'software', software,
        'findings', findings) ORDER BY place) FROM asked));

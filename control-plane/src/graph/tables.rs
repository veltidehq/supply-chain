//! What the graph must hold: one SELECT over the relational tables for each vertex and edge kind. The
//! rebuild, the update and the check all use these. `only` adds a condition (`AND …`) or is empty.

use crate::{
    enrichment::records::IN_SCOPE,
    inventory::{COPY, links},
};

/// Columns: `id`, `properties`.
pub fn artifacts(only: &str) -> String {
    format!(
        "SELECT a.id, jsonb_build_object('id', a.id, 'digest', a.digest, 'repository', a.repository, \
         'type', a.artifact_type) AS properties FROM inventory.artifacts a WHERE {IN_SCOPE} {only}"
    )
}

/// The packages of each artifact `a`: those of its SBOM and those that only a finding names.
/// Columns: `artifact_id`, `name`, `version`, `type`, `properties` (the key IDs of its findings).
pub fn contains(only: &str) -> String {
    format!(
        "SELECT artifact_id, name, version, type, jsonb_build_object('vulnerabilities', \
         coalesce(jsonb_agg(DISTINCT cve COLLATE \"C\") FILTER (WHERE cve IS NOT NULL), '[]')) AS properties \
         FROM (SELECT a.id AS artifact_id, p.name, p.version, p.package_type AS type, NULL AS cve \
         FROM inventory.sbom_packages p JOIN inventory.artifacts a ON a.id = p.artifact_id \
         WHERE {IN_SCOPE} {only} UNION ALL \
         SELECT a.id, f.package_name, f.package_version, f.package_type, f.vulnerability_id \
         FROM scan.findings f JOIN inventory.artifacts a ON a.id = f.artifact_id \
         WHERE {IN_SCOPE} {only}) named GROUP BY artifact_id, name, version, type"
    )
}

/// The packages that the artifacts `a` contain. Columns: `name`, `version`, `type`, `properties`.
pub fn packages(only: &str) -> String {
    format!(
        "SELECT DISTINCT name, version, type, \
         jsonb_build_object('name', name, 'version', version, 'type', type) AS properties FROM (\
         SELECT p.name, p.version, p.package_type AS type FROM inventory.sbom_packages p \
         JOIN inventory.artifacts a ON a.id = p.artifact_id WHERE {IN_SCOPE} {only} UNION ALL \
         SELECT f.package_name, f.package_version, f.package_type FROM scan.findings f \
         JOIN inventory.artifacts a ON a.id = f.artifact_id WHERE {IN_SCOPE} {only}) named"
    )
}

/// One row per key ID, with the union of the aliases of its findings `f`. Columns: `id`, `properties`.
pub fn cves(only: &str) -> String {
    format!(
        "SELECT id, jsonb_build_object('id', id, 'aliases', \
         jsonb_agg(DISTINCT alias COLLATE \"C\")) AS properties FROM (\
         SELECT DISTINCT f.vulnerability_id AS id, f.aliases FROM scan.findings f \
         JOIN inventory.artifacts a ON a.id = f.artifact_id WHERE {IN_SCOPE} {only}) found \
         CROSS JOIN LATERAL unnest(aliases) AS alias GROUP BY id"
    )
}

/// The packages that a key ID affects somewhere. Columns: `cve`, `name`, `version`, `type`.
/// NOTE: a query for the affected software must also ask for the key ID in `CONTAINS.vulnerabilities`:
/// other software can have the same package without the finding.
pub fn affects(only: &str) -> String {
    format!(
        "SELECT DISTINCT f.vulnerability_id AS cve, f.package_name AS name, \
         f.package_version AS version, f.package_type AS type FROM scan.findings f \
         JOIN inventory.artifacts a ON a.id = f.artifact_id WHERE {IN_SCOPE} {only}"
    )
}

/// The clusters `cl` that are not revoked, also those without a container. Columns: `id`, `properties`.
pub fn clusters(only: &str) -> String {
    format!(
        "SELECT cl.id, jsonb_build_object('id', cl.id, 'name', cl.name) AS properties \
         FROM agentgw.clusters cl WHERE cl.revoked_at IS NULL {only}"
    )
}

/// The places with a copy, also of an unmatched digest.
/// Columns: `cluster_id`, `namespace`, `kind`, `name`, `properties`.
pub fn workloads(only: &str) -> String {
    format!(
        "SELECT DISTINCT k.cluster_id, k.namespace, k.workload_kind AS kind, k.workload_name AS name, \
         jsonb_build_object('cluster_id', k.cluster_id, 'namespace', k.namespace, \
         'kind', k.workload_kind, 'name', k.workload_name) AS properties \
         FROM agentgw.containers k JOIN agentgw.clusters cl ON cl.id = k.cluster_id WHERE {COPY} {only}"
    )
}

/// Where the images `a` run. Columns: `artifact_id`, `cluster_id`, `namespace`, `kind`, `name`,
/// `properties` (the copies).
pub fn runs(only: &str) -> String {
    format!(
        "SELECT a.id AS artifact_id, k.cluster_id, k.namespace, k.workload_kind AS kind, \
         k.workload_name AS name, jsonb_build_object('copies', count(*)) AS properties \
         FROM agentgw.containers k JOIN agentgw.clusters cl ON cl.id = k.cluster_id \
         JOIN inventory.artifacts a ON {} WHERE {COPY} {only} \
         GROUP BY a.id, k.cluster_id, k.namespace, k.workload_kind, k.workload_name",
        links("a", "k.digest")
    )
}

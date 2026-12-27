//! Applies every waiting change of the transaction's snapshot to the graph: finds what the changes
//! touch, deletes it from the graph and inserts it again from the relational tables.

use sqlx::{AssertSqlSafe, PgConnection};
use uuid::Uuid;

use super::{
    tables,
    write::{self, LISTED, PACKAGE, Part, WORKLOAD, is, property},
};

/// The changes of the outbox, each key once.
#[derive(Debug, sqlx::FromRow)]
struct Changes {
    rows: i64,
    artifacts: Vec<Uuid>,
    clusters: Vec<Uuid>,
    /// A JSON array of the key properties of workloads.
    workloads: String,
}

/// SQL: the property of the vertex `v` is one of the array `values`.
fn any(name: &str, values: &str) -> String {
    format!("{} = ANY ({values}::text[])", property("v", name))
}

/// Takes the waiting changes; the deleted rows are exactly those that the snapshot sees.
const TAKE: &str = "WITH taken AS (DELETE FROM graph.changes RETURNING *) SELECT count(*) AS rows, \
     coalesce(array_agg(DISTINCT artifact_id) FILTER (WHERE artifact_id IS NOT NULL), '{}') AS artifacts, \
     coalesce(array_agg(DISTINCT cluster_id) FILTER (WHERE cluster_id IS NOT NULL \
         AND workload_name IS NULL), '{}') AS clusters, \
     coalesce(jsonb_agg(DISTINCT jsonb_build_object('cluster_id', cluster_id, 'namespace', namespace, \
         'kind', workload_kind, 'name', workload_name)) FILTER (WHERE workload_name IS NOT NULL), \
         '[]')::text AS workloads FROM taken";

/// Applies the waiting changes and gives their number.
/// NOTE: all of them at once: `Cve` and `Package` are shared, so a part of them could copy a finding
/// that a change still waiting has already removed, and nothing would remove that copy.
pub async fn waiting(sql: &mut PgConnection) -> Result<i64, sqlx::Error> {
    let changes: Changes = sqlx::query_as(TAKE).fetch_one(&mut *sql).await?;
    if changes.rows == 0 {
        return Ok(0);
    }
    let workloads = with_clusters(sql, &changes).await?;
    // Both read the graph as it is before the delete.
    let cves = outdated(sql, &changes.artifacts).await?;
    let packages = contained(sql, &changes.artifacts).await?;
    let old = present(sql, &changes, &workloads, &cves).await?;
    write::delete(sql, &old).await?;
    let part = Part {
        artifacts: Some(&changes.artifacts),
        cves: Some(&cves),
        clusters: Some(&changes.clusters),
        workloads: Some(&workloads),
    };
    write::insert(sql, part).await?;
    drop_unused(sql, &packages).await?;
    Ok(changes.rows)
}

/// The changed workloads, and every workload of a changed cluster in the graph and in the tables.
async fn with_clusters(sql: &mut PgConnection, changes: &Changes) -> Result<String, sqlx::Error> {
    if changes.clusters.is_empty() {
        return Ok(changes.workloads.clone());
    }
    let statement = format!(
        "SELECT coalesce(jsonb_agg(DISTINCT w), '[]')::text FROM (\
         SELECT jsonb_array_elements($1::jsonb) AS w \
         UNION ALL SELECT v.properties::jsonb FROM supply_chain.\"Workload\" v WHERE {} \
         UNION ALL SELECT properties FROM ({}) t) every",
        any("cluster_id", "$2::uuid[]"),
        tables::workloads("AND cl.id = ANY ($2::uuid[])")
    );
    sqlx::query_scalar(AssertSqlSafe(statement))
        .persistent(false)
        .bind(&changes.workloads)
        .bind(&changes.clusters)
        .fetch_one(sql)
        .await
}

/// The key IDs whose vertex or `AFFECTS` edges the findings of `artifacts` no longer give: a finding
/// that went, other aliases, or one that the graph does not have. A key ID that an artifact only
/// confirms is left out, so a scan does not rewrite what many artifacts share: when the aliases of its
/// finding are those of the vertex, their union cannot be smaller.
async fn outdated(sql: &mut PgConnection, artifacts: &[Uuid]) -> Result<Vec<String>, sqlx::Error> {
    if artifacts.is_empty() {
        return Ok(Vec::new());
    }
    let of = "AND a.id = ANY ($1::uuid[])";
    let statement = format!(
        "WITH found AS MATERIALIZED (SELECT DISTINCT a.id::text AS artifact_id, f.vulnerability_id AS cve, \
         f.aliases, f.package_name AS name, f.package_version AS version, f.package_type AS type \
         FROM scan.findings f JOIN inventory.artifacts a ON a.id = f.artifact_id WHERE {} {of}) \
         SELECT cve FROM (SELECT {}, cve, {}, {}, {} FROM supply_chain.\"Artifact\" v \
         JOIN supply_chain.\"CONTAINS\" r ON r.start_id = v.id \
         JOIN supply_chain.\"Package\" p ON p.id = r.end_id \
         CROSS JOIN LATERAL jsonb_array_elements_text(CASE jsonb_typeof(r.properties::jsonb -> \
         'vulnerabilities') WHEN 'array' THEN r.properties::jsonb -> 'vulnerabilities' ELSE '[]' END) AS cve \
         WHERE {} EXCEPT SELECT artifact_id, cve, name, version, type FROM found) gone \
         UNION SELECT cve FROM found WHERE NOT EXISTS (SELECT 1 FROM supply_chain.\"Cve\" c \
         WHERE {cve} = found.cve AND c.properties::jsonb -> 'aliases' = to_jsonb(found.aliases)) \
         UNION SELECT cve FROM found WHERE NOT EXISTS (SELECT 1 FROM supply_chain.\"Cve\" c \
         JOIN supply_chain.\"AFFECTS\" r ON r.start_id = c.id \
         JOIN supply_chain.\"Package\" p ON p.id = r.end_id WHERE {cve} = found.cve AND {})",
        crate::enrichment::records::IN_SCOPE,
        property("v", "id"),
        property("p", "name"),
        property("p", "version"),
        property("p", "type"),
        any("id", "$1::uuid[]"),
        is("p", PACKAGE, "found"),
        cve = property("c", "id")
    );
    sqlx::query_scalar(AssertSqlSafe(statement))
        .persistent(false)
        .bind(artifacts)
        .fetch_all(sql)
        .await
}

/// The graph IDs of the packages that `artifacts` contain.
async fn contained(sql: &mut PgConnection, artifacts: &[Uuid]) -> Result<Vec<String>, sqlx::Error> {
    if artifacts.is_empty() {
        return Ok(Vec::new());
    }
    let statement = format!(
        "SELECT DISTINCT r.end_id::text FROM supply_chain.\"Artifact\" v \
         JOIN supply_chain.\"CONTAINS\" r ON r.start_id = v.id WHERE {}",
        any("id", "$1::uuid[]")
    );
    sqlx::query_scalar(AssertSqlSafe(statement))
        .persistent(false)
        .bind(artifacts)
        .fetch_all(sql)
        .await
}

/// The graph IDs of the vertices that the update replaces.
async fn present(
    sql: &mut PgConnection,
    changes: &Changes,
    workloads: &str,
    cves: &[String],
) -> Result<Vec<String>, sqlx::Error> {
    let statement = format!(
        "SELECT v.id::text FROM supply_chain.\"Workload\" v JOIN {LISTED} ON {} \
         UNION ALL SELECT v.id::text FROM supply_chain.\"Artifact\" v WHERE {} \
         UNION ALL SELECT v.id::text FROM supply_chain.\"Cluster\" v WHERE {} \
         UNION ALL SELECT v.id::text FROM supply_chain.\"Cve\" v WHERE {}",
        is("v", WORKLOAD, "w"),
        any("id", "$2::uuid[]"),
        any("id", "$3::uuid[]"),
        any("id", "$4::text[]")
    );
    sqlx::query_scalar(AssertSqlSafe(statement))
        .persistent(false)
        .bind(workloads)
        .bind(&changes.artifacts)
        .bind(&changes.clusters)
        .bind(cves)
        .fetch_all(sql)
        .await
}

/// Deletes those of `packages` that no artifact contains now; no finding is on them either.
async fn drop_unused(sql: &mut PgConnection, packages: &[String]) -> Result<(), sqlx::Error> {
    if packages.is_empty() {
        return Ok(());
    }
    sqlx::query(
        "DELETE FROM supply_chain.\"Package\" p USING (SELECT x::graphid AS id \
         FROM unnest($1::text[]) AS x) old WHERE p.id = old.id \
         AND NOT EXISTS (SELECT 1 FROM supply_chain.\"CONTAINS\" r WHERE r.end_id = old.id)",
    )
    .persistent(false)
    .bind(packages)
    .execute(sql)
    .await?;
    Ok(())
}

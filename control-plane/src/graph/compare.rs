//! The differences between the graph and the relational tables: for each label, the rows that only one
//! of them has. An edge without one of its vertices has a NULL key, so it is always a difference.

use sqlx::{AssertSqlSafe, PgConnection};

use super::{
    tables,
    write::{PACKAGE, WORKLOAD, property},
};

/// The number of differences of each label that has one.
pub async fn differences(sql: &mut PgConnection) -> Result<Vec<(&'static str, i64)>, sqlx::Error> {
    let mut found = Vec::new();
    for (label, expected, drawn) in labels() {
        let statement = format!(
            "WITH expected AS MATERIALIZED ({expected}), drawn AS MATERIALIZED ({drawn}) \
             SELECT (SELECT count(*) FROM (TABLE expected EXCEPT ALL TABLE drawn) missing) \
             + (SELECT count(*) FROM (TABLE drawn EXCEPT ALL TABLE expected) extra)"
        );
        let count: i64 = sqlx::query_scalar(AssertSqlSafe(statement))
            .fetch_one(&mut *sql)
            .await?;
        if count > 0 {
            found.push((label, count));
        }
    }
    Ok(found)
}

/// Each label with its rows from the tables and from the graph, in the same columns.
fn labels() -> [(&'static str, String, String); 8] {
    let vertex = |label: &str| format!("SELECT properties::jsonb FROM supply_chain.\"{label}\"");
    let properties = |rows: String| format!("SELECT properties FROM ({rows}) r");
    let key = |vertex: &str, names: &[&str]| {
        let columns = names.iter().map(|name| property(vertex, name));
        columns.collect::<Vec<_>>().join(", ")
    };
    let (start, end) = (property("s", "id"), property("e", "id"));
    let package = key("e", PACKAGE);
    [
        ("Cve", properties(tables::cves("")), vertex("Cve")),
        (
            "Package",
            properties(tables::packages("")),
            vertex("Package"),
        ),
        (
            "Artifact",
            properties(tables::artifacts("")),
            vertex("Artifact"),
        ),
        (
            "Workload",
            properties(tables::workloads("")),
            vertex("Workload"),
        ),
        (
            "Cluster",
            properties(tables::clusters("")),
            vertex("Cluster"),
        ),
        (
            "AFFECTS",
            format!(
                "SELECT cve, name, version, type, '{{}}'::jsonb FROM ({}) r",
                tables::affects("")
            ),
            format!(
                "SELECT {start}, {package}, r.properties::jsonb \
                 FROM supply_chain.\"AFFECTS\" r LEFT JOIN supply_chain.\"Cve\" s ON s.id = r.start_id \
                 LEFT JOIN supply_chain.\"Package\" e ON e.id = r.end_id"
            ),
        ),
        (
            "CONTAINS",
            format!(
                "SELECT artifact_id::text, name, version, type, properties FROM ({}) r",
                tables::contains("")
            ),
            format!(
                "SELECT {start}, {package}, r.properties::jsonb \
                 FROM supply_chain.\"CONTAINS\" r LEFT JOIN supply_chain.\"Artifact\" s ON s.id = r.start_id \
                 LEFT JOIN supply_chain.\"Package\" e ON e.id = r.end_id"
            ),
        ),
        (
            "RUNS_IN",
            // An image runs in a workload (no cluster column), and a workload in its cluster (no image).
            format!(
                "SELECT artifact_id::text, cluster_id::text, namespace, kind, name, NULL AS cluster, \
                 properties FROM ({}) r UNION ALL SELECT NULL, cluster_id::text, namespace, kind, name, \
                 cluster_id::text, '{{}}'::jsonb FROM ({}) r",
                tables::runs(""),
                tables::workloads("")
            ),
            format!(
                "SELECT {start}, {}, NULL, r.properties::jsonb \
                 FROM supply_chain.\"RUNS_IN\" r JOIN supply_chain.\"Artifact\" s ON s.id = r.start_id \
                 LEFT JOIN supply_chain.\"Workload\" e ON e.id = r.end_id \
                 UNION ALL SELECT NULL, {}, {end}, r.properties::jsonb \
                 FROM supply_chain.\"RUNS_IN\" r LEFT JOIN supply_chain.\"Workload\" s ON s.id = r.start_id \
                 LEFT JOIN supply_chain.\"Cluster\" e ON e.id = r.end_id \
                 WHERE NOT EXISTS (SELECT 1 FROM supply_chain.\"Artifact\" a WHERE a.id = r.start_id)",
                key("e", WORKLOAD),
                key("s", WORKLOAD)
            ),
        ),
    ]
}

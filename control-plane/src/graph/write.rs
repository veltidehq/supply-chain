//! Writes the graph with SQL on its label tables (Cypher's `MERGE` writes row by row, too slow for a
//! fleet): the insert of the rows of some keys or of all rows, and the delete of vertices with their edges.

use sqlx::{AssertSqlSafe, PgConnection};
use uuid::Uuid;

use super::tables;

pub const VERTICES: [&str; 5] = ["Cve", "Package", "Artifact", "Workload", "Cluster"];
pub const EDGES: [&str; 3] = ["AFFECTS", "CONTAINS", "RUNS_IN"];

/// The key properties of a vertex, which are also the column names of its rows in `tables`.
pub const PACKAGE: &[&str] = &["name", "version", "type"];
pub const WORKLOAD: &[&str] = &["cluster_id", "namespace", "kind", "name"];

/// What to insert: the rows of these keys, or every row for `None`.
#[derive(Clone, Copy, Debug, Default)]
pub struct Part<'a> {
    pub artifacts: Option<&'a [Uuid]>,
    pub cves: Option<&'a [String]>,
    pub clusters: Option<&'a [Uuid]>,
    /// The workloads as a JSON array of their key properties.
    pub workloads: Option<&'a str>,
}

/// The JSON array of no workload.
const NONE: &str = "[]";

/// SQL: the workloads of the JSON array `$1` as the table `w`.
pub const LISTED: &str =
    "jsonb_to_recordset($1::jsonb) AS w (cluster_id uuid, namespace text, kind text, name text)";

/// SQL: a property of a vertex as text, as its index has it.
/// NOTE: `::text`, because AGE reads a bare literal after `->>` as an agtype value.
pub fn property(vertex: &str, name: &str) -> String {
    format!("({vertex}.properties ->> '{name}'::text)")
}

/// SQL: the property of `vertex` is `value`.
fn equals(vertex: &str, name: &str, value: &str) -> String {
    format!("{} = {value}::text", property(vertex, name))
}

/// SQL: the key of `vertex` equals the columns of the same names of `row`.
pub fn is(vertex: &str, key: &[&str], row: &str) -> String {
    let equal = |name: &&str| equals(vertex, name, &format!("{row}.{name}"));
    key.iter().map(equal).collect::<Vec<_>>().join(" AND ")
}

fn vertices(label: &str, rows: &str) -> String {
    format!(
        "INSERT INTO supply_chain.\"{label}\" (properties) SELECT r.properties::agtype FROM ({rows}) r"
    )
}

/// `ends` joins the start vertex `s` and the end vertex `e` to the row `r`.
fn edges(label: &str, properties: &str, rows: &str, ends: &str) -> String {
    format!(
        "INSERT INTO supply_chain.\"{label}\" (start_id, end_id, properties) \
         SELECT s.id, e.id, {properties}::agtype FROM ({rows}) r {ends}"
    )
}

/// Inserts `part`. None of its vertices may be in the graph; a package that is there stays.
/// A kind without a key is skipped: most changes touch one kind only.
pub async fn insert(sql: &mut PgConnection, part: Part<'_>) -> Result<(), sqlx::Error> {
    software(sql, part.artifacts).await?;
    vulnerabilities(sql, part.cves).await?;
    running(sql, part).await
}

/// `Artifact`, the missing `Package` and `CONTAINS`.
async fn software(sql: &mut PgConnection, ids: Option<&[Uuid]>) -> Result<(), sqlx::Error> {
    if ids.is_some_and(<[Uuid]>::is_empty) {
        return Ok(());
    }
    let only = "AND ($1::uuid[] IS NULL OR a.id = ANY ($1))";
    let packages = format!(
        "{} WHERE NOT EXISTS (SELECT 1 FROM supply_chain.\"Package\" p WHERE {})",
        vertices("Package", &tables::packages(only)),
        is("p", PACKAGE, "r")
    );
    let ends = format!(
        "JOIN supply_chain.\"Artifact\" s ON {} JOIN supply_chain.\"Package\" e ON {}",
        equals("s", "id", "r.artifact_id"),
        is("e", PACKAGE, "r")
    );
    for statement in [
        vertices("Artifact", &tables::artifacts(only)),
        packages,
        edges("CONTAINS", "r.properties", &tables::contains(only), &ends),
    ] {
        query(statement).bind(ids).execute(&mut *sql).await?;
    }
    Ok(())
}

/// `Cve` and `AFFECTS`, from the findings of every artifact in scope.
async fn vulnerabilities(
    sql: &mut PgConnection,
    ids: Option<&[String]>,
) -> Result<(), sqlx::Error> {
    if ids.is_some_and(<[String]>::is_empty) {
        return Ok(());
    }
    let only = "AND ($1::text[] IS NULL OR f.vulnerability_id = ANY ($1))";
    let ends = format!(
        "JOIN supply_chain.\"Cve\" s ON {} JOIN supply_chain.\"Package\" e ON {}",
        equals("s", "id", "r.cve"),
        is("e", PACKAGE, "r")
    );
    for statement in [
        vertices("Cve", &tables::cves(only)),
        edges("AFFECTS", "'{}'", &tables::affects(only), &ends),
    ] {
        query(statement).bind(ids).execute(&mut *sql).await?;
    }
    Ok(())
}

/// `Cluster`, `Workload` and `RUNS_IN`: of a workload to its cluster, and of the images to the workloads.
async fn running(sql: &mut PgConnection, part: Part<'_>) -> Result<(), sqlx::Error> {
    let only = "AND ($1::uuid[] IS NULL OR cl.id = ANY ($1))";
    if !part.clusters.is_some_and(<[Uuid]>::is_empty) {
        query(vertices("Cluster", &tables::clusters(only)))
            .bind(part.clusters)
            .execute(&mut *sql)
            .await?;
    }

    // The cluster first and as an array, so that an index finds the open rows of a few clusters.
    let only = format!(
        "AND ($1::jsonb IS NULL OR (k.cluster_id = ANY (ARRAY(SELECT cluster_id FROM {LISTED})) \
         AND (k.cluster_id, k.namespace, k.workload_kind, k.workload_name) IN (SELECT * FROM {LISTED})))"
    );
    let ends = format!(
        "JOIN supply_chain.\"Workload\" s ON {} JOIN supply_chain.\"Cluster\" e ON {}",
        is("s", WORKLOAD, "r"),
        equals("e", "id", "r.cluster_id")
    );
    let no_workload = part.workloads == Some(NONE);
    if !no_workload {
        for statement in [
            vertices("Workload", &tables::workloads(&only)),
            edges("RUNS_IN", "'{}'", &tables::workloads(&only), &ends),
        ] {
            query(statement)
                .bind(part.workloads)
                .execute(&mut *sql)
                .await?;
        }
    }
    if no_workload && part.artifacts.is_some_and(<[Uuid]>::is_empty) {
        return Ok(());
    }

    // The workloads of these artifacts and the artifacts of these workloads; UNION gives each once.
    let rows = format!(
        "{} UNION {}",
        tables::runs(&only),
        tables::runs("AND ($2::uuid[] IS NULL OR a.id = ANY ($2))")
    );
    let ends = format!(
        "JOIN supply_chain.\"Artifact\" s ON {} JOIN supply_chain.\"Workload\" e ON {}",
        equals("s", "id", "r.artifact_id"),
        is("e", WORKLOAD, "r")
    );
    query(edges("RUNS_IN", "r.properties", &rows, &ends))
        .bind(part.workloads)
        .bind(part.artifacts)
        .execute(sql)
        .await?;
    Ok(())
}

/// Deletes the vertices with these graph IDs and every edge at one of them.
pub async fn delete(sql: &mut PgConnection, ids: &[String]) -> Result<(), sqlx::Error> {
    if ids.is_empty() {
        return Ok(());
    }
    let given = "ANY (ARRAY(SELECT x::graphid FROM unnest($1::text[]) AS x))";
    let edges = EDGES.map(|label| {
        format!("DELETE FROM supply_chain.\"{label}\" WHERE start_id = {given} OR end_id = {given}")
    });
    let vertices =
        VERTICES.map(|label| format!("DELETE FROM supply_chain.\"{label}\" WHERE id = {given}"));
    for statement in edges.into_iter().chain(vertices) {
        query(statement).bind(ids).execute(&mut *sql).await?;
    }
    Ok(())
}

/// Deletes the whole graph. NOTE: the application login has no right to TRUNCATE.
pub async fn empty(sql: &mut PgConnection) -> Result<(), sqlx::Error> {
    for label in EDGES.into_iter().chain(VERTICES) {
        query(format!("DELETE FROM supply_chain.\"{label}\""))
            .execute(&mut *sql)
            .await?;
    }
    Ok(())
}

/// NOTE: not a kept statement, so that the plan always fits the number of the given keys.
fn query(
    statement: String,
) -> sqlx::query::Query<'static, sqlx::Postgres, sqlx::postgres::PgArguments> {
    sqlx::query(AssertSqlSafe(statement)).persistent(false)
}

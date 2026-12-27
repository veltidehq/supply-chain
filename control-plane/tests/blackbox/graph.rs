//! Story 6.1 helpers: the graph read with Cypher as the application login, as short text lines; the
//! wait for the follower; and the `supply-chain graph` commands.

use std::time::{Duration, Instant};

use serde_json::Value;
use sqlx::{AssertSqlSafe, PgConnection, query, query_scalar, raw_sql};

use super::{Finished, Settings, TestResult, database::Store, exit::run_to_exit, software::id};

const RUN_LIMIT: Duration = Duration::from_secs(120);

/// One text column of a Cypher query that returns one list; each row as JSON.
pub async fn cypher(app: &mut PgConnection, text: &str) -> TestResult<Vec<Value>> {
    raw_sql("SET search_path = ag_catalog, public")
        .execute(&mut *app)
        .await?;
    let statement = format!(
        "SELECT agtype_to_json(answer)::text FROM cypher('supply_chain', $cypher$ {text} $cypher$) AS (answer agtype)"
    );
    let rows: Vec<String> = query_scalar(AssertSqlSafe(statement))
        .fetch_all(app)
        .await?;
    Ok(rows
        .iter()
        .map(|row| serde_json::from_str(row))
        .collect::<Result<_, _>>()?)
}

/// A vertex in short: its label and what names it.
fn name(label: &Value, vertex: &Value) -> String {
    let text = |field: &str| vertex[field].as_str().unwrap_or("<none>");
    match label.as_str() {
        Some("Cve") => text("id").to_owned(),
        Some("Package") => format!("{}/{}@{}", text("type"), text("name"), text("version")),
        Some("Artifact") => text("repository").to_owned(),
        Some("Workload") => format!("{}/{}/{}", text("namespace"), text("kind"), text("name")),
        Some("Cluster") => text("name").to_owned(),
        _ => format!("{label} {vertex}"),
    }
}

/// Every vertex with all its properties, sorted.
pub async fn vertices(store: &Store) -> TestResult<Vec<String>> {
    let mut app = store.database.application().await?;
    let rows = cypher(&mut app, "MATCH (v) RETURN [label(v), properties(v)]").await?;
    let mut lines: Vec<String> = rows
        .iter()
        .map(|row| format!("{} {}", row[0].as_str().unwrap_or_default(), row[1]))
        .collect();
    lines.sort();
    Ok(lines)
}

/// Every edge as `start -LABEL-> end {properties}`, without empty properties, sorted.
pub async fn edges(store: &Store) -> TestResult<Vec<String>> {
    let mut app = store.database.application().await?;
    let all = "MATCH (s)-[r]->(e) RETURN [label(s), properties(s), label(r), properties(r), label(e), properties(e)]";
    let mut lines: Vec<String> = cypher(&mut app, all)
        .await?
        .iter()
        .map(|row| {
            let (start, end) = (name(&row[0], &row[1]), name(&row[4], &row[5]));
            let line = format!("{start} -{}-> {end}", row[2].as_str().unwrap_or_default());
            match row[3].as_object() {
                Some(none) if none.is_empty() => line,
                _ => format!("{line} {}", row[3]),
            }
        })
        .collect();
    lines.sort();
    Ok(lines)
}

/// The names of the vertices with `label`, sorted.
pub async fn named(store: &Store, label: &str) -> TestResult<Vec<String>> {
    let mut app = store.database.application().await?;
    let all = format!("MATCH (v:{label}) RETURN [label(v), properties(v)]");
    let rows = cypher(&mut app, &all).await?;
    let mut names: Vec<String> = rows.iter().map(|row| name(&row[0], &row[1])).collect();
    names.sort();
    Ok(names)
}

/// Waits until the condition `sql_condition` holds in the database.
/// NOTE: one update is up to 25 statements, which can take 1 s each through a port-forward.
pub async fn until(sql: &mut PgConnection, sql_condition: &str) -> TestResult {
    let started = Instant::now();
    let statement = format!("SELECT coalesce(({sql_condition}), false)");
    while !query_scalar::<_, bool>(AssertSqlSafe(statement.clone()))
        .fetch_one(&mut *sql)
        .await?
    {
        if started.elapsed() > RUN_LIMIT {
            return Err(format!("not within {RUN_LIMIT:?}: {sql_condition}").into());
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    Ok(())
}

/// Waits until the control plane has applied every change that is committed now.
pub async fn followed(sql: &mut PgConnection) -> TestResult {
    until(sql, "SELECT NOT EXISTS (SELECT 1 FROM graph.changes)").await
}

/// Waits until a check that started after now is done.
pub async fn next_check(sql: &mut PgConnection) -> TestResult {
    // Two more: one can be running now.
    for _ in 0..2 {
        let before: String =
            query_scalar("SELECT coalesce(checked_at, '-infinity')::text FROM graph.state")
                .fetch_one(&mut *sql)
                .await?;
        let later = format!("SELECT checked_at > '{before}'::timestamptz FROM graph.state");
        until(sql, &later).await?;
    }
    Ok(())
}

/// The package `name` 1.0.0 (npm) in the SBOM of artifact `n`.
pub async fn package(sql: &mut PgConnection, n: u32, name: &str) -> TestResult {
    query(
        "INSERT INTO inventory.sbom_packages (artifact_id, name, version, package_type) \
         VALUES ($1::uuid, $2, '1.0.0', 'npm')",
    )
    .bind(id(n))
    .bind(name)
    .execute(sql)
    .await?;
    Ok(())
}

impl Settings {
    /// Runs `supply-chain graph <args>` to its exit, as in the control-plane Pod.
    pub fn graph(&self, args: &[&str]) -> TestResult<Finished> {
        let mut command = self.command();
        command.arg("graph").args(args);
        run_to_exit(command, "graph", RUN_LIMIT)
    }
}

impl Finished {
    /// The reason lines of a `supply-chain graph` run.
    pub fn graph_reasons(&self) -> Vec<&str> {
        let lines = self.output.lines();
        lines
            .filter_map(|line| line.strip_prefix("supply-chain graph: "))
            .collect()
    }
}

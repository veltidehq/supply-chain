//! Story 6.1 consistency check tests (`test-db` step): a difference is a health warning and a posture
//! caveat until a rebuild, a change that waits too long is one too, and `graph check` says it by its exit.

use crate::blackbox::{
    Server, TestResult,
    database::Store,
    deployment::{fleet, running},
    findings::{Finding, checked, finding, get, grype_db, served},
    graph::{edges, followed, next_check, package, until},
    logged_line,
    posture::digest,
    software::id,
};
use sqlx::{AssertSqlSafe, Connection, PgConnection, PgPool, query, query_scalar, raw_sql};

const INTERVAL: &str = "SUPPLY_CHAIN_GRAPH_CHECK_INTERVAL";
const CHECKED_AT: &str = "SELECT checked_at::text FROM graph.state";
const FIRST_CHECK: &str = "SELECT checked_at IS NOT NULL FROM graph.state";

/// Three artifacts; `lib` in two of them, with a finding in one.
async fn small_fleet(sql: &mut PgConnection) -> TestResult {
    fleet(sql, [1]).await?;
    let db = grype_db(sql).await?;
    let connection = crate::blackbox::deployment::A;
    checked(sql, &db, &[(2, connection, false), (3, connection, false)]).await?;
    package(sql, 2, "lib").await?;
    package(sql, 3, "lib").await?;
    finding(sql, 2, &Finding::new("CVE-1", "high")).await
}

/// The messages of the `graph` warnings; the report is a warning exactly when it has one.
fn warnings(server: &Server, auditor: &str) -> TestResult<Vec<String>> {
    let report = get(server, "/api/v1/health", auditor)?;
    let all = report["warnings"].as_array().cloned().unwrap_or_default();
    assert_eq!(report["status"] == "warning", !all.is_empty(), "{report}");
    let graph = all.iter().filter(|warning| warning["code"] == "graph");
    Ok(graph
        .filter_map(|warning| warning["message"].as_str().map(str::to_owned))
        .collect())
}

/// The posture's caveats about the graph, which come last.
fn caveats(server: &Server, auditor: &str) -> TestResult<Vec<String>> {
    let answer = get(server, "/api/v1/posture", auditor)?;
    let all = answer["provenance"]["caveats"].as_array().cloned();
    let all: Vec<String> = all
        .into_iter()
        .flatten()
        .filter_map(|caveat| caveat.as_str().map(str::to_owned))
        .collect();
    let about = |caveat: &String| caveat.contains("exposure data");
    let first = all.iter().position(about).unwrap_or(all.len());
    assert!(all[first..].iter().all(about), "last in the list: {all:?}");
    Ok(all[first..].to_vec())
}

#[sqlx::test(migrations = false)]
async fn a_difference_is_a_warning_and_a_caveat_until_a_rebuild(superuser: PgPool) -> TestResult {
    let mut store = Store::create(&superuser, "graph_drift").await?;
    store
        .settings
        .serve_env
        .push((INTERVAL, Some("2s".to_owned())));
    let server = store.settings.serve()?;
    let auditor = store.session_for("auditor").await?;
    let mut sql = store.sql().await?;
    small_fleet(&mut sql).await?;
    next_check(&mut sql).await?;
    let none = Vec::<String>::new();
    assert_eq!(warnings(&server, &auditor)?, none);
    assert_eq!(caveats(&server, &auditor)?, none);
    let right = edges(&store).await?;

    raw_sql("DELETE FROM supply_chain.\"AFFECTS\"")
        .execute(&mut sql)
        .await?;
    next_check(&mut sql).await?;
    let caveat = caveats(&server, &auditor)?;
    assert!(
        matches!(caveat.as_slice(), [one] if one.contains("differs from the inventory in 1 place (first")),
        "{caveat:?}"
    );
    let warning = warnings(&server, &auditor)?;
    assert!(
        matches!(warning.as_slice(), [one] if one.starts_with(&caveat[0]) && one.contains("supply-chain graph rebuild")),
        "{warning:?}"
    );
    let line = ["\"WARN\"", "the graph differs", "AFFECTS"];
    assert!(logged_line(&server, &line)?, "{}", server.log());

    // The next change of the artifact repairs the edge, so later checks are clean; the graph was wrong
    // for an unknown time, so the warning stays until the rebuild.
    query("UPDATE inventory.artifacts SET repository = repository || '-2' WHERE id = $1::uuid")
        .bind(id(2))
        .execute(&mut sql)
        .await?;
    next_check(&mut sql).await?;
    let check = store.settings.graph(&["check"])?;
    assert_eq!(check.code, Some(0), "{}", check.output);
    assert_eq!(caveats(&server, &auditor)?, caveat);
    assert_eq!(warnings(&server, &auditor)?, warning);

    let rebuild = store.settings.graph(&["rebuild"])?;
    assert_eq!(rebuild.code, Some(0), "{}", rebuild.output);
    assert_eq!(warnings(&server, &auditor)?, none);
    assert_eq!(caveats(&server, &auditor)?, none);
    assert_eq!(edges(&store).await?.len(), right.len());
    Ok(())
}

#[sqlx::test(migrations = false)]
async fn the_check_command_counts_each_kind_of_difference(superuser: PgPool) -> TestResult {
    let store = Store::create(&superuser, "graph_command").await?;
    let mut sql = store.sql().await?;
    small_fleet(&mut sql).await?;
    let cluster = crate::blackbox::deployment::PROD;
    crate::blackbox::deployment::cluster(&mut sql, cluster, "prod", true).await?;
    let image = digest(2);
    let image = ("registry.example/x", Some(image.as_str()));
    running(&mut sql, cluster, ("shop", "web", "w1"), image, None).await?;
    let check = store.settings.graph(&["check"])?;
    assert_eq!(check.code, Some(0), "{}", check.output);

    // Each row that only one side has counts, so a changed row is two.
    for (change, differences) in [
        ("DELETE FROM supply_chain.\"Cluster\"", 3),
        ("DELETE FROM supply_chain.\"Cve\"", 3),
        (
            "INSERT INTO supply_chain.\"Cve\" (properties) VALUES ('{\"id\": \"X\"}')",
            1,
        ),
        (
            "UPDATE supply_chain.\"Artifact\" SET properties = '{\"id\": \"X\"}' WHERE properties::text LIKE '%app-01%'",
            2,
        ),
        (
            "INSERT INTO supply_chain.\"CONTAINS\" (start_id, end_id, properties) \
          SELECT start_id, end_id, properties FROM supply_chain.\"CONTAINS\" LIMIT 1",
            1,
        ),
        (
            "UPDATE supply_chain.\"CONTAINS\" SET properties = '{\"vulnerabilities\": [\"CVE-1\"]}'",
            2,
        ),
        (
            "UPDATE supply_chain.\"RUNS_IN\" SET properties = '{\"copies\": 9}' WHERE properties::text LIKE '%copies%'",
            2,
        ),
        ("DELETE FROM supply_chain.\"Workload\"", 5),
        (
            "INSERT INTO supply_chain.\"Package\" (properties) VALUES ('{\"name\": \"X\", \"version\": \"1\", \"type\": \"npm\"}')",
            1,
        ),
    ] {
        let statement = format!("SET search_path = ag_catalog, public; {change}");
        raw_sql(AssertSqlSafe(statement)).execute(&mut sql).await?;
        let check = store.settings.graph(&["check"])?;
        assert_eq!(check.code, Some(1), "{change}: {}", check.output);
        let reasons = check.graph_reasons();
        let says = format!("tables: {differences};");
        assert!(
            matches!(reasons.as_slice(), [one] if one.contains(&says)),
            "{change}: {reasons:?}"
        );
        let rebuild = store.settings.graph(&["rebuild"])?;
        assert_eq!(rebuild.code, Some(0), "{change}: {}", rebuild.output);
        let check = store.settings.graph(&["check"])?;
        assert_eq!(check.code, Some(0), "after {change}: {}", check.output);
    }
    for args in [&[][..], &["repair"], &["check", "now"]] {
        let run = store.settings.graph(args)?;
        assert_eq!(
            (run.code, run.graph_reasons().len()),
            (Some(1), 1),
            "{}",
            run.output
        );
    }
    Ok(())
}

#[sqlx::test(migrations = false)]
async fn a_change_that_waits_too_long_is_a_warning_until_it_is_applied(
    superuser: PgPool,
) -> TestResult {
    let (store, server, auditor) = served(&superuser, "graph_stuck").await?;
    let mut sql = store.sql().await?;
    until(&mut sql, FIRST_CHECK).await?;
    let first: String = query_scalar(CHECKED_AT).fetch_one(&mut sql).await?;
    followed(&mut sql).await?;
    // Another writer holds the graph, so the follower waits for its lock.
    let mut holder = store.sql().await?;
    let mut held = holder.begin().await?;
    raw_sql("LOCK TABLE graph.state IN EXCLUSIVE MODE")
        .execute(&mut *held)
        .await?;
    small_fleet(&mut sql).await?;
    assert_eq!(
        caveats(&server, &auditor)?,
        Vec::<String>::new(),
        "it waits for a moment only"
    );
    let since: String = query_scalar(
        "WITH old AS (UPDATE graph.changes SET recorded_at = recorded_at - interval '16 minutes' \
         RETURNING id, recorded_at) SELECT to_char(recorded_at AT TIME ZONE 'UTC', \
         'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') FROM old ORDER BY id LIMIT 1",
    )
    .fetch_one(&mut sql)
    .await?;
    let caveat = caveats(&server, &auditor)?;
    assert!(
        matches!(caveat.as_slice(), [one] if one.contains(&since)),
        "{since}: {caveat:?}"
    );
    let warning = warnings(&server, &auditor)?;
    assert!(
        matches!(warning.as_slice(), [one] if one.starts_with(&caveat[0])),
        "{warning:?}"
    );

    // What was committed while the follower waited for the lock is in the snapshot that it applies.
    held.commit().await?;
    followed(&mut sql).await?;
    assert_eq!(edges(&store).await?.len(), 3);
    assert_eq!(caveats(&server, &auditor)?, Vec::<String>::new());
    assert_eq!(warnings(&server, &auditor)?, Vec::<String>::new());
    let last: String = query_scalar(CHECKED_AT).fetch_one(&mut sql).await?;
    assert_eq!(first, last, "the next check is a day later");
    Ok(())
}

#[sqlx::test(migrations = false)]
async fn a_failed_check_and_a_failed_update_are_shown_and_tried_again(
    superuser: PgPool,
) -> TestResult {
    let mut store = Store::create(&superuser, "graph_failed").await?;
    let interval = Some("2s".to_owned());
    store.settings.serve_env.push((INTERVAL, interval));
    let server = store.settings.serve()?;
    let auditor = store.session_for("auditor").await?;
    let mut sql = store.sql().await?;
    until(&mut sql, FIRST_CHECK).await?;

    // The application login can no longer read one label, as after a mistake of an administrator.
    let right = |change: &str| {
        let app = &store.database.app;
        AssertSqlSafe(
            format!("{change} \"{app}\"").replace("$", "SELECT ON supply_chain.\"AFFECTS\""),
        )
    };
    raw_sql(right("REVOKE $ FROM")).execute(&mut sql).await?;
    let failed = "SELECT check_failed_at IS NOT NULL FROM graph.state";
    until(&mut sql, failed).await?;
    let caveat = caveats(&server, &auditor)?;
    assert!(
        matches!(caveat.as_slice(), [one] if one.starts_with("The check of the exposure data has failed since")),
        "{caveat:?}"
    );
    assert_eq!(warnings(&server, &auditor)?.len(), 1);
    small_fleet(&mut sql).await?;
    let line = ["\"WARN\"", "updating the graph failed", "retry_in"];
    let started = std::time::Instant::now();
    while !logged_line(&server, &line)? {
        assert!(started.elapsed().as_secs() < 60, "{}", server.log());
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    }

    raw_sql(right("GRANT $ TO")).execute(&mut sql).await?;
    followed(&mut sql).await?;
    until(&mut sql, "SELECT check_failed_at IS NULL FROM graph.state").await?;
    assert_eq!(edges(&store).await?.len(), 3);
    assert_eq!(caveats(&server, &auditor)?, Vec::<String>::new());
    Ok(())
}

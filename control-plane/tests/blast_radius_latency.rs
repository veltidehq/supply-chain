//! Story 6.7 (`test-db` step, served binary with a fake Grype): each question has its times in the log and in
//! `GET /api/v1/health`, with the wait for its turn; a failed or replaced one shows as a warning.

use std::time::{Duration, Instant};

use serde_json::{Value, json};
use sqlx::{AssertSqlSafe, Connection, PgConnection, PgPool, query, query_scalar, raw_sql};

use crate::blackbox::{
    Server, TestResult, becomes_true,
    blast_radius::{log4j, served},
    deployment::{A, PROD, cluster, fleet, running},
    findings::{checked, finding, get, place},
    graph::followed,
    posture::digest,
    scan::{DB_VERSION, FakeGrype},
};

const CVE: &str = "CVE-2024-6387";
/// Read by the traversals only, and by the coverage.
const CONTAINS: &str = "supply_chain.\"CONTAINS\"";
const RUNS_IN: &str = "supply_chain.\"RUNS_IN\"";
const HEARTBEATS: &str = "agentgw.heartbeats";
/// The least time of a stage that `waited_for` held.
const HELD_MS: i64 = 1000;

fn health(server: &Server, session: &str) -> TestResult<Value> {
    get(server, "/api/v1/health", session)
}

/// The fields of the log line of each question that ended, in their order.
fn ended(server: &Server) -> Vec<Value> {
    let log = server.log();
    let lines = log
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok());
    lines
        .map(|line| line["fields"].clone())
        .filter(|fields| fields["message"] == "blast-radius question ended")
        .collect()
}

fn ms(value: &Value) -> i64 {
    value.as_i64().unwrap_or(-1)
}

async fn lock(held: &mut PgConnection, table: &str) -> TestResult {
    let lock = format!("LOCK TABLE {table} IN ACCESS EXCLUSIVE MODE");
    query(AssertSqlSafe(lock)).execute(held).await?;
    Ok(())
}

/// Returns 1 s after a statement began to wait for the lock on `table`.
async fn waited_for(held: &mut PgConnection, table: &str) -> TestResult {
    let waiting =
        "SELECT EXISTS (SELECT 1 FROM pg_locks WHERE NOT granted AND relation = $1::regclass)";
    let started = Instant::now();
    while !query_scalar::<_, bool>(waiting)
        .bind(table)
        .fetch_one(&mut *held)
        .await?
    {
        let waited = started.elapsed();
        assert!(
            waited < Duration::from_secs(60),
            "nothing waits for {table}"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
    std::thread::sleep(Duration::from_secs(1));
    Ok(())
}

#[sqlx::test(migrations = false)]
async fn each_question_has_its_times_in_the_log_and_the_health(superuser: PgPool) -> TestResult {
    let grype = FakeGrype::new()?;
    let (store, server, auditor) = served(&superuser, "blast_latency", &grype).await?;
    let mut sql = store.sql().await?;
    fleet(&mut sql, []).await?;
    checked(&mut sql, DB_VERSION, &[(1, A, false)]).await?;
    place(&mut sql, 1, "app-1", &[]).await?;
    finding(&mut sql, 1, &log4j("CVE-2021-44228", "critical", "2.1")).await?;
    followed(&mut sql).await?;

    let new = health(&server, &auditor)?;
    let targets = json!({ "p50_ms": 5_000, "p95_ms": 30_000, "longest_ms": 60_000 });
    let nothing = json!({ "questions": 0, "failed": 0, "targets": targets });
    assert_eq!(
        (&new["blast_radius"], &new["status"]),
        (&nothing, &json!("ok"))
    );

    let digest = digest(1);
    let exact = "package:java-archive/log4j-core@2.1";
    cluster(&mut sql, PROD, "prod", true).await?;
    let image = ("registry.example/web:1", Some(digest.as_str()));
    running(&mut sql, PROD, ("shop", "web", "w1"), image, None).await?;
    followed(&mut sql).await?;
    let place = "place:prod/shop/Deployment/web";
    // Every question reads where the software runs; the last one starts with it.
    for (text, table) in [
        ("CVE-2021-44228", CONTAINS),
        ("log4j-core@2.x", CONTAINS),
        (&digest, CONTAINS),
        (exact, CONTAINS),
        (place, CONTAINS),
        (place, RUNS_IN),
        (exact, RUNS_IN),
    ] {
        let mut held = sql.begin().await?;
        lock(&mut held, table).await?;
        let first = server.ask(&auditor, text)?.json()?;
        assert_eq!(first["status"], "running", "{first}");
        waited_for(&mut held, table).await?;
        held.commit().await?;
        let end = server.ended(&auditor, first["id"].as_str().unwrap_or_default())?;
        assert_eq!(end.json()?["status"], "completed", "{}", end.body);
    }
    let unknown = server.end_of(&auditor, "CVE-2026-0042")?;
    assert_eq!(unknown.status, 422, "{}", unknown.body);
    let lines = ended(&server);
    let named: Vec<_> = lines
        .iter()
        .map(|line| (line["kind"].clone(), line["outcome"].clone()))
        .collect();
    assert_eq!(
        named,
        [
            ("vulnerability", "completed"),
            ("package", "completed"),
            ("digest", "completed"),
            ("package", "completed"),
            ("place", "completed"),
            ("place", "completed"),
            ("package", "completed"),
            ("vulnerability", "no_record"),
        ]
        .map(|(kind, outcome)| (json!(kind), json!(outcome)))
    );
    for line in &lines {
        assert!(line["id"].is_string(), "{line}");
        let (graph, provenance) = (ms(&line["graph_ms"]), ms(&line["provenance_ms"]));
        assert!(graph >= 0 && provenance > 0, "{line}");
        assert!(graph + provenance <= ms(&line["total_ms"]), "{line}");
    }
    for line in &lines[..7] {
        assert!(ms(&line["graph_ms"]) >= HELD_MS, "{line}");
    }

    let report = health(&server, &auditor)?;
    let times = &report["blast_radius"];
    let longest = lines.iter().map(|line| ms(&line["total_ms"])).max();
    assert_eq!(
        (&times["questions"], &times["failed"]),
        (&json!(8), &json!(0))
    );
    assert_eq!(times["longest_ms"].as_i64(), longest, "{times}");
    assert_eq!(times["p95_ms"], times["longest_ms"], "{times}");
    for stage in ["graph", "provenance"] {
        let most = lines.iter().map(|line| ms(&line[format!("{stage}_ms")]));
        let reported = times[format!("{stage}_p95_ms")].as_i64();
        assert_eq!(reported, most.max(), "{stage}: {times}");
    }
    assert_eq!(report["warnings"], json!([]), "{report}");

    grype.searches("fail-search", true)?;
    assert_eq!(server.end_of(&auditor, CVE)?.json()?["status"], "failed");
    let report = health(&server, &auditor)?;
    assert_eq!(report["blast_radius"]["failed"], 1, "{report}");
    assert_eq!(report["status"], "warning");
    assert_eq!(
        report["warnings"],
        json!([{ "code": "blast_radius",
            "message": "Exposure questions of the last 24 hours (9): 1 had no answer." }])
    );
    assert_eq!(ended(&server)[8]["outcome"], "failed");

    // Its coverage cannot be read, so it has no ID and still counts.
    let rename = |from: &str, to: &str| format!("ALTER TABLE agentgw.{from} RENAME TO {to}");
    raw_sql(AssertSqlSafe(rename("heartbeats", "gone")))
        .execute(&mut sql)
        .await?;
    assert_eq!(server.ask(&auditor, CVE)?.status, 500);
    raw_sql(AssertSqlSafe(rename("gone", "heartbeats")))
        .execute(&mut sql)
        .await?;
    let report = health(&server, &auditor)?;
    assert_eq!(report["blast_radius"]["failed"], 2, "{report}");
    let line = &ended(&server)[9];
    assert_eq!((&line["outcome"], line.get("id")), (&json!("failed"), None));
    for text in [CVE, "CVE-2021-44228", "CVE-2026-0042", "log4j", &digest] {
        let lines = server.log();
        let mut asked = lines.lines().filter(|line| line.contains("blast-radius"));
        assert!(!asked.any(|line| line.contains(text)), "{text}:\n{lines}");
        assert!(!report.to_string().contains(text), "{text}: {report}");
    }
    Ok(())
}

#[sqlx::test(migrations = false)]
async fn a_wait_for_a_turn_counts_and_a_replaced_question_failed(superuser: PgPool) -> TestResult {
    let grype = FakeGrype::new()?;
    grype.knows(CVE, &[], "A race in sshd.")?;
    let (store, server, auditor) = served(&superuser, "blast_turns", &grype).await?;
    let mut sql = store.sql().await?;
    fleet(&mut sql, []).await?;
    checked(&mut sql, DB_VERSION, &[(1, A, false)]).await?;
    followed(&mut sql).await?;

    grype.searches("slow-search", true)?;
    // Four hold every turn, and the package question, which needs no Grype, waits for one.
    std::thread::scope(|scope| {
        let all: Vec<_> = (0..4)
            .map(|_| scope.spawn(|| server.ask(&auditor, CVE).map(|first| first.status)))
            .collect();
        let statuses = all.into_iter().map(|one| one.join().unwrap());
        statuses.collect::<TestResult<Vec<_>>>()
    })?;
    let asked = Instant::now();
    let waiting = server.ask(&auditor, "nothing@1.0")?.json()?;
    assert_eq!(waiting["status"], "running", "{waiting}");
    std::thread::sleep(Duration::from_secs(1));
    let held = i64::try_from(asked.elapsed().as_millis())?;
    // The coverage is read a second time after the wait, and that read waits for this lock.
    let mut held_back = sql.begin().await?;
    lock(&mut held_back, HEARTBEATS).await?;
    grype.searches("slow-search", false)?;
    waited_for(&mut held_back, HEARTBEATS).await?;
    held_back.commit().await?;
    let id = waiting["id"].as_str().unwrap_or_default();
    server.ended(&auditor, id)?;
    let lines = ended(&server);
    let line = lines.iter().find(|line| line["id"] == id);
    let total = line.map(|line| ms(&line["total_ms"]));
    let provenance = line.map(|line| ms(&line["provenance_ms"]));
    assert!(provenance.is_some_and(|time| time >= HELD_MS), "{lines:?}");
    // The request itself takes a moment before the server's clock starts.
    assert!(total.is_some_and(|total| total >= held - 500), "{lines:?}");
    let all_ended = || Ok(health(&server, &auditor)?["blast_radius"]["questions"] == 5);
    assert!(becomes_true(Duration::from_secs(60), all_ended)?);

    // 32 newer questions replace one that still runs.
    grype.searches("slow-search", true)?;
    let replaced = server.ask(&auditor, CVE)?.json()?;
    assert_eq!(replaced["status"], "running", "{replaced}");
    for _ in 0..32 {
        server.ask(&auditor, "nothing@1.0")?;
    }
    // NOTE: on a slow cluster the other searches can reach their own limit of 30 s too.
    let failed = || Ok(ms(&health(&server, &auditor)?["blast_radius"]["failed"]) > 0);
    let ended_early = becomes_true(Duration::from_secs(60), failed)?;
    assert!(
        ended_early,
        "{}\n{}",
        health(&server, &auditor)?,
        server.log()
    );
    let lines = ended(&server);
    let line = lines.iter().find(|line| line["id"] == replaced["id"]);
    assert_eq!(line.map(|line| &line["outcome"]), Some(&json!("failed")));
    grype.searches("slow-search", false)?;
    Ok(())
}

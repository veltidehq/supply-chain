//! Story 6.2 (`test-db` step, served binary with a fake Grype): a question that takes longer than its first
//! response, one that fails, the pages of an answer, and the end of its life.

use std::time::{Duration, Instant};

use serde_json::json;
use sqlx::PgPool;

use crate::blackbox::{
    TestResult, assert_log_holds_none, becomes_true,
    blast_radius::{QUERIES, findings, log4j, served, software},
    deployment::{A, fleet},
    findings::{checked, finding, place},
    graph::{followed, until},
    logged_line,
    posture::digest,
    scan::{DB_VERSION, FakeGrype},
};

const CVE: &str = "CVE-2024-6387";

#[sqlx::test(migrations = false)]
async fn a_slow_question_runs_on_and_a_failed_search_is_no_answer(superuser: PgPool) -> TestResult {
    let grype = FakeGrype::new()?;
    grype.knows(CVE, &[], "A race in sshd.")?;
    let (store, server, auditor) = served(&superuser, "blast_slow", &grype).await?;
    let mut sql = store.sql().await?;
    fleet(&mut sql, []).await?;
    checked(&mut sql, DB_VERSION, &[(1, A, false)]).await?;
    followed(&mut sql).await?;

    grype.searches("slow-search", true)?;
    let mut running = Vec::new();
    for text in [CVE, "CVE-2026-0042"] {
        let first = server.ask(&auditor, text)?;
        assert_eq!(first.status, 200, "{}", first.body);
        let answer = first.json()?;
        assert_eq!(answer["status"], "running", "{answer}");
        assert_eq!(answer["progress"], json!({ "done": 0, "total": 1 }));
        assert_eq!(answer["provenance"]["coverage"]["scanned"], 1);
        assert!(answer.get("completed_at").is_none());
        running.push(answer["id"].as_str().unwrap_or_default().to_owned());
    }
    grype.searches("slow-search", false)?;
    let known = server.ended(&auditor, &running[0])?.json()?;
    assert_eq!(known["status"], "completed");
    assert_eq!(known["progress"], json!({ "done": 1, "total": 1 }));
    let unknown = server.ended(&auditor, &running[1])?;
    assert_eq!(unknown.status, 422, "{}", unknown.body);
    assert_eq!(unknown.error()?.0, "no_vulnerability_record");
    assert_eq!(
        unknown.json()?["error"]["details"]["db_version"],
        json!(DB_VERSION)
    );

    grype.searches("fail-search", true)?;
    let failed = server.end_of(&auditor, CVE)?;
    assert_eq!(
        failed.status, 200,
        "a failure to look is never \"no record\""
    );
    let answer = failed.json()?;
    assert_eq!(answer["status"], "failed");
    assert_eq!(
        answer["failure"],
        "The vulnerability data could not be searched for this ID. Ask again."
    );
    assert!(answer["provenance"]["coverage"].is_object());
    assert!(logged_line(
        &server,
        &["a blast-radius question failed", "unable to read the DB"]
    )?);
    assert_log_holds_none(&server, &[&auditor], "a blast-radius question");
    Ok(())
}

#[sqlx::test(migrations = false)]
async fn an_answer_has_pages_and_is_kept_until_32_newer_ones(superuser: PgPool) -> TestResult {
    let grype = FakeGrype::new()?;
    let (store, server, auditor) = served(&superuser, "blast_pages", &grype).await?;
    let mut sql = store.sql().await?;
    fleet(&mut sql, []).await?;
    checked(
        &mut sql,
        DB_VERSION,
        &(1..=5).map(|n| (n, A, false)).collect::<Vec<_>>(),
    )
    .await?;
    for n in 1..=5 {
        place(&mut sql, n, &format!("app-{n}"), &[]).await?;
        let version = format!("2.{n}");
        finding(&mut sql, n, &log4j("CVE-2021-44228", "critical", &version)).await?;
    }
    followed(&mut sql).await?;

    // A fast question needs no second request: a first response is `running` only after the whole wait.
    // NOTE: through a port-forward the work itself can take longer than the wait.
    let started = Instant::now();
    let first = server.ask(&auditor, "log4j-core@2.x")?.json()?["status"].clone();
    assert!(
        first == "completed" || started.elapsed() >= Duration::from_millis(1500),
        "{first} after {:?}",
        started.elapsed()
    );

    let answer = server.answered(&auditor, "log4j-core@2.x")?;
    let (all, groups) = (software(&answer), findings(&answer));
    assert_eq!((all.len(), groups.len()), (5, 5));
    assert!(answer["software"]["page"].get("next_cursor").is_none());
    let id = &answer["id"];
    let (mut read, mut read_groups) = (Vec::new(), Vec::new());
    let mut parameters = "limit=2".to_owned();
    for size in [2, 2, 1] {
        let page = server.page_of(&auditor, id, &parameters)?;
        assert_eq!(software(&page).len(), size);
        assert_eq!(
            (
                &page["software"]["page"]["total"],
                &page["counts"]["software"]
            ),
            (&json!(5), &json!(5))
        );
        read.extend(software(&page));
        read_groups.extend(findings(&page));
        let next = |list: &str| {
            page[list]["page"]["next_cursor"]
                .as_str()
                .unwrap_or_default()
                .to_owned()
        };
        parameters = format!(
            "limit=2&software_cursor={}&findings_cursor={}",
            next("software"),
            next("findings")
        );
    }
    assert_eq!((read, read_groups), (all, groups));

    let path = |id: &str, rest: &str| format!("{QUERIES}/{id}{rest}");
    let text = id.as_str().unwrap_or_default();
    for wrong in [
        "?software_cursor=W10",
        "?findings_cursor=x",
        "?limit=0",
        "?limit=101",
    ] {
        let refused = server.with_session("GET", &path(text, wrong), &auditor)?;
        assert_eq!(
            (refused.status, refused.error()?.0.as_str()),
            (400, "invalid_request"),
            "{wrong}"
        );
    }
    assert_eq!(server.get(&path(text, ""))?.status, 401);

    for _ in 0..31 {
        server.ask(&auditor, "nothing@1.0")?;
    }
    assert_eq!(
        server
            .with_session("GET", &path(text, ""), &auditor)?
            .status,
        200
    );
    server.ask(&auditor, "nothing@1.0")?;
    let gone = server.with_session("GET", &path(text, ""), &auditor)?;
    assert_eq!((gone.status, gone.error()?.0.as_str()), (404, "not_found"));
    let ledger: i64 =
        sqlx::query_scalar("SELECT count(*) FROM evidence.ledger WHERE entry_type LIKE '%blast%'")
            .fetch_one(&mut sql)
            .await?;
    assert_eq!(ledger, 0, "a question writes nothing");
    Ok(())
}

#[sqlx::test(migrations = false)]
async fn questions_that_wait_for_a_turn_leave_the_database_to_others(
    superuser: PgPool,
) -> TestResult {
    let grype = FakeGrype::new()?;
    grype.knows(CVE, &[], "A race in sshd.")?;
    let (store, server, auditor) = served(&superuser, "blast_queue", &grype).await?;
    let mut sql = store.sql().await?;
    fleet(&mut sql, []).await?;
    checked(&mut sql, DB_VERSION, &[(1, A, false)]).await?;
    followed(&mut sql).await?;

    grype.searches("slow-search", true)?;
    // At the same time, because Grype stops after 30 s.
    let asked: Vec<String> = std::thread::scope(|scope| {
        let ask = || -> TestResult<String> {
            let answer = server.ask(&auditor, CVE)?.json()?;
            assert_eq!(answer["status"], "running", "{answer}");
            Ok(answer["id"].as_str().unwrap_or_default().to_owned())
        };
        let all: Vec<_> = (0..7).map(|_| scope.spawn(ask)).collect();
        let ended = all.into_iter().map(|one| one.join().unwrap());
        ended.collect::<TestResult<_>>()
    })?;
    // The waiting questions hold no transaction, and they read what is there when their turn comes.
    let held = "SELECT (SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() \
                AND state = 'idle in transaction') = 4";
    // A transaction is idle for a moment before its question starts Grype, so both must be true.
    let started = becomes_true(Duration::from_secs(20), || Ok(grype.searched().len() >= 4))?;
    assert!(started, "{:?}", grype.searched());
    until(&mut sql, held).await?;
    assert_eq!(grype.searched().len(), 4, "4 questions work at one time");
    checked(&mut sql, DB_VERSION, &[(2, A, false)]).await?;
    grype.searches("slow-search", false)?;
    let mut scanned = Vec::new();
    for id in &asked {
        let answer = server.ended(&auditor, id)?.json()?;
        assert_eq!(answer["status"], "completed", "{answer}");
        scanned.push(answer["provenance"]["coverage"]["scanned"].as_i64());
    }
    scanned.sort();
    let (before, after) = (Some(1), Some(2));
    assert_eq!(
        scanned,
        [before, before, before, before, after, after, after]
    );
    Ok(())
}

#[sqlx::test(migrations = false)]
async fn an_answer_with_many_findings_has_each_one_time(superuser: PgPool) -> TestResult {
    let grype = FakeGrype::new()?;
    let (store, server, auditor) = served(&superuser, "blast_many", &grype).await?;
    let mut sql = store.sql().await?;
    fleet(&mut sql, []).await?;
    checked(&mut sql, DB_VERSION, &[(1, A, false)]).await?;
    sqlx::query(
        "INSERT INTO scan.findings (artifact_id, package_id, vulnerability_id, aliases, severity, \
         severity_source, package_name, package_version, package_type, fix_state, fix_versions) \
         SELECT $1::uuid, 'lib', id, ARRAY[id], 'high', id, 'lib', '1.0.0', 'npm', 'unknown', '{}' \
         FROM (SELECT 'CVE-2026-' || (1000 + n) AS id FROM generate_series(1, 520) AS n) ids",
    )
    .bind(crate::blackbox::software::id(1))
    .execute(&mut sql)
    .await?;
    followed(&mut sql).await?;

    let answer = server.answered(&auditor, &digest(1))?;
    // More than the server reads in one step.
    assert_eq!(answer["counts"]["findings"], 520);
    assert_eq!(findings(&answer).len(), 25, "the first page");
    let mut read = Vec::new();
    let mut parameters = "limit=100".to_owned();
    for size in [100, 100, 100, 100, 100, 20] {
        let page = server.page_of(&auditor, &answer["id"], &parameters)?;
        assert_eq!(findings(&page).len(), size);
        read.extend(findings(&page));
        let next = page["findings"]["page"]["next_cursor"].as_str();
        assert_eq!(next.is_some(), size == 100);
        parameters = format!("limit=100&findings_cursor={}", next.unwrap_or_default());
    }
    let expected: Vec<String> = (1001..=1520)
        .map(|n| format!("CVE-2026-{n} lib@1.0.0"))
        .collect();
    assert_eq!(read, expected);
    Ok(())
}

//! Story 7.3 tests (`test-db` step, served binary): one licence policy for a fleet while it changes, while the licences of
//! one piece of software cannot be judged, and when the control plane stops.

use crate::blackbox::{
    TestResult,
    database::Store,
    findings::get,
    license::evaluated,
    license_policy::{finding, judged_by, license_findings, save},
    posture,
};
use serde_json::json;
use sqlx::{PgConnection, PgPool, query, query_scalar};

const CONNECTION: &str = "00000000-0000-7000-8000-00000000c001";

fn id(n: u32) -> String {
    format!("00000000-0000-7000-8000-{n:012}")
}

/// Software 1 to 3 as an upgrade finds it: each with one MIT package, and not judged by any policy.
async fn fleet(sql: &mut PgConnection) -> TestResult {
    posture::connection(sql, CONNECTION, "https://a.example", "status = 'ok'").await?;
    for n in 1..=3 {
        posture::artifact(sql, n, CONNECTION, None, false).await?;
        posture::sbom(sql, n, "done").await?;
    }
    evaluated(sql, &[(1, "done", 1), (2, "done", 2), (3, "done", 3)]).await?;
    query("UPDATE license.evaluations SET policy_version = NULL")
        .execute(&mut *sql)
        .await?;
    query(
        "INSERT INTO license.package_licenses (artifact_id, source, name, version, package_type, purl, licenses) \
         SELECT artifact_id, source, 'left-pad', '1.0', 'npm', '', '[{\"value\": \"MIT\", \"spdx\": true}]' \
         FROM license.evaluations",
    )
    .execute(sql)
    .await?;
    Ok(())
}

async fn versions(sql: &mut PgConnection) -> TestResult<Vec<Option<i64>>> {
    let by_id = "SELECT policy_version FROM license.evaluations ORDER BY artifact_id";
    Ok(query_scalar(by_id).fetch_all(sql).await?)
}

async fn versions_become(sql: &mut PgConnection, wanted: &[Option<i64>]) -> TestResult<bool> {
    for _ in 0..240 {
        if versions(&mut *sql).await? == wanted {
            return Ok(true);
        }
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    }
    Ok(false)
}

#[sqlx::test(migrations = false)]
async fn the_newest_policy_is_the_last_one_and_a_stop_loses_nothing(
    superuser: PgPool,
) -> TestResult {
    let store = Store::create(&superuser, "licencefleet").await?;
    let mut sql = store.sql().await?;
    fleet(&mut sql).await?;
    let mut server = store.settings.serve()?;
    // Results from before this story: the default judges them after the start.
    assert!(judged_by(&mut sql, 0, 3).await?, "{}", server.log());
    let (admin, auditor) = (
        store.session_for("admin").await?,
        store.session_for("auditor").await?,
    );

    // The job waits for software 2 while the next version is saved.
    let hold = "SELECT 1 FROM license.evaluations WHERE artifact_id = $1::uuid FOR UPDATE";
    let mut holder = store.sql().await?;
    query("BEGIN").execute(&mut holder).await?;
    query(hold).bind(id(2)).execute(&mut holder).await?;
    save(&server, &admin, 0, &["MIT"], "ignore")?;
    assert!(
        versions_become(&mut sql, &[Some(1), Some(0), Some(0)]).await?,
        "{}",
        server.log()
    );
    let checking = get(&server, "/api/v1/posture", &auditor)?["checking"].clone();
    assert_eq!(
        (&checking["active"], &checking["judging"]),
        (&json!(true), &json!(2)),
        "the backlog shows in the Checking band"
    );
    let waiting = get(&server, &format!("/api/v1/artifacts/{}", id(2)), &auditor)?;
    assert_eq!(waiting["licenses"]["state"], "checked");
    assert_eq!(waiting["licenses"].get("policy"), None, "not judged yet");
    save(&server, &admin, 1, &["Zlib"], "warning")?;
    query("COMMIT").execute(&mut holder).await?;
    assert!(judged_by(&mut sql, 2, 3).await?, "{}", server.log());
    let warned = [finding("left-pad", "MIT", "unlisted", Some("MIT"), 2)];
    for n in 1..=3 {
        assert_eq!(license_findings(&mut sql, &id(n), "sbom").await?, warned);
    }
    let detail = get(&server, &format!("/api/v1/artifacts/{}", id(1)), &auditor)?;
    assert_eq!(
        detail["licenses"]["policy"],
        json!({ "version": 2, "violations": 0, "warnings": 1 })
    );
    let posture = get(&server, "/api/v1/posture", &auditor)?;
    assert_eq!(posture["checking"].get("judging"), None);

    // A kill in the middle: the start goes on, although the killed job still reads as running.
    query("BEGIN").execute(&mut holder).await?;
    query(hold).bind(id(2)).execute(&mut holder).await?;
    save(&server, &admin, 2, &["MIT"], "ignore")?;
    assert!(
        versions_become(&mut sql, &[Some(3), Some(2), Some(2)]).await?,
        "{}",
        server.log()
    );
    server.stop();
    query("COMMIT").execute(&mut holder).await?;
    let server = store.settings.serve()?;
    assert!(judged_by(&mut sql, 3, 3).await?, "{}", server.log());
    let denied = [finding("left-pad", "MIT", "denied", Some("MIT"), 3)];
    for n in 1..=3 {
        assert_eq!(license_findings(&mut sql, &id(n), "sbom").await?, denied);
    }
    Ok(())
}

#[sqlx::test(migrations = false)]
async fn licences_that_cannot_be_judged_do_not_stop_the_others(superuser: PgPool) -> TestResult {
    let store = Store::create(&superuser, "licencebroken").await?;
    let mut sql = store.sql().await?;
    fleet(&mut sql).await?;
    let set =
        "UPDATE license.package_licenses SET licenses = $2::jsonb WHERE artifact_id = $1::uuid";
    query(set)
        .bind(id(2))
        .bind("[\"MIT\"]")
        .execute(&mut sql)
        .await?;
    let server = store.settings.serve()?;
    let others = [Some(0), None, Some(0)];
    assert!(
        versions_become(&mut sql, &others).await?,
        "{}",
        server.log()
    );
    let mut state = None;
    for _ in 0..240 {
        state = query_scalar::<_, String>(
            "SELECT state::text FROM river.river_job WHERE kind = 'license.policy'",
        )
        .fetch_optional(&mut sql)
        .await?;
        if state.as_deref() == Some("retryable") {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    }
    assert_eq!(state.as_deref(), Some("retryable"), "{}", server.log());
    let auditor = store.session_for("auditor").await?;
    let posture = get(&server, "/api/v1/posture", &auditor)?;
    assert_eq!(posture["checking"]["judging"], 1, "it stays in the backlog");

    query(set)
        .bind(id(2))
        .bind(r#"[{"value": "MIT", "spdx": true}]"#)
        .execute(&mut sql)
        .await?;
    query("UPDATE river.river_job SET scheduled_at = now() WHERE kind = 'license.policy'")
        .execute(&mut sql)
        .await?;
    assert!(judged_by(&mut sql, 0, 3).await?, "{}", server.log());
    Ok(())
}

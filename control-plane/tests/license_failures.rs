//! Story 7.1 tests (`test-db` step, served binary, the pinned Grant behind a switch): a failure is a coverage gap
//! with its reason and retry and never "no licence"; an answer belongs to one SBOM, also when it changes in a run.

use crate::blackbox::{
    Server, TestResult,
    database::Store,
    findings::get,
    license::{GrantSwitch, SBOM, evaluation, evaluation_becomes, job_becomes, prints},
    sbom::FakeSyft,
    scan::{FakeGrype, scan_becomes, served_with_sbom},
};
use serde_json::{Value, json};
use sqlx::{PgConnection, PgPool, query, query_scalar};

const NOT_AN_SBOM: &str = "[0000] DEBUG config file: grant.yaml\n[0001] DEBUG unable to determine SBOM or \
     licenses for sbom.json: sbom format not recognized\n";
const REASON: &str = "Grant exited with status 1: unable to determine SBOM or licenses for sbom.json: \
     sbom format not recognized";

async fn number(sql: &mut PgConnection, statement: &'static str) -> TestResult<i64> {
    Ok(query_scalar(statement).fetch_one(sql).await?)
}

/// The digest of the stored SBOM.
async fn stored(sql: &mut PgConnection) -> TestResult<String> {
    Ok(query_scalar("SELECT sbom_digest FROM inventory.sboms")
        .fetch_one(sql)
        .await?)
}

/// Check again, until Syft's new SBOM is stored; gives its digest.
async fn new_sbom(
    server: &Server,
    analyst: &str,
    artifact: &str,
    sql: &mut PgConnection,
) -> TestResult<String> {
    let before = stored(sql).await?;
    let checks = format!("/api/v1/artifacts/{artifact}/checks");
    assert_eq!(server.with_session("POST", &checks, analyst)?.status, 202);
    for _ in 0..240 {
        let now = stored(sql).await?;
        if now != before {
            return Ok(now);
        }
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    }
    Err(format!("no new SBOM:\n{}", server.log()).into())
}

#[sqlx::test(migrations = false)]
async fn a_failure_is_a_gap_with_its_reason_until_a_retry_works(superuser: PgPool) -> TestResult {
    let mut store = Store::create(&superuser, "licencefail").await?;
    let (grype, syft, grant) = (FakeGrype::new()?, FakeSyft::new("")?, GrantSwitch::new()?);
    prints(&syft, SBOM)?;
    grant.set("fail", Some(NOT_AN_SBOM))?;
    let env = vec![grant.env()];
    let (server, _registry, artifact) = served_with_sbom(&mut store, &grype, &syft, env).await?;
    let mut sql = store.sql().await?;
    assert!(
        job_becomes(&mut sql, &artifact, "retryable", 1).await?
            && scan_becomes(&mut sql, &artifact, "done").await?,
        "{}",
        server.log()
    );

    // From the stored failure, at the end of the attempt; River's `errors` have its start, which a slow run moves away.
    let wait: f64 = query_scalar(
        "SELECT extract(epoch FROM j.scheduled_at - e.failed_at)::float8 FROM river.river_job j \
         JOIN license.evaluations e ON e.artifact_id::text = j.args->>'artifact_id' \
         WHERE j.kind = 'license.artifact' AND j.state = 'retryable' AND j.attempt = 1",
    )
    .fetch_one(&mut sql)
    .await?;
    assert!((55.0..=65.0).contains(&wait), "retries after 1 min: {wait}");

    let auditor = store.session_for("auditor").await?;
    let list = get(&server, "/api/v1/artifacts", &auditor)?;
    assert_eq!(list["items"][0]["license_failed"], true, "{list}");
    let path = format!("/api/v1/artifacts/{artifact}");
    let detail = get(&server, &path, &auditor)?;
    let licenses = &detail["licenses"];
    assert_eq!(licenses["state"], "failed", "{detail}");
    assert_eq!(licenses["reason"], REASON);
    assert_eq!(licenses["attempt"], 1);
    assert!(licenses["failed_at"].is_string() && licenses["next_attempt_at"].is_string());
    assert_eq!(
        licenses.get("unknown"),
        None,
        "nothing is said of a licence"
    );
    // The check for findings stands apart.
    assert_eq!(detail["state"], "checked");
    assert_eq!(detail["issues"], 5);
    assert_eq!(detail.get("failure"), None);
    let list = get(&server, &format!("{path}/packages"), &auditor)?;
    let items = list["items"].as_array().ok_or("no packages")?;
    assert_eq!(items.len(), 14);
    assert!(
        items.iter().all(|item| item.get("licenses").is_none()),
        "never an empty list, which means no licence: {list}"
    );
    let posture = get(&server, "/api/v1/posture", &auditor)?;
    assert_eq!(
        posture["provenance"]["coverage"]["licenses"],
        json!({ "evaluated": 0, "failed": 1, "waiting": 0 })
    );
    let gaps: Vec<&Value> = (posture["gaps"].as_array().into_iter().flatten())
        .filter(|gap| gap["kind"] == "license_failed")
        .collect();
    assert_eq!(gaps.len(), 1, "{posture}");
    assert_eq!(
        (&gaps[0]["count"], &gaps[0]["source"]["count"]),
        (&json!(1), &json!(1))
    );
    let caveat = json!("1 piece of software has a failed license evaluation.");
    let caveats = posture["provenance"]["caveats"].as_array();
    assert!(
        caveats.is_some_and(|all| all.contains(&caveat)),
        "{posture}"
    );
    // What vulnerability answers say does not change with it.
    let answer = server.answered(&auditor, "one@1.0")?;
    let provenance = &answer["provenance"];
    assert_eq!(provenance["coverage"]["scanned"], 1);
    let words = answer.to_string();
    assert!(
        !words.contains("license") && !words.contains("\"grant\""),
        "{words}"
    );

    // Check again makes the retry due; the same failure writes no history version.
    let analyst = store.session_for("analyst").await?;
    let checks = format!("{path}/checks");
    assert_eq!(server.with_session("POST", &checks, &analyst)?.status, 202);
    assert!(
        job_becomes(&mut sql, &artifact, "retryable", 2).await?,
        "{}",
        server.log()
    );
    let versions = "SELECT count(*) FROM license.evaluations_history";
    assert_eq!(number(&mut sql, versions).await?, 0);

    grant.set("fail", None)?;
    assert_eq!(server.with_session("POST", &checks, &analyst)?.status, 202);
    assert!(
        evaluation_becomes(&mut sql, &artifact, "done").await?,
        "{}",
        server.log()
    );
    let posture = get(&server, "/api/v1/posture", &auditor)?;
    assert!(!posture["gaps"].to_string().contains("license_failed"));
    // Story 7.3: the reading after a failure is judged as it is stored, so nothing waits for a policy job.
    assert_eq!(posture["checking"].get("judging"), None, "{posture}");
    assert_eq!(
        get(&server, &path, &auditor)?["licenses"]["policy"]["version"],
        0
    );
    let list = get(&server, "/api/v1/artifacts", &auditor)?;
    assert_eq!(list["items"][0].get("license_failed"), None, "{list}");

    // A failure on the same SBOM keeps the answer that is known.
    let answer = evaluation(&mut sql, &artifact).await?;
    grant.set("fail", Some(NOT_AN_SBOM))?;
    assert_eq!(server.with_session("POST", &checks, &analyst)?.status, 202);
    assert!(
        job_becomes(&mut sql, &artifact, "retryable", 1).await?,
        "{}",
        server.log()
    );
    assert_eq!(evaluation(&mut sql, &artifact).await?, answer);
    let detail = get(&server, &path, &auditor)?;
    assert_eq!(detail["licenses"]["state"], "checked");
    Ok(())
}

#[sqlx::test(migrations = false)]
async fn packages_that_grant_leaves_out_are_a_failure(superuser: PgPool) -> TestResult {
    let mut store = Store::create(&superuser, "licenceleftout").await?;
    let (grype, syft, grant) = (FakeGrype::new()?, FakeSyft::new("")?, GrantSwitch::new()?);
    prints(&syft, SBOM)?;
    // What Grant prints when it takes a file for a licence text.
    let compliant = json!({ "version": "0.8.1", "run": { "targets": [
        { "evaluation": { "status": "compliant", "findings": { "packages": [] } } }] } });
    grant.set("output", Some(&compliant.to_string()))?;
    let env = vec![grant.env()];
    let (server, _registry, artifact) = served_with_sbom(&mut store, &grype, &syft, env).await?;
    let mut sql = store.sql().await?;
    assert!(
        evaluation_becomes(&mut sql, &artifact, "failed").await?,
        "{}",
        server.log()
    );
    let reason = evaluation(&mut sql, &artifact).await?.and_then(|row| row.2);
    assert_eq!(
        reason.as_deref(),
        Some("Grant left out 15 of the 15 packages of the SBOM")
    );
    let entries = "SELECT count(*) FROM evidence.ledger WHERE entry_type = 'license.evaluated'";
    assert_eq!(number(&mut sql, entries).await?, 0);
    Ok(())
}

#[sqlx::test(migrations = false)]
async fn a_new_sbom_waits_for_its_own_answer(superuser: PgPool) -> TestResult {
    let mut store = Store::create(&superuser, "licencenew").await?;
    let (grype, syft, grant) = (FakeGrype::new()?, FakeSyft::new("")?, GrantSwitch::new()?);
    prints(&syft, SBOM)?;
    let env = vec![grant.env()];
    let (server, _registry, artifact) = served_with_sbom(&mut store, &grype, &syft, env).await?;
    let mut sql = store.sql().await?;
    assert!(
        evaluation_becomes(&mut sql, &artifact, "done").await?,
        "{}",
        server.log()
    );

    // The old licences no longer count while Grant runs on the second SBOM.
    grant.set("slow", Some(""))?;
    let analyst = store.session_for("analyst").await?;
    prints(&syft, &SBOM.replace("Expat", "Zlib"))?;
    let second = new_sbom(&server, &analyst, &artifact, &mut sql).await?;
    assert!(
        job_becomes(&mut sql, &artifact, "running", 1).await?,
        "{}",
        server.log()
    );
    let path = format!("/api/v1/artifacts/{artifact}");
    let detail = get(&server, &path, &analyst)?;
    assert_eq!(
        detail["licenses"],
        json!({ "state": "waiting", "source": "sbom" })
    );
    let list = get(&server, &format!("{path}/packages"), &analyst)?;
    assert!(!list.to_string().contains("licenses"), "{list}");

    // A third one during that run: the same job runs one more time.
    prints(&syft, &SBOM.replace("Expat", "Beerware"))?;
    let third = new_sbom(&server, &analyst, &artifact, &mut sql).await?;
    assert_ne!(second, third);
    grant.set("slow", None)?;
    assert!(
        evaluation_becomes(&mut sql, &artifact, "done").await?,
        "{}",
        server.log()
    );
    let current = evaluation(&mut sql, &artifact).await?;
    assert_eq!(current, Some(("done".to_owned(), third.clone(), None)));
    let read: Vec<String> = query_scalar(
        "SELECT payload->>'sbom_digest' FROM evidence.ledger \
         WHERE entry_type = 'license.evaluated' ORDER BY seq DESC LIMIT 2",
    )
    .fetch_all(&mut sql)
    .await?;
    assert_eq!(read, [third, second]);
    let stored: String =
        query_scalar("SELECT licenses::text FROM license.package_licenses WHERE name = 'expat'")
            .fetch_one(&mut sql)
            .await?;
    assert!(stored.contains("Beerware"), "{stored}");

    // A fourth one that Grant cannot read: its failure replaces the licences of the third.
    grant.set("fail", Some(NOT_AN_SBOM))?;
    prints(&syft, &SBOM.replace("Expat", "Curl"))?;
    let fourth = new_sbom(&server, &analyst, &artifact, &mut sql).await?;
    assert!(
        evaluation_becomes(&mut sql, &artifact, "failed").await?
            && job_becomes(&mut sql, &artifact, "retryable", 1).await?,
        "{}",
        server.log()
    );
    let current = evaluation(&mut sql, &artifact).await?;
    let failed = ("failed".to_owned(), fourth, Some(REASON.to_owned()));
    assert_eq!(current, Some(failed));
    for left in [
        "SELECT count(*) FROM license.package_licenses",
        "SELECT count(*) FROM license.findings",
    ] {
        assert_eq!(number(&mut sql, left).await?, 0, "{left}");
    }
    let detail = get(&server, &path, &analyst)?;
    assert_eq!(detail["licenses"]["state"], "failed");

    // The next SBOM does not wait for the backoff of that failure. Its job comes by SQL: Check again would
    // make the retry due by itself.
    grant.set("fail", None)?;
    prints(&syft, &SBOM.replace("Expat", "Boost"))?;
    query(
        "UPDATE river.river_job SET scheduled_at = now() + interval '1 hour' \
         WHERE kind = 'license.artifact' AND state = 'retryable'",
    )
    .execute(&mut sql)
    .await?;
    query(
        "INSERT INTO river.river_job (args, kind, max_attempts, queue, state) \
         VALUES (jsonb_build_object('artifact_id', $1::text, 'recheck', true), \
         'inventory.sbom', 32767, 'sbom', 'available')",
    )
    .bind(&artifact)
    .execute(&mut sql)
    .await?;
    assert!(
        evaluation_becomes(&mut sql, &artifact, "done").await?,
        "{}",
        server.log()
    );
    Ok(())
}

//! Story 7.1 tests (`test-db` step, served binary, the pinned Grant on the SBOM of a fake Syft): the licences of
//! each package, their ledger entry and answers, the run beside Grype, and the evaluation of an SBOM from before.
//! Failures and new SBOMs are in `license_failures.rs`.

use crate::blackbox::{
    TestResult, becomes_true,
    database::Store,
    findings::get,
    license::{GrantSwitch, SBOM, evaluation, evaluation_becomes, job_becomes, open_job, prints},
    sbom::FakeSyft,
    scan::{FakeGrype, fake_syft, scan_becomes, served_with_sbom},
};
use serde_json::{Value, json};
use sqlx::{PgPool, query, query_as, query_scalar};

#[sqlx::test(migrations = false)]
async fn a_stored_sbom_gets_its_licences_while_grype_still_runs(superuser: PgPool) -> TestResult {
    let mut store = Store::create(&superuser, "licences").await?;
    let (grype, syft) = (FakeGrype::new()?, FakeSyft::new("")?);
    prints(&syft, SBOM)?;
    grype.slow(true)?;
    let (server, _registry, artifact) = served_with_sbom(&mut store, &grype, &syft, vec![]).await?;
    let mut sql = store.sql().await?;
    assert!(
        evaluation_becomes(&mut sql, &artifact, "done").await?,
        "{}",
        server.log()
    );
    // AC 3: beside the scan, not after it.
    let scans: i64 = query_scalar("SELECT count(*) FROM scan.scans WHERE status = 'done'")
        .fetch_one(&mut sql)
        .await?;
    assert_eq!(scans, 0, "Grype still runs");

    let (version, packages, unknown, key, sbom_digest): (String, i32, i32, String, String) =
        query_as(
            "SELECT grant_version, package_count, unknown_count, output_key, sbom_digest \
             FROM license.evaluations WHERE artifact_id = $1::uuid",
        )
        .bind(&artifact)
        .fetch_one(&mut sql)
        .await?;
    let pin = format!("\"github:anchore/grant\" = \"{version}\"");
    assert!(include_str!("../../mise.toml").contains(&pin), "{version}");
    assert_eq!((packages, unknown), (14, 5));
    let stored = store.object_store.objects();
    let (_, output) = stored
        .iter()
        .find(|(name, _)| *name == key)
        .ok_or("no Grant output in the object store")?;
    let output: Value = serde_json::from_slice(output)?;
    assert_eq!(output["version"], version.as_str(), "Grant's whole output");
    let entries: Vec<(String, Value, Option<String>, Value, String)> = query_as(
        "SELECT subject, payload, payload_digest, tool_versions, actor FROM evidence.ledger \
         WHERE entry_type = 'license.evaluated'",
    )
    .fetch_all(&mut sql)
    .await?;
    let payload = json!({ "artifact_id": artifact, "source": "sbom", "sbom_digest": sbom_digest,
        "package_count": 14, "unknown_count": 5, "policy_version": 0, "violation_count": 0,
        "warning_count": 0, "output_key": key });
    assert_eq!(
        entries,
        [(
            format!("artifact:{artifact}"),
            payload,
            Some(key.replacen('/', ":", 1)),
            json!({ "grant": version }),
            "system:license".to_owned()
        )]
    );
    let left: Vec<String> = std::fs::read_dir(&server.temp)?
        .flatten()
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .filter(|name| name.starts_with("supply-chain-grant-"))
        .collect();
    assert!(left.is_empty(), "the run folder is removed: {left:?}");

    // The packages list and the package index name the same packages.
    let auditor = store.session_for("auditor").await?;
    let path = format!("/api/v1/artifacts/{artifact}");
    let list = get(&server, &format!("{path}/packages?limit=100"), &auditor)?;
    let shown: Vec<(&str, &Value)> = (list["items"].as_array().into_iter().flatten())
        .map(|item| (item["name"].as_str().unwrap_or_default(), &item["licenses"]))
        .collect();
    let known = |value: &str| json!([{ "value": value, "spdx": true }]);
    let unlisted = |value: &str| json!([{ "value": value, "spdx": false }]);
    let twice = json!([{ "value": "ISC", "spdx": true }, { "value": "MIT", "spdx": true }]);
    let alone = json!([{ "value": "MIT", "spdx": true }, { "value": "MIT OR ISC", "spdx": true }]);
    let expected = [
        ("alone", alone),
        ("both", known("MPL-2.0 AND MIT")),
        ("expat", unlisted("Expat")),
        ("hash", json!([])),
        (
            "jar",
            known("GPL-2.0-only WITH Classpath-exception-2.0 OR MIT"),
        ),
        ("jar", known("Apache-2.0")),
        (
            "nested",
            known("GPL-2.0-or-later AND (MIT OR LGPL-2.1-only)"),
        ),
        ("none", json!([])),
        ("nulx", known("MIT")),
        ("one", known("MIT")),
        ("part", unlisted("MIT AND LicenseRef-x")),
        ("plus", known("GPL-2.0+ OR Apache-1.0+")),
        ("twice", twice),
        ("words", unlisted("GPL-2+ and MIT or something")),
    ];
    let expected: Vec<(&str, &Value)> = expected.iter().map(|(name, of)| (*name, of)).collect();
    assert_eq!(shown, expected);

    let detail = get(&server, &path, &auditor)?;
    let licenses = &detail["licenses"];
    assert_eq!(licenses["state"], "checked", "{detail}");
    assert_eq!(licenses["unknown"], 5);
    assert_eq!(licenses["grant_version"], version.as_str());
    assert!(licenses["evaluated_at"].is_string());
    let posture = get(&server, "/api/v1/posture", &auditor)?;
    for answer in [&detail, &posture] {
        let sources = answer["provenance"]["sources"].as_array();
        let grant: Vec<&Value> = (sources.into_iter().flatten())
            .filter(|source| source["name"] == "grant")
            .collect();
        assert_eq!(grant.len(), 1, "{answer}");
        assert_eq!(grant[0]["version"], version.as_str());
        assert_eq!(grant[0]["count"], 1);
    }
    assert_eq!(
        posture["provenance"]["coverage"]["licenses"],
        json!({ "evaluated": 1, "failed": 0, "waiting": 0 })
    );
    assert_eq!(posture["checking"].get("licensing"), None);

    grype.slow(false)?;
    assert!(
        scan_becomes(&mut sql, &artifact, "done").await?,
        "{}",
        server.log()
    );
    Ok(())
}

#[sqlx::test(migrations = false)]
async fn an_sbom_from_before_is_evaluated_after_a_start(superuser: PgPool) -> TestResult {
    let mut store = Store::create(&superuser, "licencesbefore").await?;
    let (grype, syft, grant) = (FakeGrype::new()?, fake_syft()?, GrantSwitch::new()?);
    let env = vec![grant.env()];
    let (mut server, _registry, artifact) =
        served_with_sbom(&mut store, &grype, &syft, env).await?;
    let mut sql = store.sql().await?;
    assert!(
        evaluation_becomes(&mut sql, &artifact, "done").await?
            && scan_becomes(&mut sql, &artifact, "done").await?,
        "{}",
        server.log()
    );
    // As an instance was before this story: an SBOM and a scan, and nothing of a licence. NOTE: every job goes, since
    // the kill can leave the finished scan's job `running`, which reads as a step until River rescues it.
    server.stop();
    for statement in [
        "DELETE FROM license.package_licenses",
        "DELETE FROM license.evaluations",
        "DELETE FROM river.river_job",
    ] {
        query(statement).execute(&mut sql).await?;
    }
    grant.set("slow", Some(""))?;
    let server = store.settings.serve()?;
    assert!(
        job_becomes(&mut sql, &artifact, "running", 1).await?,
        "{}",
        server.log()
    );
    let priority: i16 =
        query_scalar("SELECT priority FROM river.river_job WHERE kind = 'license.artifact'")
            .fetch_one(&mut sql)
            .await?;
    assert_eq!(priority, 4, "new software goes before the backfill");

    let auditor = store.session_for("auditor").await?;
    let posture = get(&server, "/api/v1/posture", &auditor)?;
    assert_eq!(posture["provenance"]["coverage"]["scanned"], 1);
    assert_eq!(
        (
            &posture["checking"]["active"],
            &posture["checking"]["licensing"]
        ),
        (&json!(true), &json!(1)),
        "the backlog shows in the Checking band"
    );
    let path = format!("/api/v1/artifacts/{artifact}");
    let detail = get(&server, &path, &auditor)?;
    assert_eq!(
        detail["licenses"],
        json!({ "state": "waiting", "source": "sbom" })
    );
    assert_eq!(detail["state"], "checked");
    // The start can scan again on its DB; after that, licences alone are no step of a check.
    let no_step = becomes_true(std::time::Duration::from_secs(120), || {
        Ok(get(&server, &path, &auditor)?.get("step").is_none())
    })?;
    assert!(no_step, "{}", server.log());
    let job = open_job(&mut sql, &artifact).await?;
    assert_eq!(job.map(|(state, _)| state), Some("running".to_owned()));

    grant.set("slow", None)?;
    assert!(
        evaluation_becomes(&mut sql, &artifact, "done").await?,
        "{}",
        server.log()
    );
    let posture = get(&server, "/api/v1/posture", &auditor)?;
    assert_eq!(posture["checking"].get("licensing"), None);
    // The start also began a re-evaluation run, which ends only on a tick of its loop (30 s).
    let idle = becomes_true(std::time::Duration::from_secs(120), || {
        Ok(get(&server, "/api/v1/posture", &auditor)?["checking"] == json!({ "active": false }))
    })?;
    assert!(idle, "{}", server.log());
    // An SBOM without packages is read: there is no unknown licence in it.
    let detail = get(&server, &path, &auditor)?;
    assert_eq!(detail["licenses"]["state"], "checked");
    assert_eq!(detail["licenses"]["unknown"], 0);
    assert_eq!(detail["packages"]["count"], 0);
    let rows = evaluation(&mut sql, &artifact).await?;
    assert_eq!(rows.map(|row| row.0), Some("done".to_owned()));
    Ok(())
}

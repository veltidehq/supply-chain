//! Story 7.2 tests (`test-db` step, served binary, the pinned Grant behind a switch): an image result that differs
//! from the SBOM's, one that failed, and a source that changes while Grant runs.

use crate::blackbox::{
    Server, TestResult,
    database::Store,
    findings::get,
    license::{GrantSwitch, LICENSE_SOURCE, SBOM, job_becomes, prints, result_becomes},
    sbom::FakeSyft,
    scan::{FakeGrype, served_with_sbom},
};
use serde_json::{Value, json};
use sqlx::{AssertSqlSafe, PgPool, query_scalar};

fn choose(server: &Server, admin: &str, version: i64, source: &str) -> TestResult {
    let input = json!({ "version": version, "source": source });
    let response = server.json_call(admin, "PUT", LICENSE_SOURCE, &input)?;
    assert_eq!(response.status, 200, "{}", response.body);
    Ok(())
}

/// Grant's answer about an image that has `one` and `twice` of the SBOM, and `bundled` beside it.
fn image_output() -> String {
    let package = |name: &str, kind: &str, licenses: &[&str]| {
        let licenses: Vec<Value> = licenses.iter().map(|id| json!({ "id": id })).collect();
        json!({ "name": name, "type": kind, "version": "1.0", "licenses": licenses })
    };
    let packages = [
        package("one", "npm", &["Apache-2.0"]),
        package("twice", "npm", &["MIT", "ISC"]),
        package("bundled", "npm", &["GPL-3.0-only"]),
    ];
    json!({ "version": "0.8.1", "run": { "targets": [
        { "evaluation": { "status": "noncompliant", "findings": { "packages": packages } } }] } })
    .to_string()
}

#[sqlx::test(migrations = false)]
async fn two_results_stay_beside_each_other(superuser: PgPool) -> TestResult {
    let mut store = Store::create(&superuser, "licencediffer").await?;
    let (grype, syft, grant) = (FakeGrype::new()?, FakeSyft::new("")?, GrantSwitch::new()?);
    prints(&syft, SBOM)?;
    let env = vec![grant.env()];
    let (server, registry, artifact) = served_with_sbom(&mut store, &grype, &syft, env).await?;
    let mut sql = store.sql().await?;
    assert!(
        result_becomes(&mut sql, &artifact, "sbom", "done").await?,
        "{}",
        server.log()
    );
    let (admin, auditor) = (
        store.session_for("admin").await?,
        store.session_for("auditor").await?,
    );
    let path = format!("/api/v1/artifacts/{artifact}");

    // A registry that refuses the image has its own words, and Grant does not run.
    registry.break_reads(|path| path.contains("/manifests/"));
    choose(&server, &admin, 0, "image")?;
    assert!(
        job_becomes(&mut sql, &artifact, "retryable", 1).await?,
        "{}",
        server.log()
    );
    let licenses = get(&server, &path, &auditor)?["licenses"].clone();
    let reason = licenses["reason"].as_str().unwrap_or_default();
    assert!(
        reason.starts_with("the registry refused or failed: "),
        "{licenses}"
    );
    assert_eq!(licenses["others"][0]["source"], "sbom", "{licenses}");
    registry.recover();
    choose(&server, &admin, 1, "sbom")?;

    // Grant says nothing when it cannot read an image: a gap with words, and the SBOM's result stays.
    grant.set("fail", Some("[0000] DEBUG config file: grant.yaml\n"))?;
    choose(&server, &admin, 2, "image")?;
    assert!(
        job_becomes(&mut sql, &artifact, "retryable", 2).await?,
        "{}",
        server.log()
    );
    let licenses = get(&server, &path, &auditor)?["licenses"].clone();
    assert_eq!(
        (&licenses["state"], &licenses["source"]),
        (&json!("failed"), &json!("image")),
        "{licenses}"
    );
    assert_eq!(
        licenses["reason"],
        "Grant could not read the image and gave no reason"
    );
    let other = &licenses["others"][0];
    assert_eq!(
        (&other["source"], &other["unknown"]),
        (&json!("sbom"), &json!(5))
    );
    assert_eq!(other.get("differing"), None, "nothing to compare with");
    let list = get(&server, "/api/v1/artifacts", &auditor)?;
    assert_eq!(list["items"][0]["license_failed"], true);
    let posture = get(&server, "/api/v1/posture", &auditor)?;
    assert_eq!(
        posture["provenance"]["coverage"]["licenses"],
        json!({ "evaluated": 0, "failed": 1, "waiting": 0 })
    );
    let packages = get(&server, &format!("{path}/packages?limit=100"), &auditor)?;
    let one = item(&packages, "one");
    assert_eq!(one.get("licenses"), None, "never \"no licence\": {one}");
    let known = json!([{ "value": "MIT", "spdx": true }]);
    assert_eq!(
        one["license_results"],
        json!([{ "source": "sbom", "listed": true, "licenses": known }])
    );

    // The stored SBOM counts again at once, without a run; then the image, whose job is due at once.
    choose(&server, &admin, 3, "sbom")?;
    assert_eq!(
        get(&server, &path, &auditor)?["licenses"]["state"],
        "checked"
    );
    grant.set("fail", None)?;
    grant.set("output", Some(&image_output()))?;
    choose(&server, &admin, 4, "image")?;
    assert!(
        result_becomes(&mut sql, &artifact, "image", "done").await?,
        "{}",
        server.log()
    );
    let licenses = get(&server, &path, &auditor)?["licenses"].clone();
    // 12 of the 14 packages are not listed; `one` and `twice` are known, as is `bundled`.
    assert_eq!(
        (&licenses["source"], &licenses["unknown"]),
        (&json!("image"), &json!(12)),
        "{licenses}"
    );
    let gpl = json!([{ "value": "GPL-3.0-only", "spdx": true }]);
    assert_eq!(
        licenses["not_in_sbom"],
        json!({ "count": 1, "items": [
            { "name": "bundled", "version": "1.0", "type": "npm", "licenses": gpl }] })
    );
    let other = &licenses["others"][0];
    assert_eq!(
        (&other["source"], &other["differing"]),
        (&json!("sbom"), &json!(13)),
        "all but `twice`: {other}"
    );
    let packages = get(&server, &format!("{path}/packages?limit=100"), &auditor)?;
    assert_eq!(packages["page"]["total"], 14, "the list is the SBOM's");
    let apache = json!([{ "value": "Apache-2.0", "spdx": true }]);
    assert_eq!(item(&packages, "one")["licenses"], apache);
    let left_out = item(&packages, "both");
    assert_eq!(left_out.get("licenses"), None, "{left_out}");
    assert_eq!(
        left_out["license_results"][0],
        json!({ "source": "image", "listed": false, "licenses": [] })
    );
    let posture = get(&server, "/api/v1/posture", &auditor)?;
    assert_eq!(
        posture["provenance"]["coverage"]["licenses"],
        json!({ "evaluated": 1, "failed": 0, "waiting": 0 })
    );

    // Only an image that its registry still lists has the image as its source, whatever the setting says.
    for (change, back) in [
        ("artifact_type = 'oci_artifact'", "artifact_type = 'image'"),
        ("removed_at = now()", "removed_at = NULL"),
    ] {
        let mut sources = Vec::new();
        for set in [change, back] {
            let update = format!("UPDATE inventory.artifacts SET {set} WHERE id = $1::uuid");
            sqlx::query(AssertSqlSafe(update))
                .bind(&artifact)
                .execute(&mut sql)
                .await?;
            let source: String = query_scalar(
                "SELECT source FROM license.current_sources WHERE artifact_id = $1::uuid",
            )
            .bind(&artifact)
            .fetch_one(&mut sql)
            .await?;
            sources.push(source);
        }
        assert_eq!(sources, ["sbom", "image"], "{change}");
    }
    Ok(())
}

fn item(list: &Value, name: &str) -> Value {
    (list["items"].as_array().into_iter().flatten())
        .find(|item| item["name"] == name)
        .cloned()
        .unwrap_or_default()
}

#[sqlx::test(migrations = false)]
async fn a_source_that_changes_during_a_run_is_read_by_the_same_job(
    superuser: PgPool,
) -> TestResult {
    let mut store = Store::create(&superuser, "licencerace").await?;
    let (grype, syft, grant) = (FakeGrype::new()?, FakeSyft::new("")?, GrantSwitch::new()?);
    prints(&syft, SBOM)?;
    grant.set("slow", Some(""))?;
    let env = vec![grant.env()];
    let (server, _registry, artifact) = served_with_sbom(&mut store, &grype, &syft, env).await?;
    let mut sql = store.sql().await?;
    assert!(
        job_becomes(&mut sql, &artifact, "running", 1).await?,
        "{}",
        server.log()
    );
    let admin = store.session_for("admin").await?;
    choose(&server, &admin, 0, "image")?;
    grant.set("slow", None)?;
    assert!(
        result_becomes(&mut sql, &artifact, "sbom", "done").await?
            && result_becomes(&mut sql, &artifact, "image", "done").await?,
        "{}",
        server.log()
    );
    Ok(())
}

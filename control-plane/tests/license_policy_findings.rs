//! Story 7.3 tests (`test-db` step, served binary): the findings that a licence policy gives for the stored licences of
//! one piece of software, without a Grant run, and for a new reading. The fleet is in `license_policy_fleet.rs`.

use crate::blackbox::{
    TestResult,
    database::Store,
    findings::get,
    license::{GrantSwitch, LICENSE_SOURCE, SBOM, evaluation_becomes, prints, result_becomes},
    license_policy::{LicenseFinding, finding, judged_by, license_findings, save},
    sbom::FakeSyft,
    scan::{FakeGrype, served_with_sbom},
};
use serde_json::{Value, json};
use sqlx::{PgPool, query_as, query_scalar};

#[sqlx::test(migrations = false)]
async fn a_policy_judges_stored_licences_without_grant_and_each_new_reading(
    superuser: PgPool,
) -> TestResult {
    let mut store = Store::create(&superuser, "licencejudged").await?;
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
    let (admin, auditor) = (
        store.session_for("admin").await?,
        store.session_for("auditor").await?,
    );
    let path = format!("/api/v1/artifacts/{artifact}");

    // The default: no violation, and one warning for each package without a licence that we know.
    let unknown = ["expat", "hash", "none", "part", "words"];
    let default: Vec<LicenseFinding> = unknown
        .iter()
        .map(|name| finding(name, "", "unknown", None, 0))
        .collect();
    assert_eq!(
        license_findings(&mut sql, &artifact, "sbom").await?,
        default
    );
    let licenses = get(&server, &path, &auditor)?["licenses"].clone();
    assert_eq!(
        licenses["policy"],
        json!({ "version": 0, "violations": 0, "warnings": 0 })
    );

    // From here on a run of Grant fails: the policy needs none.
    grant.set("fail", Some("no run"))?;
    save(
        &server,
        &admin,
        0,
        &["MPL-2.0", "GPL-2.0-or-later"],
        "ignore",
    )?;
    assert!(judged_by(&mut sql, 1, 1).await?, "{}", server.log());
    let mpl = finding("both", "MPL-2.0 AND MIT", "denied", Some("MPL-2.0"), 1);
    let nested = "GPL-2.0-or-later AND (MIT OR LGPL-2.1-only)";
    let nested = finding("nested", nested, "denied", Some("GPL-2.0-or-later"), 1);
    let mut expected = default.clone();
    expected.insert(0, mpl);
    expected.insert(3, nested);
    // `plus` can be used under Apache-1.0+, and the findings from before keep their version.
    assert_eq!(
        license_findings(&mut sql, &artifact, "sbom").await?,
        expected
    );
    let licenses = get(&server, &path, &auditor)?["licenses"].clone();
    assert_eq!(
        (&licenses["policy"], &licenses["unknown"]),
        (
            &json!({ "version": 1, "violations": 2, "warnings": 0 }),
            &json!(5)
        )
    );
    let jobs: i64 =
        query_scalar("SELECT count(*) FROM river.river_job WHERE kind = 'license.artifact'")
            .fetch_one(&mut sql)
            .await?;
    assert_eq!(jobs, 1, "the policy queues no reading");
    let readings: i64 =
        query_scalar("SELECT count(*) FROM evidence.ledger WHERE entry_type = 'license.evaluated'")
            .fetch_one(&mut sql)
            .await?;
    assert_eq!(readings, 1, "no new reading");
    let failed: i64 =
        query_scalar("SELECT count(*) FROM license.evaluations WHERE status = 'failed'")
            .fetch_one(&mut sql)
            .await?;
    assert_eq!(failed, 0);

    // What is no finding any more goes, and its history stays.
    let own = ["MPL-2.0", "LicenseRef-x"];
    save(&server, &admin, 1, &own, "ignore")?;
    assert!(judged_by(&mut sql, 2, 1).await?, "{}", server.log());
    let now = license_findings(&mut sql, &artifact, "sbom").await?;
    let part = finding(
        "part",
        "MIT AND LicenseRef-x",
        "denied",
        Some("LicenseRef-x"),
        2,
    );
    assert!(now.contains(&part), "{now:?}");
    assert!(!now.iter().any(|found| found.0 == "nested"), "{now:?}");
    let closed: Vec<(String, i64)> = query_as(
        "SELECT name, policy_version FROM license.findings_history ORDER BY name, policy_version",
    )
    .fetch_all(&mut sql)
    .await?;
    assert_eq!(closed, [("nested".to_owned(), 1), ("part".to_owned(), 0)]);
    let licenses = get(&server, &path, &auditor)?["licenses"].clone();
    assert_eq!(licenses["unknown"], 4, "an entry names LicenseRef-x");

    // A new reading is judged as it is stored, and the other result keeps its findings.
    save(&server, &admin, 2, &own, "warning")?;
    assert!(judged_by(&mut sql, 3, 1).await?, "{}", server.log());
    let now = license_findings(&mut sql, &artifact, "sbom").await?;
    grant.set("fail", None)?;
    let package = |name: &str, licenses: &[&str]| {
        let licenses: Vec<Value> = licenses.iter().map(|id| json!({ "id": id })).collect();
        json!({ "name": name, "type": "npm", "version": "1.0", "licenses": licenses })
    };
    let output = json!({ "version": "0.8.1", "run": { "targets": [{ "evaluation": {
        "status": "noncompliant", "findings": { "packages":
            [package("one", &["MPL-2.0", "Zlib"]), package("extra", &["MIT"])] } } }] } });
    grant.set("output", Some(&output.to_string()))?;
    let image = json!({ "version": 0, "source": "image" });
    let chosen = server.json_call(&admin, "PUT", LICENSE_SOURCE, &image)?;
    assert_eq!(chosen.status, 200, "{}", chosen.body);
    assert!(
        result_becomes(&mut sql, &artifact, "image", "done").await?,
        "{}",
        server.log()
    );
    let of_image = license_findings(&mut sql, &artifact, "image").await?;
    assert!(
        of_image.contains(&finding("one", "MPL-2.0", "denied", Some("MPL-2.0"), 3)),
        "{of_image:?}"
    );
    assert_eq!(of_image.len(), 16, "13 packages are left out: {of_image:?}");
    assert_eq!(license_findings(&mut sql, &artifact, "sbom").await?, now);
    let entry: Value = query_scalar(
        "SELECT payload FROM evidence.ledger WHERE entry_type = 'license.evaluated' \
         ORDER BY seq DESC LIMIT 1",
    )
    .fetch_one(&mut sql)
    .await?;
    assert_eq!(
        (
            &entry["policy_version"],
            &entry["violation_count"],
            &entry["warning_count"]
        ),
        (&json!(3), &json!(1), &json!(1)),
        "a package with both kinds counts as a violation"
    );
    let licenses = get(&server, &path, &auditor)?["licenses"].clone();
    assert_eq!(
        licenses["policy"],
        json!({ "version": 3, "violations": 1, "warnings": 1 })
    );
    assert_eq!(
        licenses["others"][0]["policy"],
        json!({ "version": 3, "violations": 2, "warnings": 8 })
    );
    Ok(())
}

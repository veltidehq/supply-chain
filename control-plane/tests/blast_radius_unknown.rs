//! Story 6.2 (`test-db` step, served binary with a fake Grype): a known vulnerability that no software has is
//! a scoped zero with its metadata; an unknown one and a malformed question are two different errors.

use serde_json::json;
use sqlx::PgPool;

use crate::blackbox::{
    TestResult,
    blast_radius::{cna, groups, served, software},
    decisions::LOG4J,
    deployment::{A, fleet},
    enrichment_rows::{epss, kev, osv},
    findings::{checked, served as served_without_db},
    graph::followed,
    scan::{DB_VERSION, FakeGrype},
};

const CVE: &str = "CVE-2024-6387";
const ONLY_LISTED: &str = "CVE-2026-0042";

#[sqlx::test(migrations = false)]
async fn a_known_vulnerability_is_a_scoped_zero_and_an_unknown_one_is_an_error(
    superuser: PgPool,
) -> TestResult {
    let grype = FakeGrype::new()?;
    grype.knows(CVE, &["GHSA-2x8c-95vh-gfv4"], "A race in sshd. More.")?;
    grype.knows(LOG4J, &[], "Log4j runs code. More.")?;
    let (store, server, auditor) = served(&superuser, "blast_unknown", &grype).await?;
    let mut sql = store.sql().await?;
    fleet(&mut sql, []).await?;
    checked(&mut sql, DB_VERSION, &[(1, A, false), (2, A, false)]).await?;
    cna(&mut sql, CVE, "OpenSSH has a signal handler race. More.").await?;
    cna(&mut sql, ONLY_LISTED, "Listed, but Grype has no record.").await?;
    osv(&mut sql, &[("2026-12-10", "PYSEC-2026-42")]).await?;
    kev(&mut sql, "2026.12.10", &[(LOG4J, "2021-12-10")]).await?;
    epss(&mut sql, "v2026-12-10", &[(CVE, "0.5")]).await?;
    followed(&mut sql).await?;

    let zero = server.answered(&auditor, "cve-2024-6387")?;
    assert_eq!(software(&zero), Vec::<String>::new());
    assert_eq!(
        zero["counts"],
        json!({ "software": 0, "packages": 0, "vulnerabilities": 0, "findings": 0, "groups": groups(&[]), "exploited": 0 })
    );
    assert_eq!(zero["progress"], json!({ "done": 2, "total": 2 }));
    assert_eq!(zero["provenance"]["coverage"]["scanned"], 2);
    let known = &zero["vulnerability"];
    assert_eq!(known["id"], CVE);
    assert_eq!(known["aliases"], json!([CVE, "GHSA-2x8c-95vh-gfv4"]));
    assert_eq!(known["kev"], false);
    assert_eq!(
        known["sentence"]["text"],
        "OpenSSH has a signal handler race."
    );
    assert_eq!(known["sentence"]["source"], "cve_list");
    let details = &known["details"];
    assert_eq!(details["cna"]["assigner"], "apache");
    assert_eq!(details["cvss"][0]["base_score"], 9.8, "{details}");
    assert_eq!(details["epss"]["value"], 0.5);
    // Without a CNA record, the words are those of the Grype DB.
    let exploited = server.answered(&auditor, LOG4J)?;
    let known = &exploited["vulnerability"];
    assert_eq!(
        (&known["kev"], &known["details"]["kev"]["added"]),
        (&json!(true), &json!("2021-12-10"))
    );
    assert_eq!(known["sentence"]["text"], "Log4j runs code.");
    assert_eq!(known["sentence"]["source"], "grype_db");
    assert!(known["sentence"]["retrieved_at"].is_string());

    // The CVE List or OSV has these, and Grype does not.
    for id in [ONLY_LISTED, "PYSEC-2026-42", "GHSA-aaaa-bbbb-cccc"] {
        let refused = server.end_of(&auditor, id)?;
        assert_eq!(refused.status, 422, "{id}: {}", refused.body);
        let error = refused.json()?["error"].clone();
        assert_eq!(error["code"], "no_vulnerability_record", "{id}");
        let details = &error["details"];
        assert_eq!(
            (&details["id"], &details["db_version"]),
            (&json!(id), &json!(DB_VERSION))
        );
        let feeds: Vec<&str> = (details["freshness"].as_array().into_iter().flatten())
            .filter_map(|feed| feed["feed"].as_str())
            .collect();
        assert!(
            feeds.starts_with(&["vulnerability_db", "sbom_index", "kev"]),
            "{details}"
        );
        let sources = details["sources"].as_array().cloned().unwrap_or_default();
        assert!(
            sources
                .iter()
                .any(|one| one["name"] == "grype_db" && one["version"] == DB_VERSION),
            "{details}"
        );
    }
    let searched = grype.searched();
    assert_eq!(searched.len(), 5, "{searched:?}");
    assert_eq!(
        searched[2],
        format!("db search -o json --limit 0 --vuln {ONLY_LISTED}")
    );

    // What cannot be a question never reaches Grype.
    let long = "a".repeat(301);
    for text in [
        "",
        "CVE-2021",
        "log4j",
        "a@>=2",
        "a@<v2",
        "a@<b>",
        "pkg:npm/a@1",
        "sha256:12",
        "CVE-2021-44228\0",
        &long,
    ] {
        let refused = server.ask(&auditor, text)?;
        assert_eq!(refused.status, 422, "{text:?}: {}", refused.body);
        let (code, message) = refused.error()?;
        assert_eq!(code, "invalid_identifier", "{text:?}");
        assert!(message.contains("log4j-core@2.x"), "{message}");
    }
    for body in [json!({}), json!({ "query": 1 }), json!([])] {
        let path = crate::blackbox::blast_radius::QUERIES;
        let refused = server.json_call(&auditor, "POST", path, &body)?;
        assert_eq!(
            (refused.status, refused.error()?.0.as_str()),
            (400, "invalid_request"),
            "{body}"
        );
    }
    assert_eq!(grype.searched().len(), 5);
    Ok(())
}

#[sqlx::test(migrations = false)]
async fn without_vulnerability_data_nothing_is_known(superuser: PgPool) -> TestResult {
    let (_store, server, auditor) = served_without_db(&superuser, "blast_no_db").await?;
    let refused = server.end_of(&auditor, CVE)?;
    assert_eq!(refused.status, 422, "{}", refused.body);
    let (code, message) = refused.error()?;
    assert_eq!(code, "no_vulnerability_record");
    assert!(
        message.contains("No vulnerability data is loaded"),
        "{message}"
    );
    assert_eq!(
        refused.json()?["error"]["details"]["db_version"],
        json!(null)
    );
    Ok(())
}

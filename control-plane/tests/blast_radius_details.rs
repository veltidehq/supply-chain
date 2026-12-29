//! Story 6.7 (`test-db` step, served binary, rows written by SQL): an answer reads the details of its findings at one
//! time, and each one is the same as in the Findings list and in the detail of the finding.

use serde_json::{Value, json};
use sqlx::{PgPool, query};

use crate::blackbox::{
    TestResult,
    blast_radius::{cna, served},
    decisions::detail,
    deployment::{A, fleet},
    enrichment_rows::{epss, kev},
    findings::{Finding, aliased, checked, get, place},
    graph::followed,
    posture::digest,
    scan::{DB_VERSION, FakeGrype},
    vendor_vex::{document, not_affected},
};

/// No vendor says anything about it, and it comes first.
const ZERO: &str = "CVE-2026-0000";
const ONE: &str = "CVE-2026-0001";
const TWO: &str = "CVE-2026-0002";
const PURL: &str = "pkg:npm/lib@1.0.0";

fn found<'a>(id: &'a str, severity: &'a str, text: &'a str, purl: &'a str) -> Finding<'a> {
    Finding {
        purl: Some(purl),
        description: Some(text),
        ..Finding::new(id, severity)
    }
}

#[sqlx::test(migrations = false)]
async fn each_finding_of_an_answer_is_that_of_the_findings_list(superuser: PgPool) -> TestResult {
    let grype = FakeGrype::new()?;
    let (store, server, auditor) = served(&superuser, "blast_details", &grype).await?;
    let mut sql = store.sql().await?;
    fleet(&mut sql, []).await?;
    // The software 6 is out of scope: its critical finding, its name and its alias count nowhere.
    let all = [1, 2, 3, 4, 5, 6].map(|n| (n, A, n == 6));
    checked(&mut sql, DB_VERSION, &all).await?;
    // The representative place: the severity first, then a CVSS, then the latest check, then the software.
    for (n, name, tags, severity, alias, scored, checked_at) in [
        (1, "shop/b", &["2.0", "1.0"][..], "high", "GHSA-b", true, 9),
        (2, "shop/a", &[], "critical", "GHSA-a", false, 9),
        (3, "shop/a", &["3.0"], "critical", "GHSA-c", true, 1),
        (4, "shop/c", &["1.0"], "critical", "GHSA-a", true, 5),
        (5, "shop/d", &["1.0"], "critical", "GHSA-a", true, 5),
        (6, "aaa", &["0.1"], "critical", "GHSA-x", true, 9),
    ] {
        place(&mut sql, n, name, tags).await?;
        let text = format!("Text {n}. More.");
        aliased(&mut sql, n, &found(ONE, severity, &text, PURL), &[alias]).await?;
        if n < 3 {
            // A second copy in the same software, and another finding of the package.
            let copy = format!("{PURL}?arch=x#{n}");
            aliased(&mut sql, n, &found(ONE, "low", "Copy.", &copy), &[]).await?;
            aliased(&mut sql, n, &found(TWO, "unrated", &text, PURL), &[]).await?;
        }
        if n == 1 {
            aliased(&mut sql, n, &found(ZERO, "critical", &text, PURL), &[]).await?;
        }
        if n == 2 || n == 5 {
            // The same vulnerability in another version of the package, with a fix and other places.
            let newer = format!("Newer {n}. More.");
            let newer = Finding {
                version: "1.1.0",
                fix_state: "fixed",
                fix_versions: &["1.2.0"],
                ..found(ONE, "medium", &newer, "pkg:npm/lib@1.1.0")
            };
            aliased(&mut sql, n, &newer, &[]).await?;
        }
        let row = "UPDATE scan.findings SET cvss = CASE WHEN $2 THEN '[]'::jsonb END, \
                   source = CASE WHEN $3 = 5 THEN 'osv' ELSE source END \
                   WHERE artifact_id = ('00000000-0000-7000-8000-' || lpad($1, 12, '0'))::uuid";
        query(row)
            .bind(n.to_string())
            .bind(scored)
            .bind(checked_at)
            .execute(&mut sql)
            .await?;
        let time = "UPDATE scan.scans SET evaluated_at = '2026-12-01'::timestamptz + $2 * interval '1 hour' \
                    WHERE artifact_id = ('00000000-0000-7000-8000-' || lpad($1, 12, '0'))::uuid";
        query(time)
            .bind(n.to_string())
            .bind(checked_at)
            .execute(&mut sql)
            .await?;
    }
    kev(&mut sql, "2026.12.01", &[(TWO, "2026-11-01")]).await?;
    epss(&mut sql, "2026-12-01", &[(ONE, "0.12345"), (ZERO, "0.9")]).await?;
    cna(&mut sql, TWO, "The CNA says so. More.").await?;
    let analyst = store.session_for("analyst").await?;
    let before = get(&server, "/api/v1/findings?limit=100", &auditor)?;
    let mut before = before["items"].as_array().cloned().unwrap_or_default();
    before.retain(|one| one["vulnerability_id"] == ONE && one["package"]["version"] == "1.0.0");
    let issue = before[0]["id"].as_str().unwrap_or_default().to_owned();
    server.decided(&analyst, &issue, "fix_planned")?;
    server.decided_for(&analyst, &issue, 1, "not_affected")?;
    for (vendor, id) in [("acme", ONE), ("beta", TWO), ("gamma", "GHSA-b")] {
        let mut statement = not_affected(&json!([{ "@id": PURL }]));
        statement["vulnerability"] = json!({ "name": id });
        server.imported_vex(
            &analyst,
            &document(vendor, 1, "2026-12-01T00:00:00Z", &json!([statement])),
        )?;
    }
    followed(&mut sql).await?;

    let list = get(&server, "/api/v1/findings?limit=100", &auditor)?;
    let listed = list["items"].as_array().cloned().unwrap_or_default();
    assert_eq!(listed.len(), 4, "{list}");
    let first = digest(1);
    for (text, count) in [(ONE, 2), ("lib@1.x", 4), (first.as_str(), 3)] {
        let answer = server.answered(&auditor, text)?;
        let items = answer["findings"]["items"].as_array().cloned();
        let items: Vec<Value> = items.unwrap_or_default();
        assert_eq!(items.len(), count, "{text}: {answer}");
        let same: Vec<&Value> = listed
            .iter()
            .filter(|one| items.iter().any(|item| item["issue"]["id"] == one["id"]))
            .collect();
        let issues: Vec<&Value> = items.iter().map(|item| &item["issue"]).collect();
        assert_eq!(issues, same, "{text}");
        for item in &items {
            let id = item["issue"]["id"].as_str().unwrap_or_default();
            let detail = detail(&server, &auditor, id)?;
            assert_eq!(item["vendor_claims"], detail["vendor_claims"], "{text}");
            let issue = &item["issue"];
            let named = issue["vulnerability_id"] != ZERO && issue["package"]["version"] == "1.0.0";
            let claims = item["vendor_claims"].as_array().map(Vec::len);
            assert_eq!(
                claims.is_some_and(|count| count > 0),
                named,
                "{text}: {item}"
            );
        }
    }
    Ok(())
}

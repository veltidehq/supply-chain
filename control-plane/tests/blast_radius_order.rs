//! Story 6.3 (`test-db` step, served binary, rows written by SQL): the order of the software that a reader asks
//! for, over the whole answer and not over one page of it.

use serde_json::Value;
use sqlx::PgPool;

use crate::blackbox::{
    TestResult,
    blast_radius::{QUERIES, findings, groups, log4j, served},
    decisions::{LOG4J, issue_id},
    deployment::{A, PROD, cluster, fleet, running},
    enrichment_rows::kev,
    findings::{Finding, checked, finding, place},
    graph::followed,
    posture::digest,
    scan::{DB_VERSION, FakeGrype},
};

const EXPLOITED: &str = "CVE-2021-4104";

fn names(answer: &Value) -> Vec<&str> {
    let items = answer["software"]["items"].as_array().into_iter().flatten();
    items
        .map(|one| one["software"]["name"].as_str().unwrap_or_default())
        .collect()
}

#[sqlx::test(migrations = false)]
async fn a_sort_orders_the_whole_answer_and_a_cursor_belongs_to_it(
    superuser: PgPool,
) -> TestResult {
    let grype = FakeGrype::new()?;
    let (store, server, auditor) = served(&superuser, "blast_order", &grype).await?;
    let mut sql = store.sql().await?;
    fleet(&mut sql, []).await?;
    checked(
        &mut sql,
        DB_VERSION,
        &(1..=60).map(|n| (n, A, false)).collect::<Vec<_>>(),
    )
    .await?;
    for n in 1..=60 {
        place(&mut sql, n, &format!("app-{n:02}"), &[&format!("1.{n}")]).await?;
        finding(&mut sql, n, &log4j(LOG4J, "high", "2.14.1")).await?;
    }
    finding(&mut sql, 50, &log4j("CVE-2021-45046", "critical", "2.14.1")).await?;
    // The lowest severity, exploited; its package comes after that of a higher one.
    finding(&mut sql, 20, &log4j(EXPLOITED, "low", "2.14.1")).await?;
    let other = Finding {
        name: "a-lib",
        ..Finding::new("CVE-2026-0001", "medium")
    };
    finding(&mut sql, 20, &other).await?;
    // The same exploited one beside a critical one.
    finding(&mut sql, 30, &log4j(EXPLOITED, "low", "2.14.1")).await?;
    finding(&mut sql, 30, &log4j("CVE-2021-45046", "critical", "2.14.1")).await?;
    kev(&mut sql, "2026.12.01", &[(EXPLOITED, "2026-12-01")]).await?;
    cluster(&mut sql, PROD, "prod", true).await?;
    // The most copies are of the software that the first order has last.
    for (n, copies) in [(3, 1), (45, 2), (60, 3)] {
        let image = digest(n);
        for pod in 0..copies {
            let (workload, pod) = (format!("web-{n}"), format!("w{n}-{pod}"));
            let known = ("registry.example/x", Some(image.as_str()));
            running(&mut sql, PROD, ("shop", &workload, &pod), known, None).await?;
        }
    }
    let analyst = store.session_for("analyst").await?;
    let issue = issue_id(&server, &auditor, LOG4J)?;
    server.decided_for(&analyst, &issue, 7, "accepted")?;
    followed(&mut sql).await?;

    let answer = server.answered(&auditor, "log4j-core@2.14.1")?;
    assert_eq!(
        names(&answer)[..4],
        ["app-03", "app-45", "app-60", "app-01"]
    );
    let id = &answer["id"];
    let sorted = |by: &str| server.page_of(&auditor, id, &format!("limit=25&software_sort={by}"));
    let most = sorted("copies&software_descending=true")?;
    assert_eq!(names(&most)[..4], ["app-60", "app-45", "app-03", "app-01"]);
    assert_eq!(most["counts"], answer["counts"]);
    for (by, first) in [
        ("name", "app-01"),
        ("name&software_descending=true", "app-60"),
        ("version&software_descending=true", "app-60"),
        ("deployed", "app-01"),
        // Without a place it is last in both directions.
        ("place", "app-03"),
        ("place&software_descending=true", "app-60"),
        ("severity&software_descending=true", "app-30"),
        ("review&software_descending=true", "app-07"),
    ] {
        assert_eq!(names(&sorted(by)?)[0], first, "{by}");
    }
    let worst = sorted("severity&software_descending=true")?;
    assert_eq!(
        names(&worst)[..4],
        ["app-30", "app-20", "app-50", "app-03"],
        "exploited by their highest severity, then critical, high"
    );

    let cursor = most["software"]["page"]["next_cursor"].as_str();
    let cursor = cursor.ok_or("no second page")?;
    let second = sorted(&format!(
        "copies&software_descending=true&software_cursor={cursor}"
    ))?;
    assert_eq!(
        names(&second)[0],
        "app-24",
        "the first order stays among equal ones"
    );
    let id = id.as_str().unwrap_or_default();
    for other in [
        format!("software_cursor={cursor}"),
        format!("software_sort=copies&software_cursor={cursor}"),
        format!("software_sort=name&software_descending=true&software_cursor={cursor}"),
        "software_sort=digest".to_owned(),
    ] {
        let refused =
            server.with_session("GET", &format!("{QUERIES}/{id}?limit=25&{other}"), &auditor)?;
        assert_eq!(refused.status, 400, "{other}: {}", refused.body);
        assert_eq!(refused.error()?.0, "invalid_request");
    }
    let counted = groups(&[("exploited", 1), ("critical", 1), ("high", 1)]);
    assert_eq!(answer["counts"]["groups"], counted);

    // One piece of software: the packages have their names' order, and each finding its place in the answer.
    let one = server.answered(&auditor, &digest(20))?;
    let packages = one["software"]["items"][0]["packages"].as_array();
    let at: Vec<String> = (packages.into_iter().flatten())
        .flat_map(|package| package["findings"].as_array().into_iter().flatten())
        .map(|one| {
            let of = |field: &str| one[field].as_str().unwrap_or_default();
            let (id, group, severity) = (of("vulnerability_id"), of("group"), of("severity"));
            format!("{} {id} {group}/{severity}", one["position"])
        })
        .collect();
    assert_eq!(
        at,
        [
            "3 CVE-2026-0001 medium/medium",
            "1 CVE-2021-4104 exploited/low",
            "2 CVE-2021-44228 high/high",
        ]
    );
    assert_eq!(
        findings(&one),
        [
            "CVE-2021-4104 log4j-core@2.14.1",
            "CVE-2021-44228 log4j-core@2.14.1",
            "CVE-2026-0001 a-lib@1.0.0",
        ]
    );
    Ok(())
}

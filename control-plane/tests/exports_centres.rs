//! Story 6.6 (`test-db` step, served binary, rows written by SQL): an export of a moved map is of its centre, in the
//! words of the screen, and its record opens the same question.

use sqlx::PgPool;

use crate::blackbox::{
    TestResult,
    blast_radius::{caveats, log4j, served},
    decisions::LOG4J,
    deployment::{A, PROD, cluster, fleet, running},
    exports::{Table, of_answer},
    findings::{checked, finding, place},
    graph::followed,
    posture::digest,
    scan::{DB_VERSION, FakeGrype},
};

const OTHER: &str = "CVE-2021-45046";

#[sqlx::test(migrations = false)]
async fn a_centre_exports_as_its_question(superuser: PgPool) -> TestResult {
    let grype = FakeGrype::new()?;
    let (store, server, auditor) = served(&superuser, "export_centre", &grype).await?;
    let mut sql = store.sql().await?;
    fleet(&mut sql, []).await?;
    checked(&mut sql, DB_VERSION, &[(1, A, false), (2, A, false)]).await?;
    for n in [1, 2] {
        place(&mut sql, n, &format!("app-{n}"), &[&format!("1.{n}")]).await?;
        finding(&mut sql, n, &log4j(LOG4J, "high", "2.14.1")).await?;
    }
    finding(&mut sql, 2, &log4j(OTHER, "critical", "2.14.1")).await?;
    cluster(&mut sql, PROD, "prod", true).await?;
    let image = digest(1);
    for pod in ["w1", "w2"] {
        let known = ("registry.example/x", Some(image.as_str()));
        running(&mut sql, PROD, ("shop", "web", pod), known, None).await?;
    }
    followed(&mut sql).await?;

    let of = |text: &str, title: &str| -> TestResult<Table> {
        let answer = server.answered(&auditor, text)?;
        let export = server.exported(&auditor, &of_answer(&answer, "csv"))?;
        assert_eq!(export["title"], title);
        assert_eq!(export["query"], text, "the record opens the question again");
        let csv = Table::of(&server.file_of(&auditor, &export)?.bytes)?;
        assert_eq!(csv.facts("Caveat"), caveats(&answer), "{text}");
        Ok(csv)
    };
    let csv = of("place:prod/shop/Deployment/web", "Exposure: prod/shop/web")?;
    assert_eq!(csv.column("software"), ["app-1"]);
    assert_eq!(
        csv.facts("Answer"),
        ["1 piece of software runs there, with 2 copies. It has 1 open finding."]
    );
    let csv = of(
        "package:java-archive/log4j-core@2.14.1",
        "Exposure: log4j-core 2.14.1",
    )?;
    assert_eq!(csv.rows.len(), 2);
    let csv = of(
        &format!("vulnerability:{OTHER}"),
        &format!("Exposure: {OTHER}"),
    )?;
    assert_eq!(csv.column("software"), ["app-2"]);
    let csv = of(
        &format!("software:app-2@{}", digest(2)),
        "Exposure: app-2 1.2",
    )?;
    assert_eq!(csv.column("vulnerability"), [OTHER, LOG4J]);
    Ok(())
}

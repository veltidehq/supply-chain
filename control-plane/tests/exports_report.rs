//! Story 6.5 (`test-db` step, served binary, real Typst): the audit report of an answer is a PDF on the chosen
//! paper that is stored, recorded and listed as every other export. Its pages are tested in `src/exports/report/`.

use serde_json::json;
use sqlx::PgPool;

use crate::blackbox::{
    TestResult,
    blast_radius::{log4j, served},
    decisions::LOG4J,
    deployment::{A, fleet},
    exports::{EXPORTS, of_answer, stored},
    findings::{checked, finding, get, place},
    graph::followed,
    scan::{DB_VERSION, FakeGrype},
};

#[sqlx::test(migrations = false)]
async fn an_answer_report_is_a_pdf_that_is_stored_as_every_export(superuser: PgPool) -> TestResult {
    let grype = FakeGrype::new()?;
    let (store, server, auditor) = served(&superuser, "export_report", &grype).await?;
    let mut sql = store.sql().await?;
    fleet(&mut sql, [2]).await?;
    checked(&mut sql, DB_VERSION, &[(1, A, false)]).await?;
    // The name comes from a registry, so it must stay text.
    place(&mut sql, 1, "#panic(\"x\") *acme*/$app$", &["1.0"]).await?;
    finding(&mut sql, 1, &log4j(LOG4J, "high", "2.17.0")).await?;
    followed(&mut sql).await?;
    let answer = server.answered(&auditor, "log4j-core@2.17.0")?;

    let mut letter = of_answer(&answer, "pdf");
    letter["paper"] = json!("us_letter");
    for (body, paper, size) in [
        (
            of_answer(&answer, "pdf"),
            "a4",
            "/MediaBox[0 0 595.2756 841.8898]",
        ),
        (letter, "us_letter", "/MediaBox[0 0 612 792]"),
    ] {
        let export = server.exported(&auditor, &body)?;
        assert_eq!(
            (&export["format"], &export["paper"]),
            (&json!("pdf"), &json!(paper))
        );
        assert_eq!(export["title"], "Exposure: log4j-core 2.17.0");
        assert_eq!(export["caveats"], answer["provenance"]["caveats"]);
        let file = server.file_of(&auditor, &export)?;
        assert!(
            file.head.contains("content-type: application/pdf"),
            "{}",
            file.head
        );
        assert!(file.bytes.starts_with(b"%PDF-"));
        assert!(
            String::from_utf8_lossy(&file.bytes).contains(size),
            "{paper}"
        );
        assert_eq!(get(&server, EXPORTS, &auditor)?["items"][0], export);
    }
    assert_eq!(stored(&mut sql).await?, (2, 2));
    Ok(())
}

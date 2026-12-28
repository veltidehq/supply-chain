//! Story 6.5 (`test-db` step, served binary): what is not exported. A refused or failed export stores nothing, no
//! right or method changes an export, and a file that changed is not given out.

use std::os::unix::fs::PermissionsExt;

use serde_json::{Value, json};
use sqlx::PgPool;

use crate::blackbox::{
    Server, TestResult,
    blast_radius::{log4j, served, served_with},
    database::{Store, sqlstate},
    decisions::LOG4J,
    deployment::{A, fleet},
    exports::{EXPORTS, TYPST, of_answer, stored},
    findings::{checked, finding},
    graph::followed,
    scan::{DB_VERSION, FakeGrype},
};

async fn one_finding(store: &Store) -> TestResult {
    let mut sql = store.sql().await?;
    fleet(&mut sql, []).await?;
    checked(&mut sql, DB_VERSION, &[(1, A, false)]).await?;
    finding(&mut sql, 1, &log4j(LOG4J, "high", "2.17.0")).await?;
    followed(&mut sql).await
}

/// Asserts that `body` is refused as `expected` and that nothing is stored.
async fn refused(
    (store, server, session): (&Store, &Server, &str),
    body: &Value,
    expected: (u16, &str),
) -> TestResult {
    let objects = store.object_store.objects().len();
    let response = server.export(session, body)?;
    assert_eq!(response.status, expected.0, "{body}: {}", response.body);
    assert_eq!(response.error()?.0, expected.1, "{body}");
    assert_eq!(stored(&mut store.sql().await?).await?, (0, 0), "{body}");
    assert_eq!(store.object_store.objects().len(), objects, "{body}");
    Ok(())
}

#[sqlx::test(migrations = false)]
async fn an_export_that_cannot_be_made_stores_nothing(superuser: PgPool) -> TestResult {
    let grype = FakeGrype::new()?;
    let (store, server, auditor) = served(&superuser, "export_refused", &grype).await?;
    one_finding(&store).await?;
    let of = (&store, &server, auditor.as_str());
    let answer = server.answered(&auditor, "log4j-core@2.17.0")?;
    let gone = "01990000-0000-7000-8000-000000000001";
    for (body, expected) in [
        (
            json!({ "view": "exposure", "query_id": gone }),
            (404, "not_found"),
        ),
        (
            json!({ "view": "findings", "format": "pdf" }),
            (422, "invalid_export"),
        ),
        (
            json!({ "view": "software", "query_id": answer["id"] }),
            (422, "invalid_export"),
        ),
        (
            json!({ "view": "software", "rows": [] }),
            (422, "invalid_export"),
        ),
        (json!({ "view": "exposure" }), (422, "invalid_export")),
    ] {
        refused(of, &body, expected).await?;
    }
    let anonymous = server.export("0", &json!({ "view": "software" }))?;
    assert_eq!(anonymous.status, 401, "{}", anonymous.body);

    // An answer that failed is no answer: here the search of the vulnerability data.
    grype.searches("fail-search", true)?;
    let first = server.ask(&auditor, "CVE-2026-0404")?.json()?;
    let id = first["id"].as_str().unwrap_or_default();
    assert_eq!(server.ended(&auditor, id)?.json()?["status"], "failed");
    refused(of, &of_answer(&first, "csv"), (409, "answer_not_complete")).await?;
    grype.searches("fail-search", false)?;
    grype.searches("slow-search", true)?;
    let running = server.ask(&auditor, "CVE-2026-0405")?.json()?;
    assert_eq!(running["status"], "running", "{running}");
    refused(
        of,
        &of_answer(&running, "json"),
        (409, "answer_not_complete"),
    )
    .await?;
    grype.searches("slow-search", false)?;

    // The object goes first, so without the store there is no row and no entry.
    let files = |on: bool| {
        if on {
            store.object_store.refuse_nothing();
        } else {
            (store.object_store).refuse_when(|call| call.key.starts_with("sha256/"));
        }
    };
    files(false);
    for body in [json!({ "view": "software" }), of_answer(&answer, "csv")] {
        refused(of, &body, (500, "internal")).await?;
    }
    files(true);
    let made = server.exported(&auditor, &of_answer(&answer, "csv"))?;
    assert_eq!(made["rows"], 1, "Try again works on the same answer");

    // Without the row there is no entry either; the object that is left has no name in the product.
    let mut app = store.database.application().await?;
    let login: String = sqlx::query_scalar("SELECT current_user::text")
        .fetch_one(&mut app)
        .await?;
    let mut sql = store.sql().await?;
    let insert = |on: bool| {
        let (verb, to) = if on {
            ("GRANT", "TO")
        } else {
            ("REVOKE", "FROM")
        };
        format!("{verb} INSERT ON exports.exports {to} \"{login}\"")
    };
    let before = stored(&mut sql).await?;
    sqlx::raw_sql(sqlx::AssertSqlSafe(insert(false)))
        .execute(&mut sql)
        .await?;
    let failed = server.export(&auditor, &of_answer(&answer, "csv"))?;
    assert_eq!(
        (failed.status, failed.error()?.0.as_str()),
        (500, "internal")
    );
    assert_eq!(stored(&mut sql).await?, before);
    sqlx::raw_sql(sqlx::AssertSqlSafe(insert(true)))
        .execute(&mut sql)
        .await?;

    // A store that is away gives no file, and the record stays.
    files(false);
    let path = format!("{EXPORTS}/{}/file", made["id"].as_str().unwrap_or_default());
    let away = server.with_session("GET", &path, &auditor)?;
    assert_eq!((away.status, away.error()?.0.as_str()), (500, "internal"));
    files(true);
    assert_eq!(server.with_session("GET", &path, &auditor)?.status, 200);
    Ok(())
}

#[sqlx::test(migrations = false)]
async fn a_report_that_typst_does_not_print_stores_nothing(superuser: PgPool) -> TestResult {
    let grype = FakeGrype::new()?;
    let broken = grype.program().with_file_name("typst");
    std::fs::write(&broken, "#!/bin/sh\necho 'error: broken' >&2\nexit 1\n")?;
    std::fs::set_permissions(&broken, std::fs::Permissions::from_mode(0o755))?;
    let typst = [(TYPST, Some(broken.display().to_string()))];
    let (store, server, auditor) = served_with(&superuser, "export_typst", &grype, typst).await?;
    one_finding(&store).await?;
    let answer = server.answered(&auditor, "log4j-core@2.17.0")?;
    let of = (&store, &server, auditor.as_str());
    refused(of, &of_answer(&answer, "pdf"), (500, "internal")).await?;
    assert!(server.log().contains("error: broken"), "{}", server.log());
    assert_eq!(
        server.exported(&auditor, &of_answer(&answer, "csv"))?["rows"],
        1
    );
    Ok(())
}

#[sqlx::test(migrations = false)]
async fn nothing_changes_or_removes_an_export(superuser: PgPool) -> TestResult {
    let grype = FakeGrype::new()?;
    let (store, server, auditor) = served(&superuser, "export_fixed", &grype).await?;
    let made = server.exported(&auditor, &json!({ "view": "software" }))?;
    let id = made["id"].as_str().unwrap_or_default();
    let admin = store.session_for("admin").await?;
    for method in ["PUT", "PATCH", "DELETE"] {
        for path in [
            EXPORTS.to_owned(),
            format!("{EXPORTS}/{id}"),
            format!("{EXPORTS}/{id}/file"),
        ] {
            let response = server.json_call(&admin, method, &path, &json!({}))?;
            assert_eq!(response.status, 405, "{method} {path}: {}", response.body);
        }
    }
    let mut app = store.database.application().await?;
    for statement in [
        "UPDATE exports.exports SET title = 'x'",
        "DELETE FROM exports.exports",
        "TRUNCATE exports.exports",
    ] {
        let state = sqlstate(&mut app, statement).await?;
        assert_eq!(state.as_deref(), Some("42501"), "{statement}");
    }
    assert_eq!(stored(&mut app).await?, (1, 1));

    // A file that changed in the store is not given out, and its record stays.
    let key = made["digest"]
        .as_str()
        .unwrap_or_default()
        .replace(':', "/");
    store.object_store.put(&key, b"other content");
    let changed = server.with_session("GET", &format!("{EXPORTS}/{id}/file"), &auditor)?;
    assert_eq!(
        (changed.status, changed.error()?.0.as_str()),
        (500, "export_changed")
    );
    assert!(!changed.body.contains("other content"));
    let kept = server.with_session("GET", &format!("{EXPORTS}/{id}"), &auditor)?;
    assert_eq!(kept.json()?, made);

    for unknown in ["01990000-0000-7000-8000-000000000001", "none"] {
        let file = format!("{EXPORTS}/{unknown}/file");
        let response = server.with_session("GET", &file, &auditor)?;
        assert_eq!(
            (response.status, response.error()?.0.as_str()),
            (404, "not_found")
        );
    }
    Ok(())
}

//! Story 6.5 (`test-db` step, served binary, rows written by SQL): the CSV and the JSON of each view hold the rows,
//! the order and the caveats of its screen, and each file is stored, recorded, listed and given out unchanged.

use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::PgPool;

use crate::blackbox::{
    Server, TestResult,
    blast_radius::{caveats, log4j, served},
    database::Store,
    decisions::{LOG4J, issue_id},
    deployment::{A, PROD, cluster, fleet, running},
    enrichment_rows::kev,
    evidence::{assert_one_chain, entries},
    exports::{EXPORTS, Table, of_answer, stored},
    findings::{Finding, checked, finding, get, place},
    graph::followed,
    posture::digest,
    scan::{DB_VERSION, FakeGrype},
};

const OTHER: &str = "CVE-2021-45046";

/// 60 pieces of software with log4j-core, three of them deployed, and 2 that are not checked yet.
async fn exposed(store: &Store, reported: bool) -> TestResult {
    let mut sql = store.sql().await?;
    fleet(&mut sql, [61, 62]).await?;
    let numbers: Vec<_> = (1..=60).map(|n| (n, A, false)).collect();
    checked(&mut sql, DB_VERSION, &numbers).await?;
    for n in 1..=60 {
        place(&mut sql, n, &format!("app-{n:02}"), &[&format!("1.{n}")]).await?;
        finding(&mut sql, n, &log4j(LOG4J, "high", "2.14.1")).await?;
    }
    finding(&mut sql, 50, &log4j(OTHER, "critical", "2.14.1")).await?;
    if reported {
        cluster(&mut sql, PROD, "prod", true).await?;
        for (n, copies) in [(3, 1), (45, 2), (60, 3)] {
            let image = digest(n);
            for pod in 0..copies {
                let (workload, pod) = (format!("web-{n}"), format!("w{n}-{pod}"));
                let known = ("registry.example/x", Some(image.as_str()));
                running(&mut sql, PROD, ("shop", &workload, &pod), known, None).await?;
            }
        }
    }
    followed(&mut sql).await
}

fn table(server: &Server, session: &str, export: &Value) -> TestResult<Table> {
    Table::of(&server.file_of(session, export)?.bytes)
}

fn content(server: &Server, session: &str, export: &Value) -> TestResult<Value> {
    Ok(serde_json::from_slice(
        &server.file_of(session, export)?.bytes,
    )?)
}

/// Every item of a paged list, 25 at a time, as the screen reads it.
fn all_pages(server: &Server, session: &str, path: &str) -> TestResult<Vec<Value>> {
    let (mut items, mut next) = (Vec::new(), String::new());
    loop {
        let page = get(server, &format!("{path}limit=25{next}"), session)?;
        items.extend(page["items"].as_array().cloned().unwrap_or_default());
        match page["page"]["next_cursor"].as_str() {
            Some(cursor) => next = format!("&cursor={cursor}"),
            None => return Ok(items),
        }
    }
}

#[sqlx::test(migrations = false)]
async fn an_exposure_export_has_every_row_in_the_order_of_the_table(
    superuser: PgPool,
) -> TestResult {
    let grype = FakeGrype::new()?;
    let (store, server, auditor) = served(&superuser, "export_exposure", &grype).await?;
    exposed(&store, true).await?;
    let analyst = store.session_for("analyst").await?;
    server.decided_for(
        &analyst,
        &issue_id(&server, &auditor, LOG4J)?,
        50,
        "accepted",
    )?;
    let answer = server.answered(&auditor, "log4j-core@2.14.1")?;

    let first = server.exported(&auditor, &of_answer(&answer, "csv"))?;
    assert_eq!(first["title"], "Exposure: log4j-core 2.14.1");
    assert_eq!(first["query"], "log4j-core@2.14.1");
    assert_eq!(first["answered_at"], answer["completed_at"]);
    assert_eq!(first["rows"], 60);
    assert_eq!(first["caveats"], answer["provenance"]["caveats"]);
    let csv = table(&server, &auditor, &first)?;
    assert_eq!(csv.rows.len(), 60);
    assert_eq!(
        csv.column("software")[..4],
        ["app-03", "app-45", "app-60", "app-01"]
    );
    assert_eq!(
        csv.facts("Caveat"),
        caveats(&answer),
        "the caveats of the screen"
    );
    assert!(!csv.facts("Caveat").is_empty(), "2 are not checked yet");
    assert_eq!(
        csv.facts("Coverage"),
        ["60 of 62 pieces of software checked"]
    );
    assert_eq!(csv.facts("Exposure"), ["log4j-core@2.14.1"]);
    assert_eq!(
        csv.facts("Answer"),
        ["60 pieces of software have it. 3 are deployed, 57 are not deployed."]
    );
    assert_eq!(
        csv.facts("Export ID"),
        [first["id"].as_str().unwrap_or_default()]
    );
    let sources = answer["provenance"]["sources"].as_array();
    let named = sources.into_iter().flatten().map(|source| {
        let text = |field: &str| source[field].as_str().unwrap_or_default().to_owned();
        let at = source.get("at").map(|_| format!(" of {}", text("at")));
        let at = at.unwrap_or_default();
        format!("{} {}{at}", text("name"), text("version"))
    });
    let named: Vec<String> = named.collect();
    assert!(named.len() > 1, "{answer}");
    assert_eq!(csv.facts("Source"), named, "the sources of the screen");
    assert_eq!(
        json!(csv.facts("Last checked")),
        json!([answer["checked_at"]])
    );
    let row = &csv.rows[1];
    let expected = [
        ("version", "1.45"),
        ("digest", &digest(45)),
        ("state", "checked"),
        ("deployed", "true"),
        ("copies", "2"),
        ("places", "prod/shop/Deployment/web-45 (2)"),
        ("packages", "log4j-core@2.14.1"),
        ("vulnerabilities", LOG4J),
        ("severity", "high"),
        // No exploited list is loaded, so nobody knows.
        ("kev", ""),
        ("triage_status", "untriaged"),
    ];
    for (name, value) in expected {
        assert_eq!(row[name], value, "{name}");
    }

    // The order that the reader chose, over all pages.
    let mut sorted = of_answer(&answer, "json");
    sorted["software_sort"] = json!("severity");
    sorted["software_descending"] = json!(true);
    let by_severity = server.exported(&auditor, &sorted)?;
    assert_eq!(by_severity["software_sort"], "severity");
    let file = content(&server, &auditor, &by_severity)?;
    let rows = file["rows"].as_array().cloned().unwrap_or_default();
    assert_eq!(rows.len(), 60);
    assert_eq!(rows[0]["software"]["name"], "app-50");
    let page = server.page_of(
        &auditor,
        &answer["id"],
        "limit=25&software_sort=severity&software_descending=true",
    )?;
    assert_eq!(
        json!(rows[..25]),
        page["software"]["items"],
        "the rows of the API"
    );
    assert_eq!(file["provenance"], answer["provenance"]);
    assert_eq!(file["answer"]["counts"], answer["counts"]);
    assert_eq!(
        file["answer"]["findings"]["items"],
        answer["findings"]["items"]
    );
    for beside in ["software", "provenance"] {
        assert_eq!(file["answer"].get(beside), None, "{beside}");
    }
    // The file holds its record, without what is only known after it is made.
    let mut record = by_severity.clone();
    for later in ["size", "digest", "entry_id"] {
        record
            .as_object_mut()
            .and_then(|record| record.remove(later));
    }
    assert_eq!(file["export"], record);
    Ok(())
}

#[sqlx::test(migrations = false)]
async fn unknown_stays_empty_and_a_zero_keeps_its_caveats(superuser: PgPool) -> TestResult {
    let grype = FakeGrype::new()?;
    grype.knows("CVE-2026-0001", &[], "Nobody has it.")?;
    let (store, server, auditor) = served(&superuser, "export_unknown", &grype).await?;
    exposed(&store, false).await?;

    let answer = server.answered(&auditor, "log4j-core@2.14.1")?;
    let export = server.exported(&auditor, &of_answer(&answer, "csv"))?;
    let csv = table(&server, &auditor, &export)?;
    for unknown in ["deployed", "copies", "places"] {
        assert!(
            csv.column(unknown).iter().all(|cell| cell.is_empty()),
            "{unknown}"
        );
    }
    assert_eq!(csv.facts("Caveat"), caveats(&answer));

    let nobody = server.answered(&auditor, "CVE-2026-0001")?;
    let export = server.exported(&auditor, &of_answer(&nobody, "csv"))?;
    assert_eq!(
        (&export["rows"], &export["title"]),
        (&json!(0), &json!("Exposure: CVE-2026-0001"))
    );
    let csv = table(&server, &auditor, &export)?;
    assert!(
        csv.rows.is_empty() && csv.header[0] == "software",
        "{csv:?}"
    );
    assert_eq!(csv.facts("Caveat"), caveats(&nobody));
    assert_eq!(
        csv.facts("Answer"),
        ["No software has it — across the 60 pieces of software we’ve checked (96%)."]
    );
    Ok(())
}

#[sqlx::test(migrations = false)]
async fn a_fingerprint_exports_one_row_for_each_finding(superuser: PgPool) -> TestResult {
    let grype = FakeGrype::new()?;
    let (store, server, auditor) = served(&superuser, "export_digest", &grype).await?;
    exposed(&store, true).await?;
    let analyst = store.session_for("analyst").await?;
    server.decided_for(
        &analyst,
        &issue_id(&server, &auditor, LOG4J)?,
        50,
        "accepted",
    )?;
    let mut sql = store.sql().await?;
    kev(&mut sql, "2026.12.01", &[(LOG4J, "2021-12-10")]).await?;
    let answer = server.answered(&auditor, &digest(50))?;
    let export = server.exported(&auditor, &of_answer(&answer, "csv"))?;
    assert_eq!(export["title"], "Exposure: app-50 1.50");
    let csv = table(&server, &auditor, &export)?;
    assert_eq!(csv.column("vulnerability"), [LOG4J, OTHER]);
    assert_eq!(csv.column("group"), ["exploited", "critical"]);
    assert_eq!(csv.column("severity"), ["high", "critical"]);
    assert_eq!(
        csv.column("triage_status"),
        ["accepted", "untriaged"],
        "the status at this software"
    );
    let software = csv.facts("Software");
    assert!(software[0].starts_with("app-50 1.50 ("), "{software:?}");
    assert_eq!(csv.facts("Digest"), [digest(50)]);
    assert_eq!(csv.facts("Caveat"), caveats(&answer));
    // An order of the software changes no finding, so the record does not claim one.
    let mut sorted = of_answer(&answer, "json");
    sorted["software_sort"] = json!("severity");
    let export = server.exported(&auditor, &sorted)?;
    assert_eq!(export.get("software_sort"), None, "{export}");
    Ok(())
}

#[sqlx::test(migrations = false)]
async fn the_lists_export_every_page_with_their_filters(superuser: PgPool) -> TestResult {
    let grype = FakeGrype::new()?;
    let (store, server, auditor) = served(&superuser, "export_lists", &grype).await?;
    exposed(&store, true).await?;
    let mut sql = store.sql().await?;
    for n in 1..=30 {
        let id = format!("CVE-2026-{n:04}");
        let low = Finding {
            name: "@angular/core",
            ..Finding::new(&id, "low")
        };
        finding(&mut sql, 7, &low).await?;
    }
    let hostile = Finding {
        name: "=1+1",
        ..Finding::new("CVE-2026-9999", "medium")
    };
    finding(&mut sql, 7, &hostile).await?;
    place(&mut sql, 9, "acme/a,\"b\"", &["1.9"]).await?;
    let screen = get(&server, "/api/v1/posture", &auditor)?;

    let shown = all_pages(
        &server,
        &auditor,
        "/api/v1/findings?status=untriaged&group=low&",
    )?;
    let filters = json!({ "status": "untriaged", "group": "low" });
    let body = json!({ "view": "findings", "format": "json", "filters": filters });
    let export = server.exported(&auditor, &body)?;
    assert_eq!(export["title"], "Findings: Not reviewed yet · Low");
    assert_eq!(
        (&export["rows"], &export["filters"]),
        (&json!(30), &filters)
    );
    let file = content(&server, &auditor, &export)?;
    assert_eq!(
        file["rows"],
        json!(shown),
        "the list as the screen reads it"
    );
    assert_eq!(
        file["provenance"]["caveats"],
        screen["provenance"]["caveats"]
    );
    // The licences that the screen's posture also counts do not change what the findings say (Story 7.1).
    let mut coverage = screen["provenance"]["coverage"].clone();
    let licenses = coverage
        .as_object_mut()
        .and_then(|all| all.remove("licenses"));
    assert!(licenses.is_some(), "{coverage}");
    assert_eq!(file["provenance"]["coverage"], coverage);

    // Each other filter keeps what it keeps on the screen, and not everything.
    let whole = all_pages(&server, &auditor, "/api/v1/findings?")?.len();
    for (query, filters, title) in [
        (
            "needs_attention=true",
            json!({ "needs_attention": true }),
            "Findings: Needs attention",
        ),
        (
            "kind=licence",
            json!({ "kind": "licence" }),
            "Findings: All statuses · Licences",
        ),
        (
            "q=log4j",
            json!({ "q": "log4j" }),
            "Findings: All statuses · “log4j”",
        ),
    ] {
        let shown = all_pages(&server, &auditor, &format!("/api/v1/findings?{query}&"))?;
        assert!(shown.len() < whole, "{query}");
        let body = json!({ "view": "findings", "format": "json", "filters": filters });
        let export = server.exported(&auditor, &body)?;
        assert_eq!(export["title"], title);
        let file = content(&server, &auditor, &export)?;
        assert_eq!(file["rows"], json!(shown), "{query}");
    }

    let export = server.exported(&auditor, &json!({ "view": "findings" }))?;
    let csv = table(&server, &auditor, &export)?;
    let all = all_pages(&server, &auditor, "/api/v1/findings?")?;
    let ids: Vec<_> = all
        .iter()
        .map(|one| one["vulnerability_id"].as_str())
        .collect();
    let exported: Vec<_> = csv.column("vulnerability").into_iter().map(Some).collect();
    assert_eq!(exported, ids);
    assert_eq!(json!(csv.facts("Caveat")), screen["provenance"]["caveats"]);
    let packages = csv.column("package");
    assert!(
        packages.contains(&"'=1+1") && packages.contains(&"'@angular/core"),
        "{packages:?}"
    );

    let export = server.exported(&auditor, &json!({ "view": "software" }))?;
    assert_eq!(
        (&export["title"], &export["rows"]),
        (&json!("Software: all"), &json!(62))
    );
    let csv = table(&server, &auditor, &export)?;
    let all = all_pages(&server, &auditor, "/api/v1/artifacts?")?;
    let names: Vec<_> = all.iter().filter_map(|one| one["name"].as_str()).collect();
    assert_eq!(csv.column("software"), names);
    assert!(names.contains(&"acme/a,\"b\""));
    let waiting = csv.rows.iter().filter(|row| row["state"] == "waiting");
    let waiting: Vec<_> = waiting.map(|row| row["findings"].as_str()).collect();
    assert_eq!(waiting, ["", ""], "not checked is not a zero");
    assert_eq!(json!(csv.facts("Caveat")), screen["provenance"]["caveats"]);
    let export = server.exported(&auditor, &json!({ "view": "software", "format": "json" }))?;
    assert_eq!(content(&server, &auditor, &export)?["rows"], json!(all));
    Ok(())
}

#[sqlx::test(migrations = false)]
async fn an_export_is_kept_with_its_digest_and_entry_and_listed_newest_first(
    superuser: PgPool,
) -> TestResult {
    let grype = FakeGrype::new()?;
    let (store, server, auditor) = served(&superuser, "export_kept", &grype).await?;
    exposed(&store, true).await?;
    let admin = store.session_for("admin").await?;
    let mut sql = store.sql().await?;
    let empty = get(&server, EXPORTS, &auditor)?;
    assert_eq!(empty, json!({ "items": [], "page": { "total": 0 } }));

    let one = server.exported(&auditor, &json!({ "view": "software" }))?;
    let body = json!({ "view": "findings", "format": "json", "filters": { "q": "log4j" } });
    let two = server.exported(&admin, &body)?;
    assert_eq!(stored(&mut sql).await?, (2, 2));
    assert_eq!(
        one["created_by"], "auditor-user",
        "an auditor's export has their name"
    );
    assert_eq!(two["created_by"], "admin-user");

    let list = get(&server, EXPORTS, &auditor)?;
    assert_eq!(list["items"], json!([two, one]), "the newest first");
    let first = get(&server, &format!("{EXPORTS}?limit=1"), &auditor)?;
    assert_eq!(
        (&first["items"], &first["page"]["total"]),
        (&json!([two]), &json!(2))
    );
    let cursor = first["page"]["next_cursor"].as_str().unwrap_or_default();
    let next = get(
        &server,
        &format!("{EXPORTS}?limit=1&cursor={cursor}"),
        &auditor,
    )?;
    assert_eq!(next["items"], json!([one]));
    let bad = server.with_session("GET", &format!("{EXPORTS}?cursor=x"), &auditor)?;
    assert_eq!(
        (bad.status, bad.error()?.0.as_str()),
        (400, "invalid_request")
    );

    let answer = server.answered(&auditor, "log4j-core@2.14.1")?;
    let mut body = of_answer(&answer, "csv");
    body["software_sort"] = json!("copies");
    body["software_descending"] = json!(true);
    let three = server.exported(&auditor, &body)?;

    let ledger = entries(&mut sql).await?;
    assert_one_chain(&ledger);
    let objects = store.object_store.objects();
    for (export, media_type) in [
        (&one, "text/csv; charset=utf-8"),
        (&two, "application/json"),
        (&three, "text/csv; charset=utf-8"),
    ] {
        let id = export["id"].as_str().unwrap_or_default();
        assert_eq!(&get(&server, &format!("{EXPORTS}/{id}"), &auditor)?, export);
        let head = server.with_session("HEAD", &format!("{EXPORTS}/{id}/file"), &auditor)?;
        assert_eq!((head.status, head.body.as_str()), (200, ""));
        let file = server.file_of(&auditor, export)?;
        assert!(
            file.head.contains(&format!("content-type: {media_type}")),
            "{}",
            file.head
        );
        assert!(
            file.head
                .contains("content-disposition: attachment; filename=\"export-")
        );
        assert!(file.head.contains("x-content-type-options: nosniff"));
        assert_eq!(export["size"], file.bytes.len());
        let hex = hex::encode(Sha256::digest(&file.bytes));
        assert_eq!(export["digest"], format!("sha256:{hex}"));
        let object = objects
            .iter()
            .find(|(key, _)| *key == format!("sha256/{hex}"));
        assert_eq!(object.map(|(_, bytes)| bytes), Some(&file.bytes));

        let subject = format!("export:{id}");
        let entry = ledger.iter().find(|entry| entry.subject == subject);
        let entry = entry.ok_or("no entry of the export")?;
        assert_eq!(entry.entry_type, "export.created");
        assert_eq!(export["entry_id"], entry.id.to_string());
        assert_eq!(entry.payload_digest.as_deref(), export["digest"].as_str());
        let payload: Value = serde_json::from_str(entry.payload.as_deref().unwrap_or("null"))?;
        for field in [
            "view",
            "format",
            "rows",
            "caveats",
            "size",
            "filters",
            "query",
            "answered_at",
            "software_sort",
            "software_descending",
        ] {
            assert_eq!(payload.get(field), export.get(field), "{field}");
        }
        assert_eq!(payload["user_name"], export["created_by"]);
        let trail = get(
            &server,
            &format!("/api/v1/evidence/entries?subject_kind=export&subject={subject}"),
            &auditor,
        )?;
        assert_eq!(trail["items"][0]["subject_name"], export["title"]);
        assert_eq!(trail["items"][0]["subject_kind"], "export");
        assert_eq!(trail["items"][0]["actor"], export["created_by"]);
    }
    Ok(())
}

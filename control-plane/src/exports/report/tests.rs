//! The Exposure report from an answer: its words and sections, and the PDF of the real template and the real Typst.

use serde_json::{Value, json};
use supply_chain_httpapi::models::{ExportFormat, ExportPaper, ExportView};
use uuid::Uuid;

use super::{super::view::Asked, *};
use crate::print::{
    read_back::{Page, pages, squeezed},
    tests::typst,
};

const ID: &str = "01990000-0000-7000-8000-000000000001";
const AT: &str = "2026-11-06T09:00:00Z";
const CAVEATS: [&str; 2] = [
    "2 of 14 pieces of software in scope are not scanned yet.",
    "The exploited list (KEV) is 3 days old.",
];

fn provenance() -> Value {
    json!({
        "sources": [
            { "name": "syft", "version": "1.57.2", "count": 12 },
            { "name": "grype_db", "version": "v6.1.10_2026-11-06T06:20:24Z", "count": 12, "at": AT, "current": true },
            { "name": "kev", "version": "2026.11.05", "count": 12, "at": AT }
        ],
        "coverage": { "in_scope": 14, "sbomd": 12, "scanned": 12, "failed": 0, "unsupported": 0,
            "no_database": 0, "waiting": 2 },
        "freshness": [], "caveats": CAVEATS
    })
}

fn package() -> Value {
    json!({ "name": "log4j-core", "version": "2.17.0", "type": "java-archive" })
}

fn group(severity: &str, kev: bool) -> &str {
    if kev { "exploited" } else { severity }
}

fn issue(id: &str, severity: &str, kev: bool) -> Value {
    json!({ "issue": { "id": id, "vulnerability_id": id, "package": package(),
        "group": group(severity, kev), "severity": severity, "kev": kev,
        "places": 2, "first_place": { "name": "app" }, "triage_status": "untriaged", "mixed": 0,
        "own_decisions": 0, "needs_attention": true, "fix": { "state": "fixed", "versions": ["2.17.1"] },
        "sources": ["grype_db"] }, "vendor_claims": [] })
}

fn software(name: &str, copies: &[i64], findings: &Value) -> Value {
    let place = |copies: &i64| {
        json!({ "cluster_id": ID, "cluster": "prod-eu-west", "namespace": "payments",
            "workload_kind": "Deployment", "workload_name": name, "copies": copies })
    };
    json!({ "software": { "id": Uuid::now_v7(), "name": name, "version": "3.4.1", "type": "image",
            "source": { "kind": "registry", "connection_id": ID, "host": "ghcr.io" }, "state": "checked" },
        "digest": format!("sha256:{}", "9f2c41ab".repeat(8)),
        "places": copies.iter().map(place).collect::<Vec<_>>(),
        "packages": [{ "package": package(), "findings": findings }] })
}

fn answer(kind: &str, text: &str, software: &[Value], findings: &[Value]) -> Value {
    let deployed = software
        .iter()
        .filter(|one| {
            one["places"]
                .as_array()
                .is_some_and(|places| !places.is_empty())
        })
        .count();
    json!({ "id": ID, "query": { "text": text, "kind": kind, "ids": [] }, "status": "completed",
        "progress": { "done": 12, "total": 12 }, "created_at": AT, "completed_at": AT,
        "checked_at": "2026-11-06T08:30:00Z",
        "counts": { "software": software.len(), "deployed": deployed,
            "not_deployed": software.len() - deployed, "places": 1, "copies": 4, "packages": 1,
            "vulnerabilities": 1, "findings": findings.len(),
            "groups": { "exploited": 0, "licence": 0, "critical": 0, "high": 0, "medium": 0, "low": 0,
                "negligible": 0, "unrated": 0 } },
        "packages": [], "findings": { "items": findings, "page": { "total": findings.len() } },
        "software": { "items": software, "page": { "total": software.len() } },
        "unmatched_places": [], "provenance": provenance() })
}

fn view(answer: Value) -> View {
    let answer = serde_json::from_value(answer).unwrap();
    super::super::view::exposure(Box::new(answer), Asked::default())
}

fn record(view: &View) -> Record {
    Record {
        id: ID.parse().unwrap(),
        view: ExportView::Exposure,
        format: ExportFormat::Pdf,
        title: view.title.clone(),
        asked: view.asked.clone(),
        rows: 0,
        caveats: view.provenance.caveats.clone(),
        created_at: "2026-11-06T09:05:00Z".parse().unwrap(),
        created_by: "priya".to_owned(),
    }
}

fn made(answer: Value) -> Report {
    let view = view(answer);
    report(view.answer.as_ref().unwrap(), &view, &record(&view))
}

async fn printed(answer: Value) -> Vec<Page> {
    let pdf = typst()
        .pdf(
            TEMPLATE,
            &made(answer),
            ExportPaper::A4,
            "2026-11-06T09:05:00Z".parse().unwrap(),
        )
        .await
        .unwrap();
    pages(&pdf)
}

fn headings(report: &Report) -> Vec<&str> {
    let sections = report.sections.iter();
    sections.map(|one| one.heading.label.as_str()).collect()
}

fn at(id: &str, severity: &str, kev: bool, status: &str) -> Value {
    json!({ "id": id, "vulnerability_id": id, "group": group(severity, kev), "severity": severity,
        "kev": kev, "position": 1, "status": status })
}

#[tokio::test]
async fn an_answer_reads_from_the_question_to_what_it_covers_before_any_table() {
    let findings = json!([
        at("CVE-1", "medium", true, "accepted"),
        at("CVE-2", "critical", false, "untriaged")
    ]);
    let mut asked = answer(
        "package",
        "log4j-core@2.17.0",
        &[
            software("payments-api", &[3, 1], &findings),
            software("batch", &[], &findings),
        ],
        &[
            issue("CVE-1", "medium", true),
            issue("CVE-2", "critical", false),
        ],
    );
    asked["vulnerability"] = json!({ "id": "CVE-1", "aliases": ["CVE-1", "GHSA-1"], "kev": true,
        "details": { "aliases": [], "kev": { "added": "2021-12-10", "version": "1", "retrieved_at": AT } } });
    let pages = printed(asked).await;
    let first = &pages[0].text;
    let mut from = 0;
    for part in [
        "Supply Chain · Exposure report",
        "Where are we exposed to log4j-core 2.17.0?",
        "2 pieces of software have it. 1 is deployed, 1 is not deployed.",
        "What this covers scan coverage",
        "12 of 14 pieces of software checked.",
        CAVEATS[0],
        CAVEATS[1],
        "The vulnerability",
        "GHSA-1",
        "Yes, listed since 2021-12-10",
        "Actively exploited first, then by severity.",
        "Medium Actively exploited KEV",
        "Fixed in 2.17.1",
        "Critical Fixed in 2.17.1",
        "Software artifacts",
        "payments-api 3.4.1",
        "Critical Actively exploited KEV",
        "1 of 2 not reviewed yet",
    ] {
        let found = first[from..].find(&squeezed(part));
        from += found.unwrap_or_else(|| panic!("{part} is not after the last one: {first}"));
    }
    let all: String = pages.iter().map(|page| page.text.as_str()).collect();
    for part in [
        "prod-eu-west payments payments-api Deployment payments-api 3.4.1 3",
        "Vulnerability data Grype DB v6.1.10_2026-11-06T06:20:24Z 6 Nov 2026, 09:00 UTC",
        "Last checked 6 Nov 2026, 08:30 UTC",
        "6 Nov 2026, 09:05 UTC by priya",
        "export:01990000-0000-7000-8000-000000000001",
    ] {
        assert!(all.contains(&squeezed(part)), "{part}: {all}");
    }
}

#[test]
fn a_fingerprint_has_its_findings_with_the_status_at_the_software() {
    let findings = json!([at("CVE-1", "high", false, "accepted")]);
    let digest = format!("sha256:{}", "9f2c41ab".repeat(8));
    let one = software("payments-api", &[4], &findings);
    let report = made(answer(
        "digest",
        &digest,
        &[one],
        &[issue("CVE-1", "high", false)],
    ));
    assert_eq!(asked(&report), ("payments-api 3.4.1", false));
    assert_eq!(
        report.answer,
        "payments-api 3.4.1 has 1 open finding. It runs in 1 place, with 4 copies."
    );
    assert_eq!(
        headings(&report),
        [
            "What this covers",
            "The software",
            "Findings",
            "Where it runs",
            "How we know",
            "This report"
        ]
    );
    let Block::Table(table) = &report.sections[2].blocks[1] else {
        panic!("{report:?}");
    };
    assert_eq!(table.rows[0][4], reviewed(TriageStatus::Accepted));
}

/// The subject of the question, and whether it is an ID.
fn asked(report: &Report) -> (&str, bool) {
    (&report.question.subject, report.question.is_id)
}

#[test]
fn a_fingerprint_names_its_packages_and_the_other_sources_that_have_it() {
    let findings = json!([at("CVE-1", "high", false, "accepted")]);
    let digest = format!("sha256:{}", "9f2c41ab".repeat(8));
    let mut both = [
        software("payments-api", &[4], &findings),
        software("mirror", &[4], &findings),
        software("upload", &[4], &findings),
    ];
    both[2]["software"]["source"] =
        json!({ "kind": "uploads", "connection_id": ID, "host": "uploads" });
    let mut two = answer("digest", &digest, &both, &[issue("CVE-1", "high", false)]);
    two["packages"] = json!([{ "package": package(), "software": 2, "findings": 1 }]);
    let view = view(two);
    let said = words::answer(view.answer.as_ref().unwrap());
    assert!(
        said.ends_with(
            " The findings come from 1 package: log4j-core 2.17.0. The same fingerprint is also in mirror 3.4.1 (ghcr.io), upload 3.4.1 (Uploaded archive)."
        ),
        "{said}"
    );
    let facts = |name| -> Vec<&str> {
        let facts = view.facts.iter().filter(|(one, _)| *one == name);
        facts.map(|(_, value)| value.as_str()).collect()
    };
    assert_eq!(
        facts("Software"),
        [
            "payments-api 3.4.1 (ghcr.io)",
            "mirror 3.4.1 (ghcr.io)",
            "upload 3.4.1 (Uploaded archive)"
        ]
    );
    // They are one image, so its containers count one time.
    assert_eq!(
        facts("Runs in"),
        ["prod-eu-west/payments/Deployment/payments-api (4)"]
    );
}

#[test]
fn a_fingerprint_that_is_not_checked_or_not_known_is_never_clean() {
    let digest = format!("sha256:{}", "9f2c41ab".repeat(8));
    let mut one = software("payments-api", &[], &json!([]));
    one["software"]["state"] = json!("failed");
    let unchecked = made(answer("digest", &digest, &[one], &[]));
    assert_eq!(
        unchecked.answer,
        "payments-api 3.4.1 isn’t checked, so its findings are unknown, not absent. It is not deployed."
    );

    let mut unknown = answer("digest", &digest, &[], &[]);
    let nowhere = made(unknown.clone()).answer;
    assert!(
        nowhere.ends_with("in your sources. No connected cluster runs it now."),
        "{nowhere}"
    );
    unknown["unmatched_places"] = software("web", &[2], &json!([]))["places"].clone();
    let runs = view(unknown.clone());
    assert!(
        runs.facts.contains(&(
            "Runs in",
            "prod-eu-west/payments/Deployment/web (2)".to_owned()
        )),
        "{:?}",
        runs.facts
    );
    let report = made(unknown);
    assert_eq!(asked(&report), ("sha256:9f2c41ab9f2c…", true));
    assert!(
        report.answer.ends_with(
            "It runs in 1 place, but we can’t match it to any source, so its findings are unknown, not absent."
        ),
        "{}",
        report.answer
    );
    let Block::Table(table) = &report.sections[1].blocks[0] else {
        panic!("{report:?}");
    };
    assert_eq!(table.rows[0][2][0], Line::Text("web".to_owned()));
    assert_eq!(table.rows[0][3], text("Not matched to any source"));
}

#[tokio::test]
async fn an_id_in_the_question_is_mono() {
    let pages = printed(answer("vulnerability", "CVE-2026-1", &[], &[])).await;
    let question = pages[0]
        .drawn
        .iter()
        .find(|one| one.text.contains("CVE-2026-1"));
    assert_eq!(
        question.map(|one| one.font.as_str()),
        Some("IBMPlexMono"),
        "{:?}",
        pages[0].drawn
    );
    assert!(!TEMPLATE.contains("@preview"));
}

#[test]
fn unknown_is_never_a_no_or_a_zero() {
    let one = software(
        "payments-api",
        &[],
        &json!([at("CVE-1", "high", false, "untriaged")]),
    );
    let mut unreported = answer("package", "log4j-core@2.17.0", &[one], &[]);
    for field in ["deployed", "not_deployed", "places", "copies"] {
        unreported["counts"].as_object_mut().unwrap().remove(field);
    }
    let report = made(unreported);
    assert!(
        report.answer.ends_with(words::NO_AGENT),
        "{}",
        report.answer
    );
    let Block::Table(table) = &report.sections[1].blocks[0] else {
        panic!("{report:?}");
    };
    assert_eq!(table.rows[0][1], text("Not known"));
    assert_eq!(table.rows[0][2], text("Not known"));
    assert_eq!(
        report.sections[2].blocks,
        [Block::Paragraph(words::NO_AGENT.to_owned())]
    );
}

#[test]
fn a_zero_names_what_was_checked() {
    let report = made(answer("vulnerability", "CVE-2026-1", &[], &[]));
    assert_eq!(
        report.answer,
        "No software has it — across the 12 pieces of software we’ve checked (85%)."
    );
    let Block::List(caveats) = &report.sections[0].blocks[1] else {
        panic!("{report:?}");
    };
    assert_eq!(caveats, &CAVEATS);

    let mut nothing = answer("vulnerability", "CVE-2026-1", &[], &[]);
    nothing["progress"] = json!({ "done": 0, "total": 0 });
    let said = made(nothing).answer;
    assert!(
        said.starts_with("We haven’t checked any software yet"),
        "{said}"
    );
}

#[test]
fn the_question_of_a_centre_reads_as_its_node() {
    let findings = json!([at("CVE-1", "critical", true, "untriaged")]);
    let one = software("acme/payments-api", &[4], &findings);
    let digest = one["digest"].as_str().unwrap_or_default().to_owned();
    let issues = [issue("CVE-1", "critical", true)];
    let asked = |kind: &str, text: &str| {
        let mut asked = answer(kind, text, std::slice::from_ref(&one), &issues);
        asked["packages"] = json!([{ "package": { "name": "@acme/x", "version": "a@1", "type": "npm" },
            "software": 1, "findings": 1 }]);
        let question = made(asked).question;
        let words = format!("{}{}{}", question.before, question.subject, question.after);
        (words, question.is_id)
    };
    for (kind, text, words, is_id) in [
        (
            "digest",
            format!("software:acme/payments-api@{digest}"),
            "What is in acme/payments-api 3.4.1, and where does it run?",
            false,
        ),
        (
            "package",
            "package:npm/@acme/x@a@1".to_owned(),
            "Where are we exposed to @acme/x a@1?",
            false,
        ),
        (
            "vulnerability",
            "vulnerability:CVE-2021-44228".to_owned(),
            "Where are we exposed to CVE-2021-44228?",
            true,
        ),
        (
            "place",
            "place:prod-eu-west/payments/Deployment/payments-api".to_owned(),
            "What runs in prod-eu-west/payments/payments-api?",
            false,
        ),
    ] {
        assert_eq!(asked(kind, &text), (words.to_owned(), is_id), "{text}");
    }
}

#[test]
fn a_place_says_what_runs_there_and_never_that_unknown_findings_are_none() {
    const TEXT: &str = "place:prod-eu-west/payments/Deployment/payments-api";
    let says = |software: &[Value], issues: &[Value], caveat: Option<&str>| {
        let mut asked = answer("place", TEXT, software, issues);
        if let Some(caveat) = caveat {
            asked["provenance"]["caveats"] = json!([caveat]);
        }
        made(asked).answer
    };
    let one = software("payments-api", &[4], &json!([]));
    let found = [issue("CVE-1", "low", false), issue("CVE-2", "low", false)];
    assert_eq!(
        says(std::slice::from_ref(&one), &found, None),
        "1 piece of software runs there, with 4 copies. It has 2 open findings."
    );
    assert_eq!(
        says(&[one.clone(), one.clone()], &[], None),
        "2 pieces of software run there, with 4 copies. They have no open findings."
    );
    let unknown = "app is not checked yet, so its findings are not known.";
    assert_eq!(
        says(&[one.clone(), one.clone()], &found, Some(unknown)),
        "2 pieces of software run there, with 4 copies. They have 2 open findings. Not all of it is checked, so there can be more."
    );
    let mut no_source = answer("place", TEXT, &[], &[]);
    no_source["progress"] = json!({ "done": 0, "total": 0 });
    assert_eq!(
        made(no_source).answer,
        "We know no software that runs there now."
    );
    assert_eq!(
        says(&[one], &[], Some(unknown)),
        "1 piece of software runs there, with 4 copies. It isn’t checked, so its findings are unknown, not absent."
    );
    assert_eq!(
        says(&[], &[], None),
        "We know no software that runs there now."
    );
}

#[test]
fn the_report_says_in_words_what_the_software_is_sorted_by() {
    let view = view(answer("vulnerability", "CVE-1", &[], &[]));
    let mut record = record(&view);
    let mut order = |by, descending| {
        record.asked.software_sort = Some(by);
        record.asked.software_descending = Some(descending);
        let report = report(view.answer.as_ref().unwrap(), &view, &record);
        let Block::Facts(facts) = &report.sections.last().unwrap().blocks[0] else {
            panic!("{report:?}");
        };
        let (_, words) = facts
            .iter()
            .find(|(label, _)| label.label == "Order")
            .unwrap();
        words.clone()
    };
    // Software with an exploited finding comes before software with a higher severity.
    assert_eq!(
        order(By::Severity, true),
        text("Actively exploited first, then the highest severity")
    );
    assert_eq!(
        order(By::Severity, false),
        text("The lowest severity first, actively exploited last")
    );
    assert_eq!(order(By::Copies, true), text("By copies, descending"));
}

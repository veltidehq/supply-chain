//! Story 6.2 (`test-db` step, served binary, rows written by SQL): the answer to a package with a version or
//! a version range, with and without findings.

use serde_json::json;
use sqlx::PgPool;

use crate::blackbox::{
    TestResult,
    blast_radius::{caveats, findings, groups, log4j, served, software},
    decisions::LOG4J,
    deployment::{A, fleet},
    findings::{Finding, checked, finding, place},
    graph::followed,
    scan::{DB_VERSION, FakeGrype},
    software::packages,
};

#[sqlx::test(migrations = false)]
async fn a_package_gives_all_software_with_it(superuser: PgPool) -> TestResult {
    let grype = FakeGrype::new()?;
    let (store, server, auditor) = served(&superuser, "blast_package", &grype).await?;
    let mut sql = store.sql().await?;
    fleet(&mut sql, []).await?;
    checked(&mut sql, DB_VERSION, &[1, 2, 3].map(|n| (n, A, false))).await?;
    for n in 1..=3 {
        place(&mut sql, n, &format!("app-{n}"), &[]).await?;
    }
    let java = "java-archive";
    packages(
        &mut sql,
        1,
        &[
            ("log4j-core", "2.14.1", java, None),
            ("log4j-core-extra", "2.14.1", java, None),
            ("@angular/core", "17.0.0", "npm", None),
            ("openssl", "1:3.0.7-24.el9", "rpm", None),
        ],
    )
    .await?;
    packages(
        &mut sql,
        2,
        &[
            ("log4j-core", "2.17.1", java, None),
            ("log4j-core", "20.1", java, None),
            ("django", "4.2.1", "python", None),
            ("typing_extensions", "4.0", "python", None),
        ],
    )
    .await?;
    packages(
        &mut sql,
        3,
        &[
            ("log4j-core", "3.0", java, None),
            ("Django", "4.1", "python", None),
        ],
    )
    .await?;
    finding(&mut sql, 1, &log4j("CVE-2021-44228", "critical", "2.14.1")).await?;
    finding(&mut sql, 1, &log4j("CVE-2021-45105", "medium", "2.14.1")).await?;
    let unrelated = Finding {
        name: "openssl",
        version: "1:3.0.7-24.el9",
        package_type: "rpm",
        ..Finding::new("CVE-2023-0286", "high")
    };
    finding(&mut sql, 1, &unrelated).await?;
    // One vulnerability in two versions: two findings.
    finding(&mut sql, 3, &log4j("CVE-2021-44228", "critical", "3.0")).await?;
    followed(&mut sql).await?;

    let range = server.answered(&auditor, "Log4J-core@2.x")?;
    assert_eq!(
        range["query"],
        json!({ "text": "Log4J-core@2.x", "kind": "package", "ids": [] })
    );
    assert_eq!(
        software(&range),
        [
            "app-1: log4j-core@2.14.1 [CVE-2021-44228 untriaged, CVE-2021-45105 untriaged]",
            "app-2: log4j-core@2.17.1 []",
        ]
    );
    assert_eq!(
        findings(&range),
        [
            "CVE-2021-44228 log4j-core@2.14.1",
            "CVE-2021-45105 log4j-core@2.14.1"
        ]
    );
    assert_eq!(
        range["counts"],
        json!({ "software": 2, "packages": 2, "vulnerabilities": 2, "findings": 2, "groups": groups(&[("critical", 1), ("medium", 1)]), "exploited": 0 })
    );
    assert_eq!(range["packages"][1]["findings"], 0);
    assert!(range.get("vulnerability").is_none());

    let extra = server.answered(&auditor, LOG4J)?;
    assert_eq!(extra["counts"]["findings"], 2);
    assert_eq!(extra["counts"]["vulnerabilities"], 1);

    for (question, expected) in [
        ("log4j-core@2.17.1", vec!["app-2: log4j-core@2.17.1 []"]),
        (
            "log4j-core@2.*",
            software(&range).iter().map(String::as_str).collect(),
        ),
        (
            "@angular/core@17.0.0",
            vec!["app-1: @angular/core@17.0.0 []"],
        ),
        (
            "Django@4.x",
            vec!["app-2: django@4.2.1 []", "app-3: Django@4.1 []"],
        ),
        (
            "Typing.Extensions@4.0",
            vec!["app-2: typing_extensions@4.0 []"],
        ),
        (
            "openssl@3.x",
            vec!["app-1: openssl@1:3.0.7-24.el9 [CVE-2023-0286 untriaged]"],
        ),
        ("log4j-core@2.99", vec![]),
        ("nothing@1.x", vec![]),
    ] {
        let answer = server.answered(&auditor, question)?;
        assert_eq!(software(&answer), expected, "{question}");
        assert_eq!(answer["progress"]["total"], 3, "{question}");
        assert_eq!(answer["provenance"]["coverage"]["sbomd"], 3, "{question}");
        // A zero says whether the name or only the version is not there.
        let why = match question {
            "log4j-core@2.99" => Some(
                "Software in scope has this package only in other versions: 2.14.1, 2.17.1, 20.1, 3.0.",
            ),
            "nothing@1.x" => Some("No software in scope has a package with this name."),
            _ => None,
        };
        let said = caveats(&answer);
        let said = (said.iter().map(String::as_str)).find(|one| one.contains("package"));
        assert_eq!(said, why, "{question}");
    }
    assert_eq!(grype.searched(), Vec::<String>::new());
    Ok(())
}

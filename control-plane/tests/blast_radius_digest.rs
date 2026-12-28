//! Story 6.2 (`test-db` step, served binary, rows written by SQL): the answer to an image digest, from its
//! software outward, and to a digest that no software has.

use serde_json::json;
use sqlx::{PgPool, query};

use crate::blackbox::{
    TestResult,
    blast_radius::{caveats, findings, log4j, places, served, software},
    deployment::{A, B, PROD, cluster, fleet, running},
    findings::{Finding, checked, finding, get, place},
    graph::followed,
    posture::{artifact, digest},
    scan::{DB_VERSION, FakeGrype},
    software::{id, packages},
};

#[sqlx::test(migrations = false)]
async fn a_digest_gives_its_findings_and_where_it_runs(superuser: PgPool) -> TestResult {
    let grype = FakeGrype::new()?;
    let (store, server, auditor) = served(&superuser, "blast_digest", &grype).await?;
    let mut sql = store.sql().await?;
    fleet(&mut sql, []).await?;
    checked(
        &mut sql,
        DB_VERSION,
        &[(1, A, false), (2, B, false), (3, A, false)],
    )
    .await?;
    artifact(&mut sql, 4, A, None, false).await?;
    for n in 1..=4 {
        place(&mut sql, n, &format!("app-{n}"), &[]).await?;
    }
    // The same image from two connections.
    let same = "UPDATE inventory.artifacts SET digest = $1 WHERE id = $2::uuid";
    query(same)
        .bind(digest(1))
        .bind(id(2))
        .execute(&mut sql)
        .await?;
    for n in [1, 2] {
        packages(&mut sql, n, &[("clean", "1.0", "npm", None)]).await?;
        finding(&mut sql, n, &Finding::new("CVE-2020-0001", "low")).await?;
        // Two packages of one finding group.
        for purl in [
            "pkg:maven/a/log4j-core@2.14.1",
            "pkg:maven/b/log4j-core@2.14.1",
        ] {
            let one = Finding {
                purl: Some(purl),
                ..log4j("CVE-2021-44228", "critical", "2.14.1")
            };
            finding(&mut sql, n, &one).await?;
        }
    }
    finding(&mut sql, 3, &Finding::new("CVE-2020-0003", "critical")).await?;
    cluster(&mut sql, PROD, "prod", true).await?;
    let (image, unknown) = (digest(1), digest(99));
    let known = ("registry.example/x", Some(image.as_str()));
    running(&mut sql, PROD, ("shop", "web", "w1"), known, None).await?;
    for workload in ["db", "cache"] {
        let other = ("registry.example/y", Some(unknown.as_str()));
        running(&mut sql, PROD, ("shop", workload, workload), other, None).await?;
    }
    let ended = ("registry.example/y", Some(unknown.as_str()));
    running(&mut sql, PROD, ("shop", "old", "old"), ended, Some(1)).await?;
    followed(&mut sql).await?;

    for question in [
        image.clone(),
        format!("registry.example/x@{}", image.to_uppercase()),
    ] {
        let answer = server.answered(&auditor, &question)?;
        assert_eq!(answer["query"]["kind"], "digest");
        let packages =
            "lib@1.0.0 [CVE-2020-0001 untriaged]; log4j-core@2.14.1 [CVE-2021-44228 untriaged]";
        let expected = [format!("app-1: {packages}"), format!("app-2: {packages}")];
        assert_eq!(software(&answer), expected);
        for one in [0, 1] {
            let runs = &answer["software"]["items"][one]["places"];
            assert_eq!(places(runs), ["prod/shop/Deployment/web 1"]);
        }
        // The order of the findings list, and only the packages with findings.
        assert_eq!(
            findings(&answer),
            [
                "CVE-2021-44228 log4j-core@2.14.1",
                "CVE-2020-0001 lib@1.0.0"
            ]
        );
        assert_eq!(answer["counts"]["packages"], 2);
        // Both pieces of software run in the same one container.
        assert_eq!(answer["counts"]["deployed"], 2);
        assert_eq!(answer["counts"]["copies"], 1);
        assert_eq!(answer["counts"]["places"], 1);
        let listed = get(&server, "/api/v1/artifacts", &auditor)?;
        let of_app_1 = (listed["items"].as_array().into_iter().flatten())
            .find(|item| item["name"] == "app-1")
            .map(|item| item["issues"].clone());
        let issues = &answer["software"]["items"][0]["software"]["issues"];
        assert_eq!((of_app_1.as_ref(), issues), (Some(issues), &json!(2)));
        assert_eq!(answer["unmatched_places"], json!([]));
    }

    // In scope, but not checked: its state and a caveat, never a silent zero.
    let waiting = server.answered(&auditor, &digest(4))?;
    assert_eq!(software(&waiting), ["app-4: "]);
    assert_eq!(
        waiting["software"]["items"][0]["software"]["state"],
        "waiting"
    );
    let unknown_findings = "app-4 is not checked yet, so its findings are not known.".to_owned();
    assert!(
        caveats(&waiting).contains(&unknown_findings),
        "{:?}",
        caveats(&waiting)
    );

    // Of no software: whether it runs all the same.
    let unmatched = server.answered(&auditor, &unknown)?;
    assert_eq!(unmatched["counts"]["software"], 0);
    assert_eq!(unmatched["counts"]["copies"], 0);
    let runs = ["prod/shop/Deployment/cache 1", "prod/shop/Deployment/db 1"];
    assert_eq!(places(&unmatched["unmatched_places"]), runs);
    let says = |answer: &serde_json::Value, words: &str| {
        caveats(answer).iter().any(|one| {
            one.starts_with("No software in scope has this digest.") && one.contains(words)
        })
    };
    assert!(
        says(&unmatched, "A cluster runs it"),
        "{:?}",
        caveats(&unmatched)
    );
    // Software that left its source and still runs.
    query("UPDATE inventory.artifacts SET removed_at = now() WHERE digest = $1")
        .bind(&image)
        .execute(&mut sql)
        .await?;
    let removed = server.answered(&auditor, &image)?;
    assert_eq!(software(&removed), Vec::<String>::new());
    assert_eq!(
        places(&removed["unmatched_places"]),
        ["prod/shop/Deployment/web 1"]
    );
    assert!(
        says(&removed, "A cluster runs it"),
        "{:?}",
        caveats(&removed)
    );
    let nowhere = server.answered(&auditor, &digest(98))?;
    assert_eq!(nowhere["unmatched_places"], json!([]));
    assert!(
        says(&nowhere, "No connected cluster runs it"),
        "{:?}",
        caveats(&nowhere)
    );
    Ok(())
}

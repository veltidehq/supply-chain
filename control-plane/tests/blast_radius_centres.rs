//! Story 6.6 (`test-db` step, served binary, rows written by SQL): the exact forms of a node as questions, and the
//! rows of one node of an answer.

use serde_json::Value;
use sqlx::{PgPool, query};

use crate::blackbox::{
    Server, TestResult,
    blast_radius::{QUERIES, caveats, findings, log4j, places, served, software},
    deployment::{A, B, DEV, PROD, cluster, fleet, running},
    findings::{Finding, aliased, checked, finding, place},
    graph::followed,
    posture::digest,
    scan::{DB_VERSION, FakeGrype},
    software::{id, packages},
};

const WEB: &str = "place:prod/shop/Deployment/web";
const PROXY: &str = "docker.io/envoy:1.2";

fn has(answer: &Value, words: &str) -> bool {
    caveats(answer).iter().any(|one| one.contains(words))
}

#[sqlx::test(migrations = false)]
async fn a_package_and_a_piece_of_software_are_asked_exactly(superuser: PgPool) -> TestResult {
    let grype = FakeGrype::new()?;
    let (store, server, auditor) = served(&superuser, "centre_exact", &grype).await?;
    let mut sql = store.sql().await?;
    fleet(&mut sql, []).await?;
    let all: Vec<_> = (1..=4)
        .map(|n| (n, if n == 2 { B } else { A }, false))
        .collect();
    checked(&mut sql, DB_VERSION, &all).await?;
    for (n, name) in [
        (1, "acme/api"),
        (2, "mirror/api"),
        (3, "deb-one"),
        (4, "left-pad"),
    ] {
        place(&mut sql, n, name, &[]).await?;
    }
    let sha512 = format!("sha512:{}", "ab".repeat(64));
    query("UPDATE inventory.artifacts SET digest = $1 WHERE id = $2::uuid")
        .bind(digest(1))
        .bind(id(2))
        .execute(&mut sql)
        .await?;
    let archive = "UPDATE inventory.artifacts SET digest = $1, artifact_type = 'package', \
                   ecosystem = 'npm', version = '1.0' WHERE id = $2::uuid";
    query(archive)
        .bind(&sha512)
        .bind(id(4))
        .execute(&mut sql)
        .await?;
    packages(
        &mut sql,
        1,
        &[("@acme/x", "1.0", "npm", None), ("x", "", "deb", None)],
    )
    .await?;
    packages(
        &mut sql,
        3,
        &[("@acme/x", "1.0", "deb", None), ("x", "2", "deb", None)],
    )
    .await?;
    packages(
        &mut sql,
        4,
        &[
            ("@acme/x", "v1.0", "npm", None),
            ("x", "file:a@b", "npm", None),
        ],
    )
    .await?;
    followed(&mut sql).await?;

    for (text, expected) in [
        ("package:npm/@acme/x@1.0", vec!["acme/api: @acme/x@1.0 []"]),
        ("package:deb/@acme/x@1.0", vec!["deb-one: @acme/x@1.0 []"]),
        ("package:deb/x@", vec!["acme/api: x@ []"]),
        ("package:npm/x@file:a@b", vec!["left-pad: x@file:a@b []"]),
        ("package:npm/@Acme/x@1.0", vec![]),
        ("package:deb/x@9", vec![]),
    ] {
        let answer = server.answered(&auditor, text)?;
        assert_eq!(answer["query"]["kind"], "package");
        assert_eq!(answer["query"]["text"], text);
        assert_eq!(software(&answer), expected, "{text}");
    }
    let other = server.answered(&auditor, "package:deb/x@9")?;
    assert!(
        has(&other, "only in other versions"),
        "{:?}",
        caveats(&other)
    );

    // The typed question gives the name order; the form gives the asked name first.
    let image = digest(1);
    for (text, expected) in [
        (image.clone(), ["acme/api: ", "mirror/api: "]),
        (
            format!("software:mirror/api@{image}"),
            ["mirror/api: ", "acme/api: "],
        ),
    ] {
        let answer = server.answered(&auditor, &text)?;
        assert_eq!(answer["query"]["kind"], "digest");
        assert_eq!(software(&answer), expected, "{text}");
    }
    let both = server.answered(&auditor, &image)?;
    let rows = selected(
        &server,
        &auditor,
        &both,
        &format!("software:mirror/api@{image}"),
    )?;
    assert_eq!(software(&rows), ["mirror/api: ", "acme/api: "]);
    let archive = server.answered(&auditor, &format!("software:left-pad@{sha512}"))?;
    assert_eq!(software(&archive), ["left-pad: "]);

    for text in [
        "place:prod",
        "package:npm",
        "software:api@1.0",
        "vulnerability:api",
    ] {
        let refused = server.ask(&auditor, text)?;
        assert_eq!(
            (refused.status, refused.error()?.0.as_str()),
            (422, "invalid_identifier"),
            "{text}"
        );
    }
    Ok(())
}

#[sqlx::test(migrations = false)]
async fn a_place_has_what_runs_there_and_names_what_matches_nothing(
    superuser: PgPool,
) -> TestResult {
    let grype = FakeGrype::new()?;
    let (store, server, auditor) = served(&superuser, "centre_place", &grype).await?;
    let mut sql = store.sql().await?;
    fleet(&mut sql, [3]).await?;
    checked(&mut sql, DB_VERSION, &[(1, A, false), (2, A, false)]).await?;
    for (n, name) in [(1, "api"), (2, "job")] {
        place(&mut sql, n, name, &[]).await?;
        finding(&mut sql, n, &log4j("CVE-2021-44228", "critical", "2.14.1")).await?;
    }
    finding(&mut sql, 1, &Finding::new("CVE-2020-0001", "low")).await?;
    let before = server.answered(&auditor, WEB)?;
    assert!(
        before["counts"].get("copies").is_none(),
        "no agent has reported"
    );
    assert!(
        !has(&before, "runs at this place now"),
        "{:?}",
        caveats(&before)
    );

    cluster(&mut sql, PROD, "prod", true).await?;
    cluster(&mut sql, DEV, "dev", true).await?;
    let (api, job, waiting, proxy) = (digest(1), digest(2), digest(3), digest(99));
    for pod in ["w1", "w2", "w3", "w4"] {
        running(
            &mut sql,
            PROD,
            ("shop", "web", pod),
            ("x", Some(&api)),
            None,
        )
        .await?;
        // The sidecar of a pod of its own, because the helper gives each pod one container.
        let side = format!("{pod}-proxy");
        running(
            &mut sql,
            PROD,
            ("shop", "web", &side),
            (PROXY, Some(&proxy)),
            None,
        )
        .await?;
    }
    running(
        &mut sql,
        DEV,
        ("shop", "web", "d1"),
        ("x", Some(&api)),
        None,
    )
    .await?;
    running(
        &mut sql,
        PROD,
        ("shop", "batch", "b1"),
        ("x", Some(&job)),
        None,
    )
    .await?;
    running(
        &mut sql,
        PROD,
        ("shop", "new", "n1"),
        ("x", Some(&waiting)),
        None,
    )
    .await?;
    running(
        &mut sql,
        PROD,
        ("shop", "old", "o1"),
        ("x", Some(&job)),
        Some(1),
    )
    .await?;
    followed(&mut sql).await?;

    let answer = server.answered(&auditor, WEB)?;
    assert_eq!(answer["query"]["kind"], "place");
    assert_eq!(
        software(&answer),
        ["api: lib@1.0.0 [CVE-2020-0001 untriaged]; log4j-core@2.14.1 [CVE-2021-44228 untriaged]"]
    );
    let here = &answer["software"]["items"][0];
    assert_eq!(
        places(&here["places"]),
        ["prod/shop/Deployment/web 4"],
        "not that of dev"
    );
    assert_eq!(here["software"]["deployment"]["copies"], 4);
    assert_eq!(answer["counts"]["copies"], 4);
    assert_eq!(answer["counts"]["places"], 1);
    assert_eq!(answer["counts"]["findings"], 2);
    let others = format!(
        "4 containers there match no software in scope, so what is in them is not known: app ({PROXY})."
    );
    assert!(caveats(&answer).contains(&others), "{:?}", caveats(&answer));

    // One place of an answer about more: only what runs there.
    let fleet = server.answered(&auditor, "log4j-core@2.x")?;
    assert_eq!(fleet["counts"]["software"], 2);
    let rows = selected(
        &server,
        &auditor,
        &fleet,
        "place:prod/shop/Deployment/batch",
    )?;
    assert_eq!(
        software(&rows),
        ["job: log4j-core@2.14.1 [CVE-2021-44228 untriaged]"]
    );
    assert_eq!(findings(&rows), Vec::<String>::new());

    let unchecked = server.answered(&auditor, "place:prod/shop/Deployment/new")?;
    assert_eq!(unchecked["counts"]["findings"], 0);
    assert!(has(
        &unchecked,
        "is not checked yet, so its findings are not known."
    ));

    for gone in [
        "place:prod/shop/Deployment/old",
        "place:prod/shop/Job/web",
        "place:x/shop/Deployment/web",
    ] {
        let nothing = server.answered(&auditor, gone)?;
        assert_eq!(nothing["counts"]["software"], 0, "{gone}");
        assert!(
            has(&nothing, "No software in scope runs at this place now."),
            "{gone}"
        );
    }
    Ok(())
}

fn selected(server: &Server, session: &str, answer: &Value, node: &str) -> TestResult<Value> {
    let node = node.replace('@', "%40").replace('+', "%2B");
    server.page_of(session, &answer["id"], &format!("select={node}"))
}

#[sqlx::test(migrations = false)]
async fn select_gives_the_rows_of_one_node_of_a_large_answer(superuser: PgPool) -> TestResult {
    let grype = FakeGrype::new()?;
    let (store, server, auditor) = served(&superuser, "centre_select", &grype).await?;
    let mut sql = store.sql().await?;
    fleet(&mut sql, []).await?;
    let all: Vec<_> = (1..=60).map(|n| (n, A, false)).collect();
    checked(&mut sql, DB_VERSION, &all).await?;
    for n in 1..=60 {
        place(&mut sql, n, &format!("app-{n:02}"), &[]).await?;
        let one = log4j("CVE-2021-44228", "critical", "2.14.1");
        aliased(&mut sql, n, &one, &["GHSA-jfh8-c2jp-5v3q"]).await?;
    }
    finding(&mut sql, 40, &log4j("CVE-2021-45046", "low", "2.15.0")).await?;
    followed(&mut sql).await?;

    let answer = server.answered(&auditor, "log4j-core@2.x")?;
    let app_40 = "app-40: log4j-core@2.14.1 [CVE-2021-44228 untriaged]; log4j-core@2.15.0 [CVE-2021-45046 untriaged]";
    assert!(
        !software(&answer).contains(&app_40.to_owned()),
        "it is on page 2"
    );
    for node in [
        format!("software:{}", id(40)),
        format!("software:app-40@{}", digest(40)),
    ] {
        let rows = selected(&server, &auditor, &answer, &node)?;
        assert_eq!(software(&rows), [app_40], "{node}");
        assert_eq!(findings(&rows), Vec::<String>::new(), "{node}");
        assert_eq!(rows["counts"], answer["counts"], "the whole answer");
        assert_eq!(rows["software"]["page"]["total"], 1);
        assert!(rows["software"]["page"].get("next_cursor").is_none());
    }
    for node in [
        "vulnerability:CVE-2021-45046",
        "package:java-archive/log4j-core@2.15.0",
    ] {
        let rows = selected(&server, &auditor, &answer, node)?;
        assert_eq!(software(&rows), [app_40], "{node}");
        assert_eq!(
            findings(&rows),
            ["CVE-2021-45046 log4j-core@2.15.0"],
            "{node}"
        );
    }
    // An alias, and at most 25 rows.
    let alias = selected(
        &server,
        &auditor,
        &answer,
        "vulnerability:GHSA-jfh8-c2jp-5v3q",
    )?;
    assert_eq!(findings(&alias), ["CVE-2021-44228 log4j-core@2.14.1"]);
    assert_eq!(software(&alias).len(), 25);
    assert_eq!(alias["software"]["page"]["total"], 60);
    let issue = &selected(&server, &auditor, &answer, "vulnerability:CVE-2021-45046")?;
    let issue = issue["findings"]["items"][0]["issue"]["id"].clone();
    let by_id = format!("finding:{}", issue.as_str().unwrap_or_default());
    let rows = selected(&server, &auditor, &answer, &by_id)?;
    assert_eq!(findings(&rows), ["CVE-2021-45046 log4j-core@2.15.0"]);

    // The other parameters do not apply, also a cursor that no list gave.
    let node = format!(
        "software:app-40@{}&software_cursor=x&findings_cursor=x",
        digest(40)
    );
    let rows = selected(&server, &auditor, &answer, &node)?;
    assert_eq!(software(&rows), [app_40]);

    let nothing = selected(&server, &auditor, &answer, "package:npm/other@1.0")?;
    assert_eq!(software(&nothing), Vec::<String>::new());
    let path = format!(
        "{QUERIES}/{}?select=place:prod",
        answer["id"].as_str().unwrap_or_default()
    );
    let refused = server.with_session("GET", &path, &auditor)?;
    assert_eq!(
        (refused.status, refused.error()?.0.as_str()),
        (400, "invalid_request")
    );
    Ok(())
}

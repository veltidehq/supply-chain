//! Story 6.6 (FR18, `test-db` step, served binary, rows written by SQL): the packages without a finding and the
//! copies by name, in pages, with their provenance.

use serde_json::Value;
use sqlx::{PgPool, query};

use crate::blackbox::{
    Server, TestResult,
    blast_radius::{caveats, served},
    deployment::{A, B, DEV, PROD, cluster, fleet, running},
    findings::{Finding, checked, finding, get, place},
    posture::{digest, sbom},
    scan::{DB_VERSION, FakeGrype},
    software::{id, packages},
};

const NEIGHBOURS: &str = "/api/v1/graph/neighbours";

fn path(node: &str, tier: &str, rest: &str) -> String {
    format!(
        "{NEIGHBOURS}?node={}&tier={tier}{rest}",
        node.replace('@', "%40")
    )
}

/// Every row of a tier in pages of `limit`, each one short, with the total that each page gives.
fn all(
    server: &Server,
    session: &str,
    node: &str,
    tier: &str,
    limit: usize,
) -> TestResult<(Vec<String>, i64)> {
    let fields: &[&str] = match tier {
        "packages" => &["name", "version", "type"],
        _ => &[
            "cluster",
            "namespace",
            "workload_kind",
            "workload_name",
            "pod",
            "container",
        ],
    };
    let line = |row: &Value| {
        let text = |field: &&str| row[*field].as_str().unwrap_or("<none>");
        fields.iter().map(text).collect::<Vec<_>>().join("/")
    };
    let (mut rows, mut cursor) = (Vec::new(), String::new());
    loop {
        let page = get(
            server,
            &path(node, tier, &format!("&limit={limit}{cursor}")),
            session,
        )?;
        let items = page[tier].as_array().cloned().unwrap_or_default();
        assert!(items.len() <= limit);
        rows.extend(items.iter().map(line));
        match page["page"]["next_cursor"].as_str() {
            Some(next) => cursor = format!("&cursor={next}"),
            None => return Ok((rows, page["page"]["total"].as_i64().unwrap_or(-1))),
        }
    }
}

#[sqlx::test(migrations = false)]
async fn the_neighbours_come_in_pages_and_each_one_time(superuser: PgPool) -> TestResult {
    let grype = FakeGrype::new()?;
    let (store, server, auditor) = served(&superuser, "neighbours", &grype).await?;
    let mut sql = store.sql().await?;
    fleet(&mut sql, [3]).await?;
    checked(&mut sql, DB_VERSION, &[(1, A, false), (2, B, false)]).await?;
    for (n, name) in [(1, "acme/api"), (2, "mirror/api")] {
        place(&mut sql, n, name, &[]).await?;
        query("UPDATE inventory.artifacts SET digest = $1 WHERE id = $2::uuid")
            .bind(digest(1))
            .bind(id(n))
            .execute(&mut sql)
            .await?;
    }
    // One package in two places of the image, one with a finding, and its other version without one.
    let of_one = [
        ("b", "1", "npm", Some("pkg:npm/b@1")),
        ("b", "1", "npm", Some("pkg:npm/b@1?x=y")),
        ("a", "2", "npm", None),
        ("a", "2", "deb", None),
        ("lib", "1.0.0", "npm", None),
        ("lib", "2.0.0", "npm", None),
    ];
    packages(&mut sql, 1, &of_one).await?;
    packages(&mut sql, 2, &[("only-here", "1", "npm", None)]).await?;
    // Its SBOM is there, and its scan is not.
    sbom(&mut sql, 3, "done").await?;
    packages(&mut sql, 3, &[("c", "1", "npm", None)]).await?;
    finding(&mut sql, 1, &Finding::new("CVE-2020-0001", "low")).await?;
    cluster(&mut sql, PROD, "prod", true).await?;
    cluster(&mut sql, DEV, "dev", true).await?;
    let (image, proxy) = (digest(1), digest(99));
    for pod in ["w2", "w1"] {
        running(
            &mut sql,
            PROD,
            ("shop", "web", pod),
            ("x", Some(&image)),
            None,
        )
        .await?;
        let side = format!("{pod}-proxy");
        running(
            &mut sql,
            PROD,
            ("shop", "web", &side),
            ("envoy", Some(&proxy)),
            None,
        )
        .await?;
    }
    running(
        &mut sql,
        DEV,
        ("shop", "web", "d1"),
        ("x", Some(&image)),
        None,
    )
    .await?;
    running(
        &mut sql,
        PROD,
        ("shop", "web", "gone"),
        ("x", Some(&image)),
        Some(1),
    )
    .await?;

    let api = format!("software:acme/api@{image}");
    let clean = ["a/2/deb", "a/2/npm", "b/1/npm", "lib/2.0.0/npm"].map(str::to_owned);
    let copies = [
        "dev/shop/Deployment/web/d1/app",
        "prod/shop/Deployment/web/w1/app",
        "prod/shop/Deployment/web/w2/app",
    ]
    .map(str::to_owned);
    for limit in [1, 2, 25] {
        let read = all(&server, &auditor, &api, "packages", limit)?;
        assert_eq!(read, (clean.to_vec(), 4), "{limit}");
        // Two sources have the image, and each container is there one time.
        let read = all(&server, &auditor, &api, "copies", limit)?;
        assert_eq!(read, (copies.to_vec(), 3), "{limit}");
        let read = all(
            &server,
            &auditor,
            "place:prod/shop/Deployment/web",
            "copies",
            limit,
        )?;
        assert_eq!(read, (copies[1..].to_vec(), 2), "{limit}");
    }
    let mirror = format!("software:mirror/api@{image}");
    let (read, _) = all(&server, &auditor, &mirror, "packages", 25)?;
    assert_eq!(read, ["only-here/1/npm"]);

    let page = get(&server, &path(&api, "packages", ""), &auditor)?;
    assert_eq!(page["copies"], serde_json::json!([]));
    assert_eq!(page["provenance"]["coverage"]["in_scope"], 3);
    let waiting = format!("software:app-03@{}", digest(3));
    let unknown = get(&server, &path(&waiting, "packages", ""), &auditor)?;
    let says = |page: &Value, words: &str| caveats(page).iter().any(|one| one.contains(words));
    assert!(
        says(&unknown, "app-03 is not checked yet"),
        "{:?}",
        caveats(&unknown)
    );
    let there = get(
        &server,
        &path("place:prod/shop/Deployment/web", "copies", ""),
        &auditor,
    )?;
    assert!(
        says(&there, "2 containers there match no software"),
        "{:?}",
        caveats(&there)
    );
    let nothing = get(
        &server,
        &path("place:prod/shop/Deployment/old", "copies", ""),
        &auditor,
    )?;
    assert_eq!(nothing["page"]["total"], 0);
    assert!(says(
        &nothing,
        "No software in scope runs at this place now."
    ));

    let of_packages = get(&server, &path(&api, "packages", "&limit=1"), &auditor)?;
    let cursor = of_packages["page"]["next_cursor"]
        .as_str()
        .unwrap_or_default();
    for (node, tier, rest, status, code) in [
        (
            api.as_str(),
            "copies",
            format!("&cursor={cursor}"),
            400,
            "invalid_request",
        ),
        // The list of another node gave it.
        (
            &mirror,
            "packages",
            format!("&cursor={cursor}"),
            400,
            "invalid_request",
        ),
        (
            &format!("software:other/api@{image}"),
            "packages",
            String::new(),
            404,
            "not_found",
        ),
        (
            &api,
            "packages",
            "&cursor=W10".to_owned(),
            400,
            "invalid_request",
        ),
        (
            &api,
            "packages",
            "&limit=101".to_owned(),
            400,
            "invalid_request",
        ),
        (&api, "places", String::new(), 400, "invalid_request"),
        (
            &format!("software:x@{}", digest(98)),
            "packages",
            String::new(),
            404,
            "not_found",
        ),
        (
            "place:prod/shop/Deployment/web",
            "packages",
            String::new(),
            422,
            "invalid_identifier",
        ),
        (
            "package:npm/a@2",
            "copies",
            String::new(),
            422,
            "invalid_identifier",
        ),
        (&image, "copies", String::new(), 422, "invalid_identifier"),
        ("log4j", "copies", String::new(), 422, "invalid_identifier"),
    ] {
        let refused = server.with_session("GET", &path(node, tier, &rest), &auditor)?;
        assert_eq!(
            (refused.status, refused.error()?.0.as_str()),
            (status, code),
            "{node} {tier} {rest}"
        );
    }
    assert_eq!(server.get(&path(&api, "copies", ""))?.status, 401);
    Ok(())
}

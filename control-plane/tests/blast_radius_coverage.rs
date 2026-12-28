//! Story 6.2 (`test-db` step, served binary, rows written by SQL): what an answer says that it does not cover.

use serde_json::json;
use sqlx::{Connection, PgPool, query};

use crate::blackbox::{
    TestResult,
    blast_radius::{caveats, log4j, served, software},
    decisions::LOG4J,
    deployment::{A, DEV, PROD, cluster, fleet, running},
    findings::{checked, finding, place, resolve},
    graph::followed,
    posture::{artifact, digest, sbom, timestamp},
    scan::{DB_VERSION, FakeGrype},
    software::packages,
};

#[sqlx::test(migrations = false)]
async fn an_answer_names_what_it_does_not_cover(superuser: PgPool) -> TestResult {
    let grype = FakeGrype::new()?;
    let (store, server, auditor) = served(&superuser, "blast_coverage", &grype).await?;
    let mut sql = store.sql().await?;
    fleet(&mut sql, []).await?;
    checked(&mut sql, DB_VERSION, &[(1, A, false), (2, A, false)]).await?;
    for n in [3, 4] {
        artifact(&mut sql, n, A, None, false).await?;
    }
    for n in 1..=4 {
        place(&mut sql, n, &format!("app-{n}"), &[]).await?;
    }
    // Its packages are read, and its scan still waits.
    sbom(&mut sql, 4, "done").await?;
    packages(&mut sql, 4, &[("lib", "1.0.0", "npm", None)]).await?;
    finding(&mut sql, 1, &log4j(LOG4J, "critical", "2.14.1")).await?;
    followed(&mut sql).await?;

    let before = server.answered(&auditor, LOG4J)?;
    let no_agent =
        "No cluster agent has reported yet, so this answer does not say where the software runs.";
    assert!(
        caveats(&before).iter().any(|one| one == no_agent),
        "{:?}",
        caveats(&before)
    );
    for absent in ["deployed", "not_deployed", "places", "copies"] {
        assert!(before["counts"].get(absent).is_none(), "{absent}");
    }
    assert!(
        before["software"]["items"][0]["software"]
            .get("deployment")
            .is_none()
    );
    assert_eq!(before["progress"]["total"], 2);

    cluster(&mut sql, PROD, "prod", true).await?;
    cluster(&mut sql, DEV, "dev", true).await?;
    query("UPDATE agentgw.heartbeats SET last_heartbeat_at = now() - interval '2 hours' WHERE cluster_id = $1::uuid")
        .bind(DEV)
        .execute(&mut sql)
        .await?;
    let (known, other) = (digest(1), digest(99));
    let image = |digest| ("registry.example/x", Some(digest));
    running(
        &mut sql,
        DEV,
        ("shop", "web", "w1"),
        image(known.as_str()),
        None,
    )
    .await?;
    running(
        &mut sql,
        PROD,
        ("shop", "db", "d1"),
        image(other.as_str()),
        None,
    )
    .await?;
    followed(&mut sql).await?;
    let answer = server.answered(&auditor, LOG4J)?;
    let coverage = &answer["provenance"]["coverage"];
    let counted = ["in_scope", "scanned", "waiting"].map(|field| coverage[field].as_i64());
    assert_eq!(counted, [Some(4), Some(2), Some(2)]);
    let runtime =
        ["reporting", "disconnected", "unmatched"].map(|field| coverage["runtime"][field].as_i64());
    assert_eq!(runtime, [Some(1), Some(1), Some(1)]);
    // The registry's SBOMs and the live inventory, each with its version and its age.
    let named = |list: &str, name: &str, wanted: &str| {
        let all = answer["provenance"][list].as_array().into_iter().flatten();
        all.into_iter().find(|one| one[name] == wanted).cloned()
    };
    let syft = named("sources", "name", "syft").ok_or("no syft")?;
    assert_eq!(
        (&syft["version"], &syft["count"]),
        (&json!("1.57.2"), &json!(2))
    );
    let live = named("sources", "name", "live_inventory").ok_or("no live inventory")?;
    assert_eq!(
        (&live["version"], &live["count"]),
        (&json!("agent/v1"), &json!(2))
    );
    let index = named("freshness", "feed", "sbom_index").ok_or("no index")?;
    assert!(index["as_of"].is_string());
    let runs = named("freshness", "feed", "live_inventory").ok_or("no live freshness")?;
    assert_eq!(runs["stale"], true, "dev is quiet");
    let age = timestamp(&live["at"])?.duration_since(timestamp(&runs["as_of"])?);
    assert!(age.as_secs() > 3600, "{live} {runs}");
    let all = caveats(&answer);
    for part in [
        "2 of 4 pieces of software in scope are not scanned yet.",
        "The cluster dev has not reported since",
        "1 running image digest matches no image",
    ] {
        assert_eq!(
            all.iter().filter(|one| one.contains(part)).count(),
            1,
            "{part}: {all:?}"
        );
    }
    assert!(
        !all.iter()
            .any(|one| one == no_agent || one.contains("exposure data")),
        "{all:?}"
    );
    // The copies of the quiet cluster still count.
    assert_eq!(answer["counts"]["deployed"], 1);
    assert_eq!(answer["counts"]["places"], 1);
    // The same workload name in another cluster and in another namespace is another place; a second pod is not.
    for (cluster, namespace, pod) in [
        (PROD, "shop", "w2"),
        (PROD, "lab", "w3"),
        (PROD, "lab", "w4"),
    ] {
        let at = (namespace, "web", pod);
        running(&mut sql, cluster, at, image(known.as_str()), None).await?;
    }
    followed(&mut sql).await?;
    let more = server.answered(&auditor, LOG4J)?;
    assert_eq!(more["counts"]["places"], 3);
    assert_eq!(more["counts"]["copies"], 4);

    // The follower cannot take its lock, so the graph stays behind the tables.
    let mut other = store.sql().await?;
    let mut held = other.begin().await?;
    query("LOCK TABLE graph.state IN EXCLUSIVE MODE")
        .execute(&mut *held)
        .await?;
    resolve(&mut sql, 1, LOG4J).await?;
    finding(&mut sql, 2, &log4j(LOG4J, "critical", "2.14.1")).await?;
    let behind = server.answered(&auditor, LOG4J)?;
    // The path of app-1 has no finding in the tables any more, and that of app-2 is not in the graph yet.
    assert_eq!(software(&behind), Vec::<String>::new());
    let waits = "The last changes of 2 pieces of software are not in the exposure data yet.";
    assert!(
        caveats(&behind).iter().any(|one| one == waits),
        "{:?}",
        caveats(&behind)
    );
    let left_out = "The exposure data does not have 1 finding that this answer asks for, so the answer leaves it out.";
    assert!(
        caveats(&behind).iter().any(|one| one == left_out),
        "{:?}",
        caveats(&behind)
    );
    // A container that starts is a change of its software, and removed software is in no answer.
    let third = digest(3);
    let started = ("registry.example/x", Some(third.as_str()));
    running(&mut sql, PROD, ("shop", "new", "n1"), started, None).await?;
    let waits = "The last changes of 3 pieces of software are not in the exposure data yet.";
    let behind = server.answered(&auditor, "lib@1.0.0")?;
    assert_eq!(software(&behind), ["app-4: lib@1.0.0 []"]);
    assert!(
        caveats(&behind).iter().any(|one| one == waits),
        "{:?}",
        caveats(&behind)
    );
    query("UPDATE inventory.artifacts SET removed_at = now() WHERE repository = 'app-4'")
        .execute(&mut sql)
        .await?;
    let behind = server.answered(&auditor, "lib@1.0.0")?;
    assert_eq!(software(&behind), Vec::<String>::new());
    assert_eq!(behind["counts"]["packages"], 0);
    held.rollback().await?;
    followed(&mut sql).await?;
    let after = server.answered(&auditor, LOG4J)?;
    assert_eq!(
        software(&after),
        ["app-2: log4j-core@2.14.1 [CVE-2021-44228 untriaged]"]
    );
    assert!(
        !caveats(&after)
            .iter()
            .any(|one| one.contains("exposure data"))
    );
    Ok(())
}

/// DW-143: software that no scan touched again is as current as the last re-evaluation (Story 4.2).
#[sqlx::test(migrations = false)]
async fn the_answer_time_is_that_of_the_last_evaluation(superuser: PgPool) -> TestResult {
    let grype = FakeGrype::new()?;
    let (store, server, auditor) = served(&superuser, "blast_time", &grype).await?;
    let mut sql = store.sql().await?;
    fleet(&mut sql, []).await?;
    checked(&mut sql, DB_VERSION, &[(1, A, false)]).await?;
    finding(&mut sql, 1, &log4j(LOG4J, "critical", "2.14.1")).await?;
    followed(&mut sql).await?;
    for older in [
        "UPDATE scan.scans SET evaluated_at = now() - interval '2 days'",
        "UPDATE reeval.runs SET started_at = now() - interval '3 days', \
         finished_at = now() - interval '3 days'",
    ] {
        query(older).execute(&mut sql).await?;
    }
    let of = |statement: &'static str| sqlx::query_scalar::<_, i64>(statement);
    let answered = |answer: &serde_json::Value| timestamp(&answer["checked_at"]);
    let scan = "SELECT floor(extract(epoch FROM evaluated_at) * 1000000)::bigint FROM scan.scans";
    let before = server.answered(&auditor, LOG4J)?;
    assert_eq!(
        answered(&before)?.as_microsecond(),
        of(scan).fetch_one(&mut sql).await?
    );

    query(
        "INSERT INTO feeds.grype_databases (version, schema_version, built, source, activated_at) \
         VALUES ('v6.1.99_2026-12-27T06:20:24Z', 'v6.1.99', '2026-12-27T06:20:24Z', 'test', now())",
    )
    .execute(&mut sql)
    .await?;
    query(
        "INSERT INTO reeval.runs (version, previous_version, mode, started_at, finished_at, outcome, \
         not_reevaluated) VALUES ('v6.1.99_2026-12-27T06:20:24Z', $1, 'delta', now() - interval '40 minutes', \
         now() - interval '38 minutes', 'evaluated', 0)",
    )
    .bind(DB_VERSION)
    .execute(&mut sql)
    .await?;
    let run = "SELECT floor(extract(epoch FROM finished_at) * 1000000)::bigint FROM reeval.runs \
         WHERE version LIKE 'v6.1.99%'";
    let after = server.answered(&auditor, LOG4J)?;
    assert_eq!(
        answered(&after)?.as_microsecond(),
        of(run).fetch_one(&mut sql).await?
    );
    assert_eq!(software(&after), software(&before));
    Ok(())
}

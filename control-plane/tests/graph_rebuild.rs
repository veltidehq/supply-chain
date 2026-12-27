//! Story 6.1 rebuild test (`test-db` step): the same changing fleet in two databases. The control plane
//! follows the changes in the first, and only `supply-chain graph rebuild` writes the graph of the second.

use crate::blackbox::{
    TestResult,
    database::Store,
    deployment::{A, B, DEV, PROD, cluster, fleet, running},
    findings::{Finding, aliased, checked, finding, grype_db, place, served},
    graph::{edges, followed, package, vertices},
    posture::digest,
    software::id,
};
use sqlx::{AssertSqlSafe, PgConnection, PgPool, raw_sql};

/// Artifacts of each connection; every third one contains no shared package.
const ARTIFACTS: u32 = 12;

async fn new_fleet(sql: &mut PgConnection) -> TestResult {
    fleet(sql, []).await?;
    let db = grype_db(sql).await?;
    cluster(sql, PROD, "prod", true).await?;
    cluster(sql, DEV, "dev", true).await?;
    for n in 1..=ARTIFACTS {
        let connection = if n % 2 == 0 { A } else { B };
        checked(sql, &db, &[(n, connection, false)]).await?;
        place(sql, n, &format!("app-{n:02}"), &[]).await?;
        for name in ["base", &format!("group-{}", n % 3), &format!("own-{n}")] {
            package(sql, n, name).await?;
        }
        let shared = Finding {
            name: "base",
            ..Finding::new("CVE-BASE", "high")
        };
        let alias = format!("GHSA-{}", n % 4);
        aliased(sql, n, &shared, &[&alias]).await?;
        let (id, name) = (format!("CVE-{}", n % 5), format!("group-{}", n % 3));
        let own = Finding {
            name: &name,
            ..Finding::new(&id, "low")
        };
        finding(sql, n, &own).await?;
        let (place, image) = (["shop", "back"][n as usize % 2], digest(n));
        let workload = format!("w-{}", n % 5);
        for (target, pod) in [(PROD, format!("p{n}")), (DEV, format!("d{n}"))] {
            let image = ("registry.example/x", Some(image.as_str()));
            running(sql, target, (place, &workload, &pod), image, None).await?;
        }
    }
    Ok(())
}

/// The changes after the first state, one step after the other.
fn steps() -> Vec<(&'static str, String)> {
    let artifact = |n: u32| format!("'{}'::uuid", id(n));
    vec![
        (
            "a rescan drops and changes findings",
            format!(
                "DELETE FROM scan.findings WHERE vulnerability_id = 'CVE-1'; \
             DELETE FROM scan.findings WHERE vulnerability_id = 'CVE-BASE' AND artifact_id = {}; \
             UPDATE scan.findings SET aliases = '{{CVE-BASE}}' WHERE vulnerability_id = 'CVE-BASE' AND artifact_id = {}",
                artifact(3),
                artifact(4)
            ),
        ),
        (
            "a key ID changes",
            "UPDATE scan.findings SET vulnerability_id = 'CVE-NEW', \
             aliases = '{CVE-2,CVE-NEW}' WHERE vulnerability_id = 'CVE-2'"
                .to_owned(),
        ),
        (
            "an SBOM is made again",
            format!(
                "BEGIN; DELETE FROM inventory.sbom_packages WHERE artifact_id = {0}; \
             INSERT INTO inventory.sbom_packages (artifact_id, name, version, package_type) VALUES \
             ({0}, 'base', '1.0.0', 'npm'), ({0}, 'base', '2.0.0', 'npm'), ({0}, 'base', '2.0.0', 'npm'); COMMIT",
                artifact(5)
            ),
        ),
        (
            "an image becomes another kind of artifact and a finding moves to another package",
            format!(
                "UPDATE inventory.artifacts SET artifact_type = 'oci_artifact', media_type = 'x/y' WHERE id = {}; \
             UPDATE scan.findings SET package_name = 'moved', package_version = '9' WHERE artifact_id = {} \
             AND vulnerability_id <> 'CVE-BASE'",
                artifact(7),
                artifact(8)
            ),
        ),
        (
            "software goes and a connection is deleted",
            format!(
                "UPDATE inventory.artifacts SET removed_at = now() WHERE id IN ({}, {}); \
             DELETE FROM inventory.connections WHERE id = '{B}'",
                artifact(2),
                artifact(6)
            ),
        ),
        (
            "one piece comes back with other content",
            format!(
                "UPDATE inventory.artifacts SET removed_at = NULL, repository = 'moved' WHERE id = {0}; \
             UPDATE inventory.artifacts SET digest = '{1}' WHERE id = {0}",
                artifact(2),
                digest(500)
            ),
        ),
        (
            "containers stop, move and start",
            format!(
                "UPDATE agentgw.containers SET ended_at = now() WHERE pod IN ('p4', 'p8', 'd8'); \
             UPDATE agentgw.containers SET digest = '{}' WHERE pod = 'p10'; \
             UPDATE agentgw.containers SET workload_name = 'moved' WHERE pod = 'd10'",
                digest(500)
            ),
        ),
        (
            "a cluster is renamed and one is revoked",
            format!(
                "UPDATE agentgw.clusters SET name = 'production' WHERE id = '{PROD}'; \
             UPDATE agentgw.clusters SET state = 'revoked', revoked_at = now() WHERE id = '{DEV}'"
            ),
        ),
        (
            "the cluster is enrolled again",
            format!(
                "UPDATE agentgw.clusters SET state = 'enrolled', revoked_at = NULL WHERE id = '{DEV}'"
            ),
        ),
        (
            "everything goes",
            "DELETE FROM inventory.connections; \
             UPDATE agentgw.clusters SET state = 'revoked', revoked_at = now()"
                .to_owned(),
        ),
    ]
}

async fn assert_same(
    followed_store: &Store,
    rebuilt: &Store,
    step: &str,
) -> TestResult<(usize, usize)> {
    let run = rebuilt.settings.graph(&["rebuild"])?;
    assert_eq!(run.code, Some(0), "{step}: {}", run.output);
    let (vertices_now, edges_now) = (vertices(rebuilt).await?, edges(rebuilt).await?);
    assert_eq!(vertices(followed_store).await?, vertices_now, "{step}");
    assert_eq!(edges(followed_store).await?, edges_now, "{step}");
    Ok((vertices_now.len(), edges_now.len()))
}

#[sqlx::test(migrations = false)]
async fn the_followed_graph_equals_the_rebuilt_one_after_each_change(
    superuser: PgPool,
) -> TestResult {
    let (first, _server, _) = served(&superuser, "graph_followed").await?;
    let second = Store::create(&superuser, "graph_rebuilt").await?;
    let (mut one, mut two) = (first.sql().await?, second.sql().await?);
    for sql in [&mut one, &mut two] {
        new_fleet(sql).await?;
    }
    followed(&mut one).await?;
    let (vertices, edges) = assert_same(&first, &second, "the first state").await?;
    assert!(
        vertices > 40 && edges > 80,
        "{vertices} vertices, {edges} edges"
    );

    for (step, statements) in steps() {
        for sql in [&mut one, &mut two] {
            raw_sql(AssertSqlSafe(statements.clone()))
                .execute(sql)
                .await
                .map_err(|error| format!("{step}: {error}"))?;
        }
        followed(&mut one).await?;
        assert_same(&first, &second, step).await?;
    }
    let last = assert_same(&first, &second, "the last state").await?;
    assert_eq!(last, (0, 0), "nothing is in scope and no cluster is left");

    // The rebuild took the waiting changes too, and a check of both finds nothing.
    for store in [&first, &second] {
        let check = store.settings.graph(&["check"])?;
        assert_eq!(check.code, Some(0), "{}", check.output);
    }
    Ok(())
}

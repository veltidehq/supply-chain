//! Story 6.1 projection tests (`test-db` step, served binary, rows written by SQL): the running containers
//! in the graph, read with Cypher as the application login.

use crate::blackbox::{
    TestResult,
    deployment::{B, DEV, PROD, cluster, fleet, running},
    findings::served,
    graph::{cypher, edges, followed, named},
    posture::digest,
    software::id,
};
use serde_json::json;
use sqlx::{PgPool, query};

#[sqlx::test(migrations = false)]
async fn running_containers_are_in_the_graph(superuser: PgPool) -> TestResult {
    let (store, _server, _) = served(&superuser, "graph_running").await?;
    let mut sql = store.sql().await?;
    fleet(&mut sql, [1, 2]).await?;
    // The same digest from two connections.
    query(
        "UPDATE inventory.artifacts SET digest = $1, connection_id = $2::uuid WHERE id = $3::uuid",
    )
    .bind(digest(1))
    .bind(B)
    .bind(id(2))
    .execute(&mut sql)
    .await?;
    cluster(&mut sql, PROD, "prod", true).await?;
    cluster(&mut sql, DEV, "dev", true).await?;
    let (known, other) = (digest(1), digest(99));
    let image = |digest| ("registry.example/x", Some(digest));
    for pod in ["w1", "w2"] {
        running(
            &mut sql,
            PROD,
            ("shop", "web", pod),
            image(known.as_str()),
            None,
        )
        .await?;
    }
    // The same workload name in another cluster is another workload.
    running(
        &mut sql,
        DEV,
        ("shop", "web", "w3"),
        image(known.as_str()),
        None,
    )
    .await?;
    running(
        &mut sql,
        DEV,
        ("shop", "db", "d1"),
        image(other.as_str()),
        None,
    )
    .await?;
    running(
        &mut sql,
        DEV,
        ("shop", "job", "j1"),
        ("no-digest", None),
        None,
    )
    .await?;
    followed(&mut sql).await?;
    let expected = [
        r#"app-01 -RUNS_IN-> shop/Deployment/web {"copies":1}"#,
        r#"app-01 -RUNS_IN-> shop/Deployment/web {"copies":2}"#,
        r#"app-02 -RUNS_IN-> shop/Deployment/web {"copies":1}"#,
        r#"app-02 -RUNS_IN-> shop/Deployment/web {"copies":2}"#,
        "shop/Deployment/db -RUNS_IN-> dev",
        "shop/Deployment/job -RUNS_IN-> dev",
        "shop/Deployment/web -RUNS_IN-> dev",
        "shop/Deployment/web -RUNS_IN-> prod",
    ];
    assert_eq!(edges(&store).await?, expected);
    let mut app = store.database.application().await?;
    let path = "MATCH (a:Artifact {repository: 'app-01'})-[r:RUNS_IN]->(w:Workload)-[:RUNS_IN]->(c:Cluster) \
                RETURN [c.name, c.id, w.cluster_id, w.namespace, w.kind, w.name, r.copies] ORDER BY c.name";
    let place = |cluster: &str, id: &str, copies: u32| {
        json!([cluster, id, id, "shop", "Deployment", "web", copies])
    };
    assert_eq!(
        cypher(&mut app, path).await?,
        [place("dev", DEV, 1), place("prod", PROD, 2)]
    );

    // One copy stops and a cluster gets another name.
    let stop = "UPDATE agentgw.containers SET ended_at = now() WHERE pod = 'w2'";
    query(stop).execute(&mut sql).await?;
    let rename = "UPDATE agentgw.clusters SET name = 'test' WHERE name = 'dev'";
    query(rename).execute(&mut sql).await?;
    followed(&mut sql).await?;
    assert_eq!(
        cypher(&mut app, path).await?,
        [place("prod", PROD, 1), place("test", DEV, 1)]
    );
    assert_eq!(edges(&store).await?.len(), expected.len());

    // The last copy stops, and the other cluster is revoked.
    let stop = "UPDATE agentgw.containers SET ended_at = now() WHERE pod = 'w1'";
    query(stop).execute(&mut sql).await?;
    let revoke =
        "UPDATE agentgw.clusters SET state = 'revoked', revoked_at = now() WHERE name = 'test'";
    query(revoke).execute(&mut sql).await?;
    followed(&mut sql).await?;
    assert_eq!(edges(&store).await?, Vec::<String>::new());
    assert_eq!(named(&store, "Workload").await?, Vec::<String>::new());
    assert_eq!(named(&store, "Cluster").await?, ["prod"]);
    Ok(())
}

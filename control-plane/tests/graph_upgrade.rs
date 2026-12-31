//! Story 6.1 upgrade test (`test-db` step): a database with inventory from before the graph projection
//! gets a complete graph after the migration.

use crate::blackbox::{
    TestResult,
    database::{Database, MIGRATE_LIMIT, Missing, Store},
    deployment::{A, PROD, cluster, fleet, running},
    findings::{Finding, checked, finding, grype_db},
    graph::{edges, package},
    posture::digest,
    s3_stub::S3Stub,
};
use sqlx::{PgPool, raw_sql};

/// Takes away what migration 38 and every later one made.
const BEFORE: &str = "SET search_path = ag_catalog, public; DROP SCHEMA graph, exports, license CASCADE; \
     DROP TABLE feeds.github_ids, feeds.github_ids_read; \
     DROP INDEX inventory.connections_one_uploads; \
     ALTER TABLE inventory.connections DROP COLUMN license_source; \
     ALTER TABLE inventory.connections_history DROP COLUMN license_source; \
     SELECT drop_label('supply_chain', name::name) FROM ag_label WHERE name NOT LIKE '\\_ag%' ORDER BY kind; \
     DELETE FROM public._sqlx_migrations WHERE version >= 38";

#[sqlx::test(migrations = false)]
async fn an_upgrade_puts_the_inventory_from_before_into_the_graph(superuser: PgPool) -> TestResult {
    let database = Database::create(&superuser, "graph_upgrade", Missing::Nothing).await?;
    let object_store = S3Stub::start(true)?;
    let owner = database.owner_settings(&object_store.endpoint());
    let run = owner.migrate("30s", MIGRATE_LIMIT)?;
    assert_eq!(run.code, Some(0), "{}", run.output);
    // The owner login cannot read AGE's list of labels.
    let mut sql = database.superuser().await?;
    raw_sql(BEFORE).execute(&mut sql).await?;
    raw_sql("RESET search_path").execute(&mut sql).await?;
    fleet(&mut sql, []).await?;
    let db = grype_db(&mut sql).await?;
    checked(&mut sql, &db, &[(1, A, false)]).await?;
    package(&mut sql, 1, "lib").await?;
    finding(&mut sql, 1, &Finding::new("CVE-1", "high")).await?;
    cluster(&mut sql, PROD, "prod", true).await?;
    let image = digest(1);
    let image = ("registry.example/x", Some(image.as_str()));
    running(&mut sql, PROD, ("shop", "web", "w1"), image, None).await?;

    let run = owner.migrate("30s", MIGRATE_LIMIT)?;
    assert_eq!(run.code, Some(0), "{}", run.output);
    let settings = database.app_settings(&object_store.endpoint());
    let store = Store {
        database,
        object_store,
        settings,
    };
    // A check applies what waits, as the follower does.
    let check = store.settings.graph(&["check"])?;
    assert_eq!(check.code, Some(0), "{}", check.output);
    assert_eq!(
        edges(&store).await?,
        [
            "CVE-1 -AFFECTS-> npm/lib@1.0.0",
            r#"app -CONTAINS-> npm/lib@1.0.0 {"vulnerabilities":["CVE-1"]}"#,
            r#"app -RUNS_IN-> shop/Deployment/web {"copies":1}"#,
            "shop/Deployment/web -RUNS_IN-> prod",
        ]
    );
    Ok(())
}

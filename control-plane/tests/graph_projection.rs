//! Story 6.1 projection tests (`test-db` step, served binary, rows written by SQL): what the graph holds
//! after each kind of change, read with Cypher as the application login.

use crate::blackbox::{
    TestResult,
    database::{Store, sqlstate},
    deployment::{A, B, fleet},
    findings::{Finding, aliased, checked, finding, grype_db, place, resolve, served},
    graph::{cypher, edges, followed, named, package, vertices},
    posture::digest,
    software::id,
};
use serde_json::json;
use sqlx::{Connection, PgConnection, PgPool, query, query_scalar};

/// Artifacts 1 and 2 with `lib` in both SBOMs, checked.
async fn two_with_lib(sql: &mut PgConnection) -> TestResult {
    fleet(sql, []).await?;
    let db = grype_db(sql).await?;
    checked(sql, &db, &[(1, A, false), (2, B, false)]).await?;
    for n in [1, 2] {
        place(sql, n, &format!("app-{n}"), &[]).await?;
        package(sql, n, "lib").await?;
    }
    Ok(())
}

async fn write(sql: &mut PgConnection, statement: &'static str) -> TestResult {
    query(statement).execute(sql).await?;
    Ok(())
}

async fn cves(store: &Store) -> TestResult<Vec<String>> {
    let all = vertices(store).await?;
    Ok(all.into_iter().filter(|v| v.starts_with("Cve")).collect())
}

#[sqlx::test(migrations = false)]
async fn software_and_its_findings_are_in_the_graph(superuser: PgPool) -> TestResult {
    let (store, _server, _) = served(&superuser, "graph_software").await?;
    let mut sql = store.sql().await?;
    two_with_lib(&mut sql).await?;
    package(&mut sql, 1, "other").await?;
    let found = Finding::new("CVE-1", "high");
    aliased(&mut sql, 1, &found, &["GHSA-1"]).await?;
    followed(&mut sql).await?;

    // Both contain the one `lib`; only app-1 has the finding on it.
    let shared = [
        r#"CVE-1 -AFFECTS-> npm/lib@1.0.0"#,
        r#"app-1 -CONTAINS-> npm/lib@1.0.0 {"vulnerabilities":["CVE-1"]}"#,
        r#"app-1 -CONTAINS-> npm/other@1.0.0 {"vulnerabilities":[]}"#,
        r#"app-2 -CONTAINS-> npm/lib@1.0.0 {"vulnerabilities":[]}"#,
    ];
    assert_eq!(edges(&store).await?, shared);
    let mut expected = vec![
        format!(
            "Cve {}",
            json!({"id": "CVE-1", "aliases": ["CVE-1", "GHSA-1"]})
        ),
        format!(
            "Package {}",
            json!({"name": "lib", "version": "1.0.0", "type": "npm"})
        ),
        format!(
            "Package {}",
            json!({"name": "other", "version": "1.0.0", "type": "npm"})
        ),
    ];
    for n in [1, 2] {
        let artifact = json!({"id": id(n), "digest": digest(n), "repository": format!("app-{n}"), "type": "image"});
        expected.push(format!("Artifact {artifact}"));
    }
    expected.sort();
    assert_eq!(vertices(&store).await?, expected);

    // The second artifact gives the same key ID other aliases: their union, until its finding goes.
    aliased(&mut sql, 2, &found, &["OSV-1"]).await?;
    followed(&mut sql).await?;
    let cve = |aliases: &[&str]| format!("Cve {}", json!({"id": "CVE-1", "aliases": aliases}));
    assert_eq!(cves(&store).await?, [cve(&["CVE-1", "GHSA-1", "OSV-1"])]);
    resolve(&mut sql, 2, "CVE-1").await?;
    followed(&mut sql).await?;
    assert_eq!(cves(&store).await?, [cve(&["CVE-1", "GHSA-1"])]);
    assert_eq!(edges(&store).await?, shared);

    // The last finding of the CVE goes: its vertex too, the package stays.
    resolve(&mut sql, 1, "CVE-1").await?;
    followed(&mut sql).await?;
    assert_eq!(cves(&store).await?, Vec::<String>::new());
    let packages = ["npm/lib@1.0.0", "npm/other@1.0.0"];
    assert_eq!(named(&store, "Package").await?, packages);

    // A package that no SBOM row names comes from its finding.
    let unlisted = Finding {
        name: "unlisted",
        ..Finding::new("CVE-2", "low")
    };
    finding(&mut sql, 2, &unlisted).await?;
    followed(&mut sql).await?;
    let all = edges(&store).await?;
    for edge in [
        r#"CVE-2 -AFFECTS-> npm/unlisted@1.0.0"#,
        r#"app-2 -CONTAINS-> npm/unlisted@1.0.0 {"vulnerabilities":["CVE-2"]}"#,
    ] {
        assert!(all.iter().any(|line| line == edge), "{edge} in {all:?}");
    }
    Ok(())
}

#[sqlx::test(migrations = false)]
async fn software_out_of_scope_leaves_the_graph(superuser: PgPool) -> TestResult {
    let (store, _server, _) = served(&superuser, "graph_scope").await?;
    let mut sql = store.sql().await?;
    two_with_lib(&mut sql).await?;
    package(&mut sql, 1, "only-1").await?;
    package(&mut sql, 2, "only-2").await?;
    finding(&mut sql, 1, &Finding::new("CVE-1", "high")).await?;
    finding(&mut sql, 2, &Finding::new("CVE-2", "high")).await?;
    followed(&mut sql).await?;
    assert_eq!(named(&store, "Cve").await?, ["CVE-1", "CVE-2"]);

    let gone = "UPDATE inventory.artifacts SET removed_at = now() WHERE repository = 'app-1'";
    write(&mut sql, gone).await?;
    followed(&mut sql).await?;
    let second = [
        r#"CVE-2 -AFFECTS-> npm/lib@1.0.0"#,
        r#"app-2 -CONTAINS-> npm/lib@1.0.0 {"vulnerabilities":["CVE-2"]}"#,
        r#"app-2 -CONTAINS-> npm/only-2@1.0.0 {"vulnerabilities":[]}"#,
    ];
    assert_eq!(edges(&store).await?, second);
    assert_eq!(vertices(&store).await?.len(), 4, "app-2, 2 packages, CVE-2");

    // It comes back; then the connection of the other one is deleted.
    write(&mut sql, "UPDATE inventory.artifacts SET removed_at = NULL").await?;
    followed(&mut sql).await?;
    assert_eq!(named(&store, "Artifact").await?, ["app-1", "app-2"]);
    query("DELETE FROM inventory.connections WHERE id = $1::uuid")
        .bind(B)
        .execute(&mut sql)
        .await?;
    followed(&mut sql).await?;
    assert_eq!(named(&store, "Artifact").await?, ["app-1"]);
    assert_eq!(named(&store, "Cve").await?, ["CVE-1"]);
    let packages = ["npm/lib@1.0.0", "npm/only-1@1.0.0"];
    assert_eq!(named(&store, "Package").await?, packages);
    Ok(())
}

/// DW-25: the application login reads and writes the graph, and only a migration adds a label.
#[sqlx::test(migrations = false)]
async fn the_application_login_queries_the_graph_and_creates_no_label(
    superuser: PgPool,
) -> TestResult {
    let (store, _server, _) = served(&superuser, "graph_login").await?;
    let mut sql = store.sql().await?;
    two_with_lib(&mut sql).await?;
    let found = Finding::new("CVE-1", "high");
    aliased(&mut sql, 1, &found, &["GHSA-1"]).await?;
    // A name is data in every step: quotes, a backslash, a line break and other alphabets.
    let odd = "@o'dd/\"na\\me\"\n$cypher$ é 漢";
    package(&mut sql, 1, odd).await?;
    // Text of any length, as an SBOM can hold it, and too random to compress into a btree row.
    query(
        "INSERT INTO inventory.sbom_packages (artifact_id, name, version, package_type) SELECT $1::uuid, \
         'long', string_agg(md5(i::text), ''), 'npm' FROM generate_series(1, 500) i",
    )
    .bind(id(1))
    .execute(&mut sql)
    .await?;
    followed(&mut sql).await?;

    let mut app = store.database.application().await?;
    // By an alias, and only the software that has the finding.
    let path = "MATCH (c:Cve {aliases: ['GHSA-1']})-[:AFFECTS]->(p:Package)<-[r:CONTAINS]-(a:Artifact) \
                WHERE c.id IN r.vulnerabilities RETURN [a.repository, p.name]";
    assert_eq!(cypher(&mut app, path).await?, [json!(["app-1", "lib"])]);
    let names = "MATCH (p:Package) WHERE p.name <> 'lib' RETURN p.name";
    let mut others = cypher(&mut app, names).await?;
    others.sort_by_key(ToString::to_string);
    assert_eq!(others, [json!(odd), json!("long")]);
    let check = store.settings.graph(&["check"])?;
    assert_eq!(check.code, Some(0), "{}", check.output);

    for statement in [
        "SELECT ag_catalog.create_vlabel('supply_chain', 'Other')",
        "SELECT * FROM ag_catalog.cypher('supply_chain', $$ CREATE (:Other) $$) AS (a ag_catalog.agtype)",
        "INSERT INTO graph.changes (artifact_id) SELECT id FROM inventory.artifacts",
    ] {
        let refused = sqlstate(&mut app, statement).await?;
        assert_eq!(refused.as_deref(), Some("42501"), "{statement}");
    }
    Ok(())
}

#[sqlx::test(migrations = false)]
async fn a_change_waits_only_when_it_commits_and_the_graph_shows_it(
    superuser: PgPool,
) -> TestResult {
    let store = Store::create(&superuser, "graph_outbox").await?;
    let mut sql = store.sql().await?;
    two_with_lib(&mut sql).await?;
    finding(&mut sql, 1, &Finding::new("CVE-1", "high")).await?;
    let waiting = "SELECT count(*) FROM graph.changes";
    let count = async |sql: &mut PgConnection| -> TestResult<i64> {
        Ok(query_scalar(waiting).fetch_one(sql).await?)
    };
    write(&mut sql, "DELETE FROM graph.changes").await?;

    // The graph shows none of these.
    for statement in [
        "UPDATE inventory.artifacts SET tags = '{latest}'",
        "UPDATE scan.findings SET severity = 'low', description = 'new'",
        "UPDATE inventory.sbom_packages SET purl = 'pkg:npm/lib'",
        "DELETE FROM scan.findings WHERE vulnerability_id = 'none'",
    ] {
        write(&mut sql, statement).await?;
        assert_eq!(count(&mut sql).await?, 0, "{statement}");
    }
    let resolved = "DELETE FROM scan.findings";
    let mut undone = sql.begin().await?;
    query(resolved).execute(&mut *undone).await?;
    let inside: i64 = query_scalar(waiting).fetch_one(&mut *undone).await?;
    assert_eq!(inside, 1);
    undone.rollback().await?;
    assert_eq!(count(&mut sql).await?, 0, "the change was rolled back");

    // The application login, which has no right to insert into the outbox itself.
    let mut app = store.database.application().await?;
    write(&mut app, resolved).await?;
    assert_eq!(count(&mut sql).await?, 1);
    Ok(())
}

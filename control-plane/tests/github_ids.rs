//! Story 6.8 (`test-db` step, served binary with a fake Grype): the CVE of each GitHub record is read one time
//! for each Grype DB, so that a CVE and its GitHub ID give one answer; a failed read keeps the last join.

use std::time::Duration;

use serde_json::json;
use sqlx::PgPool;

use crate::blackbox::{
    TestResult, becomes_true,
    blast_radius::{log4j, same_for_all, served, served_with, software},
    database::Store,
    decisions::LOG4J,
    deployment::{A, fleet},
    findings::{checked, finding, place},
    github_ids::{FakeCgroup, failure_with, read_of, warnings},
    graph::{followed, until},
    logged_line,
    reeval::{self, V2, V3, run_becomes, version},
    scan::{DB_VERSION, FakeGrype},
    vendor_vex::GHSA as LOG4J_GHSA,
};

const CVE: &str = "CVE-2026-14793";
const GHSA: &str = "GHSA-9p7c-v5x3-rfx8";
/// One record that names two CVEs.
const SEVERAL: (&str, &[&str]) = ("GHSA-aaaa-bbbb-cccc", &["CVE-2026-20001", "CVE-2026-20002"]);
/// A record of the join whose packages the DB does not have.
const BARE: (&str, &[&str]) = ("GHSA-dddd-eeee-ffff", &["CVE-2026-30001"]);

#[sqlx::test(migrations = false)]
async fn a_cve_and_its_github_id_give_the_same_answer(superuser: PgPool) -> TestResult {
    let grype = FakeGrype::new()?;
    grype.github(&[(GHSA, &[CVE]), SEVERAL, BARE, (LOG4J_GHSA, &[LOG4J])])?;
    grype.knows(GHSA, &[CVE], "A parser reads too far. More.")?;
    let (store, server, auditor) = served(&superuser, "github_same", &grype).await?;
    let mut sql = store.sql().await?;
    read_of(&mut sql, DB_VERSION).await?;
    fleet(&mut sql, []).await?;
    checked(&mut sql, DB_VERSION, &[(1, A, false)]).await?;
    place(&mut sql, 1, "app-1", &[]).await?;
    finding(&mut sql, 1, &log4j(LOG4J, "critical", "2.14.1")).await?;
    followed(&mut sql).await?;

    // Only the GitHub record has packages: a zero of what was checked, with its metadata.
    let by_cve = server.answered(&auditor, CVE)?;
    assert_eq!(by_cve["query"]["ids"], json!([CVE, GHSA]));
    assert_eq!(by_cve["counts"]["software"], 0);
    assert_eq!(by_cve["provenance"]["coverage"]["scanned"], 1);
    let known = &by_cve["vulnerability"];
    assert_eq!(known["id"], CVE);
    assert_eq!(known["aliases"], json!([CVE, GHSA]));
    assert_eq!(known["sentence"]["text"], "A parser reads too far.");
    assert_eq!(known["details"]["cvss"][0]["base_score"], 9.8, "{known}");
    for asked in [GHSA, "ghsa-9P7C-v5x3-rfx8", "cve-2026-14793"] {
        let answer = server.answered(&auditor, asked)?;
        assert_eq!(answer["query"]["ids"], by_cve["query"]["ids"], "{asked}");
        let (answer, expected) = (same_for_all(answer), same_for_all(by_cve.clone()));
        assert_eq!(answer, expected, "{asked}");
    }

    // The finding names only its CVE, and its GitHub ID gives it without a search.
    let searched = grype.searched().len();
    let by_ghsa = server.answered(&auditor, LOG4J_GHSA)?;
    assert_eq!(
        software(&by_ghsa),
        ["app-1: log4j-core@2.14.1 [CVE-2021-44228 untriaged]"]
    );
    assert_eq!(grype.searched().len(), searched);

    // Neither a record with two CVEs nor an ID without packages makes a zero.
    for asked in [SEVERAL.1[0], SEVERAL.1[1], SEVERAL.0, BARE.0, BARE.1[0]] {
        let refused = server.end_of(&auditor, asked)?;
        assert_eq!(refused.status, 422, "{asked}: {}", refused.body);
        assert_eq!(refused.error()?.0, "no_vulnerability_record", "{asked}");
    }
    let searches = grype.searched();
    let last = |back: usize| searches[searches.len() - back].clone();
    assert!(
        last(5).ends_with("--vuln CVE-2026-20001"),
        "it stands alone: {}",
        last(5)
    );
    assert!(
        last(1).ends_with("--vuln CVE-2026-30001 --vuln GHSA-dddd-eeee-ffff"),
        "{}",
        last(1)
    );
    assert_eq!(grype.github_reads(), 1, "no read for a question");
    Ok(())
}

#[sqlx::test(migrations = false)]
async fn a_new_db_is_read_beside_its_scans_and_the_last_join_stays_until_then(
    superuser: PgPool,
) -> TestResult {
    let mut store = Store::create(&superuser, "github_new").await?;
    let grype = FakeGrype::new()?;
    grype.github(&[(GHSA, &[CVE])])?;
    grype.knows(GHSA, &[CVE], "Known.")?;
    // Outside the server's own folder, so that a restart finds the DB.
    let feeds = grype.folder.join("feeds").display().to_string();
    let env = &mut store.settings.serve_env;
    env.push(("SUPPLY_CHAIN_FEEDS_DIR", Some(feeds)));
    let fleet = reeval::fleet(&mut store, &grype, [false, true, false]).await?;
    let auditor = store.session_for("auditor").await?;
    let mut sql = store.sql().await?;
    read_of(&mut sql, DB_VERSION).await?;

    // The read of the next DB hangs: its scans end, and the old join applies.
    grype.searches("slow-github", true)?;
    grype.github(&[SEVERAL])?;
    let (second, third) = (version(V2), version(V3));
    grype.listing.publish(V2.0, V2.1);
    let evaluated = run_becomes(&mut sql, &second, "evaluated").await?;
    assert!(evaluated, "{}", fleet.server.log());
    assert_eq!(grype.github_reads(), 2);
    read_of(&mut sql, DB_VERSION).await?;
    let answer = fleet.server.answered(&auditor, CVE)?;
    assert_eq!(answer["query"]["ids"], json!([CVE, GHSA]));

    // One more DB while it runs: that read ends first, then the newest DB has its own.
    grype.listing.publish(V3.0, V3.1);
    let evaluated = run_becomes(&mut sql, &third, "evaluated").await?;
    assert!(evaluated, "{}", fleet.server.log());
    assert_eq!(grype.github_reads(), 2, "one read at a time");
    grype.searches("slow-github", false)?;
    read_of(&mut sql, &third).await?;
    assert_eq!(grype.github_reads(), 3);
    let read = "GitHub records of the Grype DB read";
    assert!(logged_line(&fleet.server, &[read, &second])?);
    // The DB does not join these IDs any more.
    let refused = fleet.server.end_of(&auditor, CVE)?;
    assert_eq!(refused.status, 422, "{}", refused.body);

    // A restart with the same DB reads nothing.
    drop(fleet.server);
    let server = store.settings.serve()?;
    assert!(logged_line(&server, &["Grype DB is current", &third])?);
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(grype.github_reads(), 3);
    Ok(())
}

#[sqlx::test(migrations = false)]
async fn a_failed_read_keeps_the_join_and_warns_until_one_succeeds(
    superuser: PgPool,
) -> TestResult {
    let grype = FakeGrype::new()?;
    grype.github(&[(GHSA, &[CVE])])?;
    grype.knows(GHSA, &[CVE], "Known.")?;
    let feeds = grype.folder.join("feeds").display().to_string();
    let more = [
        ("SUPPLY_CHAIN_FEEDS_DIR", Some(feeds)),
        ("SUPPLY_CHAIN_FEEDS_UPDATE_INTERVAL", Some("1s".to_owned())),
    ];
    let (store, server, auditor) = served_with(&superuser, "github_fail", &grype, more).await?;
    let mut sql = store.sql().await?;
    read_of(&mut sql, DB_VERSION).await?;
    assert_eq!(warnings(&server, &auditor)?, Vec::<String>::new());

    grype.searches("fail-github", true)?;
    grype.listing.publish(V2.0, V2.1);
    let since = failure_with(&mut sql, "unable to read the records").await?;
    let warned = warnings(&server, &auditor)?;
    assert_eq!(warned.len(), 1, "{warned:?}");
    assert!(
        warned[0].contains("exited with status 1: ERROR unable to read the records"),
        "{warned:?}"
    );
    let answer = server.answered(&auditor, CVE)?;
    assert_eq!(answer["query"]["ids"], json!([CVE, GHSA]));

    // A DB without a GitHub record does not clear the join either; the first failure stays the time.
    drop(server);
    grype.searches("fail-github", false)?;
    grype.github_output("[]")?;
    let server = store.settings.serve()?;
    assert_eq!(failure_with(&mut sql, "no GitHub record").await?, since);
    let answer = server.answered(&auditor, CVE)?;
    assert_eq!(answer["query"]["ids"], json!([CVE, GHSA]));

    // The next try is after a minute, without a restart.
    grype.github(&[(GHSA, &[CVE])])?;
    read_of(&mut sql, &version(V2)).await?;
    assert_eq!(warnings(&server, &auditor)?, Vec::<String>::new());
    assert_eq!(grype.github_reads(), 4);

    // A failure that came after the read of the present DB, as a short outage gives, does not stay.
    sqlx::query("UPDATE feeds.github_ids_read SET failed_at = now(), failure = 'outage'")
        .execute(&mut sql)
        .await?;
    until(
        &mut sql,
        "SELECT failed_at IS NULL FROM feeds.github_ids_read",
    )
    .await?;
    assert_eq!(grype.github_reads(), 4);
    Ok(())
}

#[sqlx::test(migrations = false)]
async fn a_read_waits_for_free_memory_and_gives_it_back(superuser: PgPool) -> TestResult {
    let grype = FakeGrype::new()?;
    let cgroup = FakeCgroup::with_free(2559)?;
    let feeds = grype.folder.join("feeds").display().to_string();
    let more = [("SUPPLY_CHAIN_FEEDS_DIR", Some(feeds)), cgroup.env()];
    let (store, server, auditor) = served_with(&superuser, "github_low", &grype, more).await?;
    let mut sql = store.sql().await?;
    let since = failure_with(&mut sql, "only 2559 MiB").await?;
    assert_eq!(grype.github_reads(), 0, "no read starts");
    let warned = warnings(&server, &auditor)?;
    assert!(warned[0].contains("less than the 2560 MiB"), "{warned:?}");

    // A read that runs stops itself, and its folder goes.
    drop(server);
    cgroup.free(2560)?;
    grype.searches("slow-github", true)?;
    let server = store.settings.serve()?;
    let started = becomes_true(Duration::from_secs(30), || Ok(grype.github_reads() == 1))?;
    assert!(started, "{}", server.log());
    cgroup.free(511)?;
    assert_eq!(failure_with(&mut sql, "only 511 MiB").await?, since);
    let left: Vec<_> = (std::fs::read_dir(&server.temp)?.flatten())
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .filter(|name| name.starts_with("supply-chain-grype-github-"))
        .collect();
    assert_eq!(left, Vec::<String>::new());

    drop(server);
    cgroup.free(4096)?;
    grype.searches("slow-github", false)?;
    let server = store.settings.serve()?;
    read_of(&mut sql, DB_VERSION).await?;
    assert_eq!(warnings(&server, &auditor)?, Vec::<String>::new());
    Ok(())
}

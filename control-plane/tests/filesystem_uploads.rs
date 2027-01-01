//! Story 7.2 tests (`test-db` step, served binary, the pinned Syft and Grant): an uploaded filesystem archive is
//! software of its own, and a new one with its name and version replaces it. Refusals are in `filesystem_refusals.rs`.

use crate::blackbox::{
    TestResult,
    connections::CONNECTIONS,
    database::Store,
    feed_archives::{sha256_hex, tar_gz, zip_of},
    filesystem::{build_output, left_in, tar_of, upload},
    findings::get,
    license::{evaluations_become, result_becomes},
    sbom::{open_sbom_jobs, syft_binary},
    scan::{FakeGrype, completed_becomes, scan_becomes},
};
use serde_json::{Value, json};
use sqlx::{PgPool, query_as, query_scalar};

#[sqlx::test(migrations = false)]
async fn an_uploaded_archive_is_software_like_any_other(superuser: PgPool) -> TestResult {
    let mut store = Store::create(&superuser, "uploads").await?;
    let grype = FakeGrype::new()?;
    store.settings.serve_env.extend(grype.env());
    let syft = syft_binary()?.display().to_string();
    let syft = ("SUPPLY_CHAIN_TEST_SYFT", Some(syft));
    store.settings.serve_env.push(syft);
    let server = store.settings.serve()?;
    let analyst = store.session_for("analyst").await?;
    let auditor = store.session_for("auditor").await?;
    let posture = get(&server, "/api/v1/posture", &auditor)?;
    assert_eq!(posture["provenance"]["coverage"]["in_scope"], 0);

    let archive = tar_gz(&build_output("1.2.5-r0"))?;
    let named = "name=team/web-build&version=1.4";
    let answer = upload(&server, &analyst, named, &archive)?;
    assert_eq!(answer.status, 201, "{}\n{}", answer.body, server.log());
    let answer = answer.json()?;
    let digest = format!("sha256:{}", sha256_hex(&archive));
    let id = answer["artifact_id"].as_str().ok_or("no ID")?.to_owned();
    assert_eq!(
        answer,
        json!({ "artifact_id": id, "name": "team/web-build", "version": "1.4", "digest": digest,
            "package_count": 3 })
    );
    assert_eq!(left_in(&server)?, Vec::<String>::new());
    let mut sql = store.sql().await?;
    assert!(
        scan_becomes(&mut sql, &id, "done").await?
            && result_becomes(&mut sql, &id, "sbom", "done").await?,
        "{}",
        server.log()
    );
    let hashes: Vec<String> = store
        .object_store
        .objects()
        .iter()
        .map(|(_, bytes)| format!("sha256:{}", sha256_hex(bytes)))
        .collect();
    assert!(!hashes.contains(&digest), "the archive is not kept");

    let list = get(&server, "/api/v1/artifacts", &auditor)?;
    let listed = &list["items"][0];
    assert_eq!(
        (&listed["type"], &listed["version"], &listed["state"]),
        (&json!("filesystem"), &json!("1.4"), &json!("checked")),
        "{list}"
    );
    assert_eq!(
        (&listed["source"]["kind"], &listed["source"]["host"]),
        (&json!("uploads"), &json!("uploads"))
    );
    let path = format!("/api/v1/artifacts/{id}");
    let detail = get(&server, &path, &auditor)?;
    assert_eq!(detail["digest"], digest);
    let licenses = &detail["licenses"];
    // The SBOM counts, since it has more packages; Grant's reading of the files stays beside it.
    assert_eq!(
        (
            &licenses["state"],
            &licenses["source"],
            &licenses["unknown"]
        ),
        (&json!("checked"), &json!("sbom"), &json!(0)),
        "{detail}"
    );
    let other = &licenses["others"][0];
    assert_eq!(
        (&other["source"], &other["unknown"], &other["differing"]),
        (&json!("filesystem"), &json!(2), &json!(2)),
        "{detail}"
    );
    // Story 7.3: the upload is judged as it is stored, by the default policy.
    let judged = json!({ "version": 0, "violations": 0, "warnings": 0 });
    assert_eq!((&licenses["policy"], &other["policy"]), (&judged, &judged));
    let unknown: Vec<(String, String)> =
        query_as("SELECT source, rule FROM license.findings ORDER BY source")
            .fetch_all(&mut sql)
            .await?;
    let warned = ("filesystem".to_owned(), "unknown".to_owned());
    assert_eq!(unknown, [warned.clone(), warned]);
    let entries: Vec<(String, String, Value)> = query_as(
        "SELECT entry_type, actor, payload FROM evidence.ledger WHERE subject = 'artifact:' || $1 ORDER BY seq",
    )
    .bind(&id)
    .fetch_all(&mut sql)
    .await?;
    let (kind, actor, payload) = entries.first().ok_or("no entry")?;
    assert_eq!(kind, "filesystem.uploaded");
    assert!(actor.starts_with("user:"), "{actor}");
    assert_eq!(
        (
            &payload["name"],
            &payload["version"],
            &payload["digest"],
            &payload["size"]
        ),
        (
            &json!("team/web-build"),
            &json!("1.4"),
            &json!(digest),
            &json!(archive.len())
        )
    );

    // Its built-in connection is none that a person sees or changes.
    let admin = store.session_for("admin").await?;
    let connections = get(&server, CONNECTIONS, &admin)?;
    assert_eq!(connections["items"], json!([]));
    assert_eq!(connections["page"]["total"], 0);
    let uploads = listed["source"]["connection_id"]
        .as_str()
        .unwrap_or_default();
    let own = format!("{CONNECTIONS}/{uploads}");
    assert_eq!(server.with_session("DELETE", &own, &admin)?.status, 404);
    let retry = format!("{own}/retries");
    assert_eq!(server.with_session("POST", &retry, &analyst)?.status, 404);

    // Check again needs no archive: the stored SBOM is checked again.
    let checks = format!("{path}/checks");
    assert_eq!(server.with_session("POST", &checks, &analyst)?.status, 202);
    assert_eq!(open_sbom_jobs(&mut sql).await?, Vec::<String>::new());
    assert!(
        completed_becomes(&mut sql, 2).await?
            && evaluations_become(&mut sql, &id, "sbom", 2).await?,
        "{}",
        server.log()
    );

    // The same bytes and name are the same software; new bytes replace it.
    let again = upload(&server, &analyst, named, &archive)?;
    assert_eq!(
        (again.status, &again.json()?["artifact_id"]),
        (201, &json!(id))
    );
    assert!(
        evaluations_become(&mut sql, &id, "filesystem", 2).await?
            && evaluations_become(&mut sql, &id, "sbom", 3).await?,
        "the same archive is evaluated again: {}",
        server.log()
    );
    let newer = upload(
        &server,
        &analyst,
        named,
        &zip_of(&build_output("1.2.6-r0"))?,
    )?;
    assert_eq!(newer.status, 201, "{}", newer.body);
    let newer = newer.json()?["artifact_id"].clone();
    assert_ne!(newer, json!(id));
    let list = get(&server, "/api/v1/artifacts", &auditor)?;
    assert_eq!(list["page"]["total"], 1, "{list}");
    assert_eq!(list["items"][0]["id"], newer);
    let removed: Vec<(String, bool)> = query_as(
        "SELECT subject, actor LIKE 'user:%' FROM evidence.ledger WHERE entry_type = 'artifact.removed'",
    )
    .fetch_all(&mut sql)
    .await?;
    assert_eq!(removed, [(format!("artifact:{id}"), true)]);
    // Other bytes with another version, or none, are other software.
    let plain = tar_of(&build_output("1.2.7-r0"))?;
    let other = upload(&server, &analyst, "name=team/web-build", &plain)?;
    assert_eq!(other.status, 201, "{}", other.body);
    let other = other.json()?["artifact_id"].clone();
    let total = |server| -> TestResult<Value> {
        Ok(get(server, "/api/v1/artifacts", &auditor)?["page"]["total"].clone())
    };
    assert_eq!(total(&server)?, 2);
    // The same bytes with another version stay one piece of software, which has that version then.
    let moved = upload(&server, &analyst, "name=team/web-build&version=2.0", &plain)?;
    assert_eq!(moved.status, 201, "{}", moved.body);
    assert_eq!(moved.json()?["artifact_id"], other);
    assert_eq!(total(&server)?, 2);
    let other = other.as_str().ok_or("no ID")?;
    let detail = get(&server, &format!("/api/v1/artifacts/{other}"), &auditor)?;
    assert_eq!(detail["version"], "2.0");
    let versions: Vec<Option<String>> = query_scalar(
        "SELECT payload->>'version' FROM evidence.ledger \
         WHERE entry_type = 'filesystem.uploaded' AND subject = 'artifact:' || $1 ORDER BY seq",
    )
    .bind(other)
    .fetch_all(&mut sql)
    .await?;
    assert_eq!(versions, [None, Some("2.0".to_owned())]);
    Ok(())
}

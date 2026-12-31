//! Story 7.2 tests (`test-db` step, served binary, the pinned Syft and Grant on a stub registry with Basic
//! auth): the source of the licences of the fleet and of one connection, and an image that Grant reads itself.
//! Differences and failures are in `license_source_changes.rs`.

use crate::blackbox::{
    TestResult, assert_log_holds_none,
    connections::{CONNECTIONS, basic, body},
    database::Store,
    evidence_search::evidence_holding,
    findings::get,
    license::{LICENSE_SOURCE, result_becomes},
    registry_image::Image,
    registry_stub::{Auth, RegistryStub},
    sbom::{only_artifact, sbom_becomes, syft_binary},
    scan::FakeGrype,
    secret,
};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::{Value, json};
use sqlx::{PgPool, query_as, query_scalar};

#[sqlx::test(migrations = false)]
async fn an_admin_chooses_the_image_for_the_fleet_or_one_connection(
    superuser: PgPool,
) -> TestResult {
    let mut store = Store::create(&superuser, "licencesource").await?;
    let grype = FakeGrype::new()?;
    store.settings.serve_env.extend(grype.env());
    let syft = syft_binary()?.display().to_string();
    let syft = ("SUPPLY_CHAIN_TEST_SYFT", Some(syft));
    store.settings.serve_env.push(syft);
    let server = store.settings.serve()?;
    let password = secret();
    let registry = RegistryStub::start(Auth::Basic, "reader", &password)?;
    // An index: Syft and Grant must both read its amd64 child.
    let (arm, amd) = (Image::alpine("arm"), Image::alpine("amd"));
    for child in [&arm, &amd] {
        registry.image("team/app", "child", child);
        registry.untag("team/app", "child");
    }
    let index = Image::index(&[("arm64", &arm), ("amd64", &amd)]);
    registry.image("team/app", "1", &index);
    let admin = store.session_for("admin").await?;
    let auditor = store.session_for("auditor").await?;
    let mut saved = body(
        &registry.url(),
        "basic",
        "catalog",
        &[],
        basic("reader", &password),
    );
    let connection = server.create_connection(&admin, &saved)?;
    server.wait_for_status(&admin, &connection, "ok")?;
    let mut sql = store.sql().await?;
    let artifact = only_artifact(&mut sql).await?;
    assert!(
        sbom_becomes(&mut sql, &artifact, "done").await?
            && result_becomes(&mut sql, &artifact, "sbom", "done").await?,
        "{}",
        server.log()
    );

    // PROC2: the stored SBOM is the default, and nothing but its result shows.
    let setting = get(&server, LICENSE_SOURCE, &auditor)?;
    assert_eq!(setting, json!({ "version": 0, "source": "sbom" }));
    let path = format!("/api/v1/artifacts/{artifact}");
    let licenses = get(&server, &path, &auditor)?["licenses"].clone();
    assert_eq!(
        (&licenses["state"], &licenses["source"]),
        (&json!("checked"), &json!("sbom"))
    );
    assert_eq!(licenses.get("others"), None);
    let packages = get(&server, &format!("{path}/packages"), &auditor)?;
    assert_eq!(packages["items"][0].get("license_results"), None);

    let put = |session: &str, version: i64, source: &str| {
        let input = json!({ "version": version, "source": source });
        server.json_call(session, "PUT", LICENSE_SOURCE, &input)
    };
    let analyst = store.session_for("analyst").await?;
    assert_eq!(put(&analyst, 0, "image")?.status, 403);
    assert_eq!(put(&admin, 0, "filesystem")?.status, 400);
    let same = put(&admin, 0, "sbom")?;
    assert_eq!(
        (same.status, same.json()?["version"].as_i64()),
        (200, Some(0))
    );
    let before = registry.requests().len();
    let changed = put(&admin, 0, "image")?;
    assert_eq!(changed.status, 200, "{}", changed.body);
    let changed = changed.json()?;
    assert_eq!(
        (&changed["version"], &changed["source"]),
        (&json!(1), &json!("image"))
    );
    assert!(changed["changed_at"].is_string() && changed["changed_by"].is_string());
    assert!(
        result_becomes(&mut sql, &artifact, "image", "done").await?,
        "{}",
        server.log()
    );
    let read = registry.requests().split_off(before).join("\n");
    assert!(read.contains(&amd.digest), "Grant reads the image: {read}");
    assert!(!read.contains(&arm.digest), "and only Syft's child: {read}");

    // AC 3: the image counts, and the result of the SBOM stays beside it.
    let detail = get(&server, &path, &auditor)?;
    let licenses = &detail["licenses"];
    assert_eq!(
        (
            &licenses["state"],
            &licenses["source"],
            &licenses["unknown"]
        ),
        (&json!("checked"), &json!("image"), &json!(0)),
        "{detail}"
    );
    let other = &licenses["others"][0];
    assert_eq!(
        (&other["source"], &other["differing"], &other["unknown"]),
        (&json!("sbom"), &json!(0), &json!(0)),
        "{detail}"
    );
    let packages = get(&server, &format!("{path}/packages"), &auditor)?;
    let mit = json!([{ "value": "MIT", "spdx": true }]);
    assert_eq!(packages["items"][0]["licenses"], mit);
    assert_eq!(
        packages["items"][0]["license_results"],
        json!([
            { "source": "image", "listed": true, "licenses": mit },
            { "source": "sbom", "listed": true, "licenses": mit }
        ])
    );

    // An older version writes nothing; each change and each reading is one ledger entry.
    let stale = put(&admin, 0, "sbom")?;
    assert_eq!(
        (stale.status, stale.error()?.0),
        (409, "license_source_changed".to_owned())
    );
    assert_eq!(get(&server, LICENSE_SOURCE, &auditor)?["version"], 1);
    let entries: Vec<(String, Value)> = query_as(
        "SELECT entry_type, payload FROM evidence.ledger \
         WHERE entry_type IN ('license.source.changed', 'license.evaluated') ORDER BY seq",
    )
    .fetch_all(&mut sql)
    .await?;
    let shown: Vec<(&str, &Value)> = entries
        .iter()
        .map(|(kind, payload)| (kind.as_str(), &payload["source"]))
        .collect();
    assert_eq!(
        shown,
        [
            ("license.evaluated", &json!("sbom")),
            ("license.source.changed", &json!("image")),
            ("license.evaluated", &json!("image")),
        ]
    );

    // The connection's own choice stands above the fleet's; its result is there, so it counts at once.
    saved["license_source"] = json!("sbom");
    let edit = format!("{CONNECTIONS}/{connection}");
    let response = server.json_call(&admin, "PUT", &edit, &saved)?;
    assert_eq!(response.status, 200, "{}", response.body);
    assert_eq!(response.json()?["license_source"], "sbom");
    let licenses = get(&server, &path, &auditor)?["licenses"].clone();
    assert_eq!(
        (&licenses["source"], &licenses["others"][0]["source"]),
        (&json!("sbom"), &json!("image"))
    );
    let recorded: Vec<Option<String>> = query_scalar(
        "SELECT payload->>'license_source' FROM evidence.ledger \
         WHERE entry_type LIKE 'connection.%' ORDER BY seq",
    )
    .fetch_all(&mut sql)
    .await?;
    assert_eq!(recorded, [None, Some("sbom".to_owned())]);
    let feed = json!({ "kind": "npm", "url": registry.url(), "auth_type": "anonymous",
        "discovery_mode": "repository_list", "repositories": ["left-pad"], "license_source": "image" });
    let refused = server.json_call(&admin, "POST", CONNECTIONS, &feed)?;
    assert_eq!(refused.status, 400, "{}", refused.body);
    assert!(refused.body.contains("only a registry"), "{}", refused.body);

    // Grant got the credentials, and nothing kept them.
    let header = STANDARD.encode(format!("reader:{password}"));
    for credential in [&password, &header] {
        let holding = evidence_holding(&mut sql, credential).await?;
        assert_eq!(holding, Vec::<String>::new());
        let stored = store.object_store.objects();
        let kept = stored.iter().filter(|(_, bytes)| {
            bytes
                .windows(credential.len())
                .any(|part| part == credential.as_bytes())
        });
        assert_eq!(kept.count(), 0, "a credential is in the object store");
    }
    assert_log_holds_none(&server, &[&password, &header], "the registry credentials");
    let left: Vec<String> = std::fs::read_dir(&server.temp)?
        .flatten()
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .filter(|name| name.starts_with("supply-chain-grant-"))
        .collect();
    assert!(left.is_empty(), "the run folder is removed: {left:?}");
    Ok(())
}

#[sqlx::test(migrations = false)]
async fn the_choice_of_one_connection_reads_only_its_images(superuser: PgPool) -> TestResult {
    let mut store = Store::create(&superuser, "licenceconnection").await?;
    let grype = FakeGrype::new()?;
    store.settings.serve_env.extend(grype.env());
    let syft = syft_binary()?.display().to_string();
    let syft = ("SUPPLY_CHAIN_TEST_SYFT", Some(syft));
    store.settings.serve_env.push(syft);
    let server = store.settings.serve()?;
    let admin = store.session_for("admin").await?;
    let mut sql = store.sql().await?;
    let mut connected = Vec::new();
    for name in ["team/chosen", "team/other"] {
        let registry = RegistryStub::start(Auth::Anonymous, "", "")?;
        registry.image(name, "1", &Image::alpine(name));
        let saved = body(&registry.url(), "anonymous", "catalog", &[], Value::Null);
        let connection = server.create_connection(&admin, &saved)?;
        server.wait_for_status(&admin, &connection, "ok")?;
        let artifact: String =
            query_scalar("SELECT id::text FROM inventory.artifacts WHERE repository = $1")
                .bind(name)
                .fetch_one(&mut sql)
                .await?;
        assert!(
            result_becomes(&mut sql, &artifact, "sbom", "done").await?,
            "{}",
            server.log()
        );
        connected.push((registry, saved, connection, artifact));
    }
    let [(_, chosen, connection, image), (other, ..)] = connected.as_slice() else {
        return Err("two connections".into());
    };
    let before = other.requests().len();
    let mut chosen = chosen.clone();
    chosen["license_source"] = json!("image");
    let edit = format!("{CONNECTIONS}/{connection}");
    let response = server.json_call(&admin, "PUT", &edit, &chosen)?;
    assert_eq!(response.status, 200, "{}", response.body);
    assert!(
        result_becomes(&mut sql, image, "image", "done").await?,
        "{}",
        server.log()
    );
    let detail = get(&server, &format!("/api/v1/artifacts/{image}"), &admin)?;
    assert_eq!(detail["licenses"]["source"], "image");
    let jobs: Vec<String> = query_scalar(
        "SELECT DISTINCT args->>'artifact_id' FROM river.river_job \
         WHERE kind = 'license.artifact' AND created_at > (SELECT max(recorded_at) FROM evidence.ledger \
         WHERE entry_type = 'license.evaluated' AND payload->>'source' = 'sbom')",
    )
    .fetch_all(&mut sql)
    .await?;
    assert_eq!(jobs, std::slice::from_ref(image));
    assert_eq!(
        other.requests().len(),
        before,
        "the other registry is left alone"
    );
    Ok(())
}

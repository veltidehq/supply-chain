//! Story 7.3 tests (`test-db` step, served binary): the default licence policy, a saved version with its ledger entry
//! and history, and each refusal. What a policy finds is in `license_policy_findings.rs`.

use crate::blackbox::{
    Server, TestResult, database::Store, findings::get, http::Response,
    license_policy::LICENSE_POLICY,
};
use serde_json::{Value, json};
use sqlx::{PgPool, query_as, query_scalar};

fn policy(version: i64, allow: &[&str], deny: &[&str], unlisted: &str, unknown: &str) -> Value {
    json!({ "version": version, "allow": allow, "deny": deny, "unlisted": unlisted, "unknown": unknown })
}

fn put(server: &Server, session: &str, body: &Value) -> TestResult<Response> {
    server.json_call(session, "PUT", LICENSE_POLICY, body)
}

#[sqlx::test(migrations = false)]
async fn each_change_is_a_version_with_its_entry_and_every_role_reads_them(
    superuser: PgPool,
) -> TestResult {
    let store = Store::create(&superuser, "licencepolicy").await?;
    let server = store.settings.serve()?;
    let (admin, auditor) = (
        store.session_for("admin").await?,
        store.session_for("auditor").await?,
    );
    let versions = format!("{LICENSE_POLICY}/versions");
    // PROC2: the default finds no violation, and it is no saved version.
    let default = policy(0, &[], &[], "ignore", "warning");
    assert_eq!(get(&server, LICENSE_POLICY, &auditor)?, default);
    assert_eq!(
        get(&server, &versions, &auditor)?,
        json!({ "items": [], "page": { "total": 0 } })
    );
    let same = put(&server, &admin, &default)?;
    assert_eq!((same.status, same.json()?), (200, default));

    // Each entry in its normal form, one time, sorted.
    let first = policy(
        0,
        &["mit", "MIT", "Apache-2.0"],
        &["gpl-3.0+", "ISC or (LicenseRef-Acme AND zlib)"],
        "ignore",
        "warning",
    );
    let saved = put(&server, &admin, &first)?;
    assert_eq!(saved.status, 200, "{}", saved.body);
    let saved = saved.json()?;
    assert_eq!(saved["version"], 1);
    assert_eq!(saved["allow"], json!(["Apache-2.0", "MIT"]));
    let denied = json!(["GPL-3.0-or-later", "ISC OR LicenseRef-Acme AND Zlib"]);
    assert_eq!(saved["deny"], denied);
    assert!(saved["changed_at"].is_string() && saved["changed_by"].is_string());
    assert_eq!(get(&server, LICENSE_POLICY, &auditor)?, saved);

    // The same policy, written in another way, writes nothing.
    let again = policy(
        1,
        &["MIT", "apache-2.0"],
        &["Zlib AND LicenseRef-Acme OR isc", "GPL-3.0-or-later"],
        "ignore",
        "warning",
    );
    let again = put(&server, &admin, &again)?;
    assert_eq!((again.status, again.json()?), (200, saved.clone()));
    let second = policy(
        1,
        &["MIT"],
        &["AGPL-3.0-only", "GPL-3.0-or-later"],
        "warning",
        "violation",
    );
    // Two admins: the one with the older version writes nothing.
    assert_eq!(put(&server, &admin, &second)?.status, 200);
    let stale = put(&server, &admin, &first)?;
    assert_eq!(
        (stale.status, stale.error()?.0),
        (409, "license_policy_changed".to_owned())
    );
    let current = get(&server, LICENSE_POLICY, &auditor)?;
    assert_eq!(
        (
            &current["version"],
            &current["unlisted"],
            &current["unknown"]
        ),
        (&json!(2), &json!("warning"), &json!("violation"))
    );

    // The history: newest first, each with its difference, and the earlier one as it was.
    let list = get(&server, &versions, &auditor)?;
    assert_eq!(list["page"], json!({ "total": 2 }));
    let second_changes = json!({ "allow_added": [], "allow_removed": ["Apache-2.0"],
        "deny_added": ["AGPL-3.0-only"], "deny_removed": ["ISC OR LicenseRef-Acme AND Zlib"],
        "unlisted_before": "ignore", "unknown_before": "warning" });
    assert_eq!(list["items"][0]["changes"], second_changes);
    let first_changes = json!({ "allow_added": ["Apache-2.0", "MIT"], "allow_removed": [],
        "deny_added": denied, "deny_removed": [] });
    let mut first_version = saved.clone();
    first_version["changes"] = first_changes.clone();
    assert_eq!(list["items"][1], first_version);
    let page = get(&server, &format!("{versions}?limit=1"), &auditor)?;
    assert_eq!(page["items"], json!([list["items"][0]]));
    let cursor = page["page"]["next_cursor"].as_str().ok_or("no cursor")?;
    let next = get(
        &server,
        &format!("{versions}?limit=1&cursor={cursor}"),
        &auditor,
    )?;
    assert_eq!(next["items"], json!([first_version]));
    assert_eq!(next["page"].get("next_cursor"), None, "the last page");
    let forged = server.with_session("GET", &format!("{versions}?cursor=AAAA"), &auditor)?;
    assert_eq!(forged.status, 400, "{}", forged.body);

    let mut sql = store.sql().await?;
    let entries: Vec<(String, Value, String)> = query_as(
        "SELECT subject, payload, actor FROM evidence.ledger \
         WHERE entry_type = 'license.policy.changed' ORDER BY seq",
    )
    .fetch_all(&mut sql)
    .await?;
    assert_eq!(entries.len(), 2, "one for each version");
    let (subject, payload, actor) = &entries[0];
    assert_eq!(subject, "license-policy");
    assert!(actor.starts_with("user:"), "{actor}");
    assert_eq!(
        *payload,
        json!({ "version": 1, "allow": saved["allow"], "deny": denied, "unlisted": "ignore",
            "unknown": "warning", "changes": first_changes, "user_name": saved["changed_by"] })
    );
    assert_eq!(entries[1].1["changes"], second_changes);
    assert_eq!(entries[1].1["unknown"], "violation");
    let trail = get(
        &server,
        "/api/v1/evidence/entries?subject_kind=license_policy",
        &auditor,
    )?;
    assert_eq!(trail["page"]["total"], 2);

    // Not even the application can change or remove a version.
    let mut app = store.database.application().await?;
    for statement in [
        "UPDATE license.policies SET changed_by = 'other'",
        "DELETE FROM license.policies",
    ] {
        let refused = sqlx::query(statement).execute(&mut app).await;
        assert!(refused.is_err(), "{statement}");
    }
    Ok(())
}

#[sqlx::test(migrations = false)]
async fn an_invalid_policy_or_another_role_stores_nothing(superuser: PgPool) -> TestResult {
    let store = Store::create(&superuser, "licencerefusal").await?;
    let server = store.settings.serve()?;
    let admin = store.session_for("admin").await?;
    let refused = |allow: &[&str], deny: &[&str]| -> TestResult<String> {
        let response = put(
            &server,
            &admin,
            &policy(0, allow, deny, "ignore", "warning"),
        )?;
        assert_eq!(
            response.status, 400,
            "{allow:?} {deny:?}: {}",
            response.body
        );
        let (code, message) = response.error()?;
        assert_eq!(code, "invalid_request");
        Ok(message)
    };
    let unknown = refused(&["MIT"], &["GPL3"])?;
    assert_eq!(
        unknown,
        "The licence policy is not valid: “GPL3” in the deny list: GPL3 is not an SPDX licence ID; \
         an own licence starts with LicenseRef-."
    );
    for (entry, reason) in [
        ("MIT OR", "a licence is missing at its end"),
        ("MIT Apache-2.0", "write AND or OR between two licences"),
        ("NOASSERTION", "NOASSERTION is not a licence"),
        (" ", "it is empty"),
    ] {
        let message = refused(&[entry], &[])?;
        let named = format!("“{entry}” in the allow list: ");
        assert!(
            message.contains(&named) && message.contains(reason),
            "{message}"
        );
    }
    let both = refused(&["MIT"], &["mit"])?;
    assert!(
        both.contains("“MIT” and “mit” are the same licence, on both lists"),
        "{both}"
    );
    let many = refused(&["a", "b", "c", "d", "e", "f", "g"], &[])?;
    assert!(many.contains("“e”") && !many.contains("“f”"), "{many}");
    assert!(many.contains("and 2 more"), "{many}");
    let own = |letters: usize| format!("LicenseRef-{}", "a".repeat(letters));
    let long = refused(&[&own(190)], &[])?;
    assert!(
        long.contains("an entry in the allow list is longer than 200 characters"),
        "{long}"
    );
    let longest = refused(&[&own(189), "GPL3"], &[])?;
    assert!(!longest.contains("longer"), "{longest}");
    refused(&vec!["MIT"; 501], &[])?;
    let word = policy(0, &[], &[], "block", "warning");
    assert_eq!(put(&server, &admin, &word)?.status, 400);

    for role in ["analyst", "auditor"] {
        let session = store.session_for(role).await?;
        let change = policy(0, &["MIT"], &[], "warning", "warning");
        assert_eq!(put(&server, &session, &change)?.status, 403, "{role}");
        for path in [
            LICENSE_POLICY.to_owned(),
            format!("{LICENSE_POLICY}/versions"),
        ] {
            get(&server, &path, &session)?;
        }
    }
    let mut sql = store.sql().await?;
    let stored: i64 = query_scalar(
        "SELECT (SELECT count(*) FROM license.policies) + (SELECT count(*) FROM evidence.ledger \
         WHERE entry_type = 'license.policy.changed')",
    )
    .fetch_one(&mut sql)
    .await?;
    assert_eq!(stored, 0);
    Ok(())
}

//! Story 7.3 helpers: a licence policy saved through the API, the findings that it gives, and waiting for its job.

use std::time::Duration;

use serde_json::json;
use sqlx::{PgConnection, query_as};

use super::{Server, TestResult};

/// How long the policy job may take.
const JUDGED_WITHIN: Duration = Duration::from_secs(120);
pub const LICENSE_POLICY: &str = "/api/v1/license-policy";

/// The findings of one result: package, kind, licence, rule, the rule's licence and the version that gave it.
pub type LicenseFinding = (String, String, String, String, Option<String>, i64);

pub async fn license_findings(
    sql: &mut PgConnection,
    artifact: &str,
    source: &str,
) -> TestResult<Vec<LicenseFinding>> {
    Ok(query_as(
        "SELECT name, kind, license, rule, rule_license, policy_version FROM license.findings \
         WHERE artifact_id = $1::uuid AND source = $2 ORDER BY name, license",
    )
    .bind(artifact)
    .bind(source)
    .fetch_all(sql)
    .await?)
}

/// Polls until `count` results are judged by `version` and no other; false after `JUDGED_WITHIN`.
pub async fn judged_by(sql: &mut PgConnection, version: i64, count: i64) -> TestResult<bool> {
    let started = std::time::Instant::now();
    while started.elapsed() < JUDGED_WITHIN {
        let versions: Vec<(Option<i64>, i64)> = query_as(
            "SELECT policy_version, count(*) FROM license.evaluations WHERE status = 'done' GROUP BY 1",
        )
        .fetch_all(&mut *sql)
        .await?;
        if versions == [(Some(version), count)] {
            return Ok(true);
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    Ok(false)
}

/// Saves a policy that allows ISC and warns of unknown licences, in place of `version`.
pub fn save(
    server: &Server,
    admin: &str,
    version: i64,
    deny: &[&str],
    unlisted: &str,
) -> TestResult {
    let body = json!({ "version": version, "allow": ["ISC"], "deny": deny, "unlisted": unlisted,
        "unknown": "warning" });
    let response = server.json_call(admin, "PUT", LICENSE_POLICY, &body)?;
    assert_eq!(response.status, 200, "{}", response.body);
    Ok(())
}

/// As `license_findings` gives it: a violation when an entry denies it, else a warning.
pub fn finding(
    name: &str,
    license: &str,
    rule: &str,
    of: Option<&str>,
    version: i64,
) -> LicenseFinding {
    let kind = if rule == "denied" {
        "license_violation"
    } else {
        "license_warning"
    };
    let of = of.map(str::to_owned);
    (
        name.to_owned(),
        kind.to_owned(),
        license.to_owned(),
        rule.to_owned(),
        of,
        version,
    )
}

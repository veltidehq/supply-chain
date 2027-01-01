//! Story 7.1 helpers: the pinned Grant for each served control plane, a switch before it (slow, failing or
//! another output), its SBOM fixture, evaluation rows by SQL and waiting for an evaluation.

use std::{os::unix::fs::PermissionsExt, path::PathBuf, time::Duration};

use sqlx::{PgConnection, query, query_as, query_scalar};

use super::{
    TestResult, nanos,
    posture::digest,
    sbom::{FakeSyft, real_binary},
};

const GRANT: &str = "SUPPLY_CHAIN_TEST_GRANT";
/// A syft-json SBOM with 15 packages, 14 of them distinct: each licence case of the story.
pub const SBOM: &str = include_str!("../fixtures/grant/sbom.json");
/// By the `schema.url` of a syft-json SBOM Grant knows what it is: an SBOM of a fake Syft needs it for an evaluation.
pub const SCHEMA_URL: &str =
    "https://raw.githubusercontent.com/anchore/syft/main/schema/json/schema-16.1.0.json";
/// How long an evaluation may take, the SBOM before it included.
const EVALUATES_WITHIN: Duration = Duration::from_secs(120);

/// The setting of the real Grant on `PATH`; `serve` gets it unless a test sets its own.
pub fn grant() -> Option<(&'static str, PathBuf)> {
    Some((GRANT, real_binary("grant").ok()?))
}

/// The real Grant behind a script that files in `folder` make slow, failing or silent.
pub struct GrantSwitch {
    folder: PathBuf,
}

impl GrantSwitch {
    pub fn new() -> TestResult<Self> {
        let folder = std::env::temp_dir().join(format!("supply-chain-grant-switch-{}", nanos()));
        std::fs::create_dir_all(&folder)?;
        let program = folder.join("grant");
        std::fs::write(
            &program,
            format!(
                "#!/bin/sh\nhere='{here}'\nwhile [ -f \"$here/slow\" ]; do /bin/sleep 0.2; done\n\
                 if [ -f \"$here/fail\" ]; then /bin/cat \"$here/fail\" >&2; exit 1; fi\n\
                 if [ -f \"$here/output\" ]; then /bin/cat \"$here/output\"; exit 0; fi\n\
                 exec '{real}' \"$@\"\n",
                here = folder.display(),
                real = real_binary("grant")?.display(),
            ),
        )?;
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755))?;
        Ok(Self { folder })
    }

    pub fn env(&self) -> (&'static str, Option<String>) {
        (GRANT, Some(self.folder.join("grant").display().to_string()))
    }

    /// `slow` (each run waits), `fail` (exit 1 with `text` on stderr) or `output` (prints `text`); None: off.
    pub fn set(&self, switch: &str, text: Option<&str>) -> TestResult {
        let path = self.folder.join(switch);
        match text {
            // Renamed over, so a run never sees half of it.
            Some(text) => {
                let next = self.folder.join("next");
                std::fs::write(&next, text)?;
                std::fs::rename(next, path)?;
            }
            None => std::fs::remove_file(path)?,
        }
        Ok(())
    }
}

impl Drop for GrantSwitch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.folder);
    }
}

/// Makes `syft` print `sbom`, from a file, since `echo` would change its escapes.
pub fn prints(syft: &FakeSyft, sbom: &str) -> TestResult {
    let file = syft.path.with_file_name(format!("sbom-{}.json", nanos()));
    std::fs::write(&file, sbom)?;
    syft.replace(&format!("/bin/cat '{}'", file.display()))
}

/// The evaluation row: status, SBOM digest and failure reason.
pub type Evaluation = (String, String, Option<String>);

pub async fn evaluation(sql: &mut PgConnection, artifact: &str) -> TestResult<Option<Evaluation>> {
    Ok(query_as(
        "SELECT status, sbom_digest, failure_reason FROM license.evaluations \
         WHERE artifact_id = $1::uuid",
    )
    .bind(artifact)
    .fetch_optional(sql)
    .await?)
}

/// Polls until the evaluation of the SBOM that is stored now has `status`; false after `EVALUATES_WITHIN`.
pub async fn evaluation_becomes(
    sql: &mut PgConnection,
    artifact: &str,
    status: &str,
) -> TestResult<bool> {
    let statement = "SELECT e.status = $2 FROM license.evaluations e JOIN inventory.sboms s \
         ON s.artifact_id = e.artifact_id AND s.sbom_digest = e.sbom_digest \
         WHERE e.artifact_id = $1::uuid";
    let started = std::time::Instant::now();
    while started.elapsed() < EVALUATES_WITHIN {
        let found: Option<bool> = sqlx::query_scalar(statement)
            .bind(artifact)
            .bind(status)
            .fetch_optional(&mut *sql)
            .await?;
        if found == Some(true) {
            return Ok(true);
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    Ok(false)
}

/// The setting of the fleet's source of licences (Story 7.2).
pub const LICENSE_SOURCE: &str = "/api/v1/license-source";

/// Polls until the evaluation of `source`, of the SBOM that is stored now, has `status`.
pub async fn result_becomes(
    sql: &mut PgConnection,
    artifact: &str,
    source: &str,
    status: &str,
) -> TestResult<bool> {
    let statement = "SELECT EXISTS (SELECT 1 FROM license.evaluations e JOIN inventory.sboms s \
         ON s.artifact_id = e.artifact_id AND s.sbom_digest = e.sbom_digest \
         WHERE e.artifact_id = $1::uuid AND e.source = $2 AND e.status = $3)";
    let started = std::time::Instant::now();
    while started.elapsed() < EVALUATES_WITHIN {
        let found: bool = sqlx::query_scalar(statement)
            .bind(artifact)
            .bind(source)
            .bind(status)
            .fetch_one(&mut *sql)
            .await?;
        if found {
            return Ok(true);
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    Ok(false)
}

/// Polls until the ledger has `count` readings of the artifact from `source`; false after `EVALUATES_WITHIN`.
pub async fn evaluations_become(
    sql: &mut PgConnection,
    artifact: &str,
    source: &str,
    count: i64,
) -> TestResult<bool> {
    let started = std::time::Instant::now();
    while started.elapsed() < EVALUATES_WITHIN {
        let found: i64 = query_scalar(
            "SELECT count(*) FROM evidence.ledger WHERE entry_type = 'license.evaluated' \
             AND subject = 'artifact:' || $1 AND payload->>'source' = $2",
        )
        .bind(artifact)
        .bind(source)
        .fetch_one(&mut *sql)
        .await?;
        if found == count {
            return Ok(true);
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    Ok(false)
}

/// The open license job of the artifact: its state and attempt.
pub async fn open_job(sql: &mut PgConnection, artifact: &str) -> TestResult<Option<(String, i16)>> {
    Ok(query_as(
        "SELECT state::text, attempt FROM river.river_job WHERE kind = 'license.artifact' \
         AND args->>'artifact_id' = $1 AND finalized_at IS NULL",
    )
    .bind(artifact)
    .fetch_optional(sql)
    .await?)
}

/// Polls until the open license job is `state` after `attempt` attempts or more; false after `EVALUATES_WITHIN`.
/// NOTE: one Check again can run the job two times: it is due at once, and again after the new SBOM.
pub async fn job_becomes(
    sql: &mut PgConnection,
    artifact: &str,
    state: &str,
    attempt: i16,
) -> TestResult<bool> {
    let started = std::time::Instant::now();
    while started.elapsed() < EVALUATES_WITHIN {
        let found = open_job(&mut *sql, artifact).await?;
        if found.is_some_and(|(found, attempts)| found == state && attempts >= attempt) {
            return Ok(true);
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    Ok(false)
}

/// Evaluation rows, in one statement: artifact `n` (as `posture::artifact`), `done` (4 min ago, and judged by the
/// default policy) or `failed`, and the SBOM (`posture::digest`) that it is about.
pub async fn evaluated(owner: &mut PgConnection, rows: &[(u32, &str, u32)]) -> TestResult {
    let column = |field: fn(&(u32, &str, u32)) -> String| -> Vec<String> {
        rows.iter().map(field).collect()
    };
    query(
        "INSERT INTO license.evaluations (artifact_id, status, sbom_digest, grant_version, \
         package_count, unknown_count, output_key, evaluated_at, failure_reason, failed_at, policy_version) \
         SELECT ('00000000-0000-7000-8000-' || lpad(n, 12, '0'))::uuid, s, d, \
         CASE WHEN s = 'done' THEN '0.8.1' END, CASE WHEN s = 'done' THEN 3 END, \
         CASE WHEN s = 'done' THEN 1 END, CASE WHEN s = 'done' THEN 'sha256/' || substr(d, 8) END, \
         CASE WHEN s = 'done' THEN now() - interval '4 minutes' END, \
         CASE WHEN s <> 'done' THEN 'test' END, CASE WHEN s <> 'done' THEN now() END, \
         CASE WHEN s = 'done' THEN 0 END \
         FROM unnest($1::text[], $2::text[], $3::text[]) AS r (n, s, d)",
    )
    .bind(column(|row| row.0.to_string()))
    .bind(column(|row| row.1.to_owned()))
    .bind(column(|row| digest(row.2)))
    .execute(owner)
    .await?;
    Ok(())
}

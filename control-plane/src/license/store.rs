//! The license job's rows: the stored SBOM and the source that it reads, a `done` evaluation with the licences of
//! each package and its ledger entry in one transaction, a failure's reason, and the missing evaluations.

use riverqueue::{Client, InsertOpts, JobState, database::begin_postgres};
use serde_json::json;
use sqlx::{PgConnection, PgPool, Postgres, Transaction};
use supply_chain_httpapi::models::LicenseResultSource;
use uuid::Uuid;

use super::{
    ACTOR, Error, License,
    declared::Row,
    findings::{self, Findings},
    policy,
};
use crate::evidence;

/// The jobs inserted per batch by the start's backfill and a changed source.
const BATCH: usize = 1000;
/// River's lowest priority, so new software does not wait for the backfill.
const BACKFILL_PRIORITY: i16 = 4;

/// What one evaluation is about: a `done` SBOM and the source that counts now.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Input {
    pub object_key: String,
    pub sbom_digest: String,
    pub source: LicenseResultSource,
}

/// A finished evaluation, as `write` records it.
pub struct Done<'a> {
    pub artifact_id: Uuid,
    pub source: LicenseResultSource,
    pub sbom_digest: &'a str,
    pub grant_version: &'a str,
    pub output_key: &'a str,
    pub rows: &'a [Row],
}

pub async fn input(pool: &PgPool, id: Uuid) -> Result<Option<Input>, Error> {
    let row: Option<(String, String, String)> = sqlx::query_as(
        "SELECT s.object_key, s.sbom_digest, c.source FROM inventory.sboms s \
         JOIN license.current_sources c ON c.artifact_id = s.artifact_id \
         WHERE s.artifact_id = $1 AND s.status = 'done'",
    )
    .bind(id)
    .fetch_optional(pool)
    .await?;
    row.map(|(object_key, sbom_digest, source)| {
        Ok(Input {
            object_key,
            sbom_digest,
            source: source.parse().map_err(|_| Error::UnknownSource(source))?,
        })
    })
    .transpose()
}

/// An image to read directly: its connection, repository and digest.
pub async fn image(pool: &PgPool, id: Uuid) -> Result<Option<(Uuid, String, String)>, Error> {
    Ok(sqlx::query_as(
        "SELECT connection_id, repository, digest FROM inventory.artifacts \
         WHERE id = $1 AND connection_id IS NOT NULL",
    )
    .bind(id)
    .fetch_optional(pool)
    .await?)
}

pub async fn done(pool: &PgPool, evaluation: &Done<'_>) -> Result<(), Error> {
    let mut transaction = pool.begin().await?;
    write(&mut transaction, evaluation).await?;
    transaction.commit().await?;
    Ok(())
}

/// The evaluation `done` (a failure reason cleared), the licences of its packages and its findings replaced and
/// `license.evaluated`, in the caller's transaction.
pub async fn write(transaction: &mut PgConnection, evaluation: &Done<'_>) -> Result<(), Error> {
    // NOTE: the ledger chain lock before the policy, as a change takes it: this reading is judged by the new
    // version, or the job of that version finds it.
    evidence::hold_chain(&mut *transaction).await?;
    let policy = policy::current(&mut *transaction).await?;
    let rows = evaluation.rows;
    let judged = Findings::of(rows, &policy);
    let source = evaluation.source.to_string();
    let count = |rows: usize| i32::try_from(rows).unwrap_or(i32::MAX);
    let packages = count(rows.len());
    let unknown = count(judged.unknown);
    let licenses: Vec<String> = rows
        .iter()
        .map(|row| serde_json::to_string(&row.licenses))
        .collect::<Result<_, _>>()
        .map_err(Error::Json)?;
    sqlx::query(
        "INSERT INTO license.evaluations (artifact_id, source, status, sbom_digest, grant_version, \
         package_count, unknown_count, output_key, evaluated_at, policy_version) \
         VALUES ($1, $7, 'done', $2, $3, $4, $5, $6, now(), $8) \
         ON CONFLICT (artifact_id, source) DO UPDATE SET status = 'done', sbom_digest = EXCLUDED.sbom_digest, \
         grant_version = EXCLUDED.grant_version, package_count = EXCLUDED.package_count, \
         unknown_count = EXCLUDED.unknown_count, output_key = EXCLUDED.output_key, \
         evaluated_at = EXCLUDED.evaluated_at, policy_version = EXCLUDED.policy_version, \
         failure_reason = NULL, failed_at = NULL",
    )
    .bind(evaluation.artifact_id)
    .bind(evaluation.sbom_digest)
    .bind(evaluation.grant_version)
    .bind(packages)
    .bind(unknown)
    .bind(evaluation.output_key)
    .bind(&source)
    .bind(policy.version)
    .execute(&mut *transaction)
    .await?;
    forget(transaction, evaluation.artifact_id, &source).await?;
    let column =
        |field: fn(&Row) -> &str| -> Vec<&str> { rows.iter().map(field).collect::<Vec<_>>() };
    sqlx::query(
        "INSERT INTO license.package_licenses (artifact_id, source, name, version, package_type, purl, \
         licenses, listed, in_sbom) SELECT $1, $7, n, v, t, p, l::jsonb, listed, in_sbom \
         FROM unnest($2::text[], $3::text[], $4::text[], $5::text[], $6::text[], $8::bool[], $9::bool[]) \
         AS r (n, v, t, p, l, listed, in_sbom)",
    )
    .bind(evaluation.artifact_id)
    .bind(column(|row| &row.name))
    .bind(column(|row| &row.version))
    .bind(column(|row| &row.package_type))
    .bind(column(|row| &row.purl))
    .bind(licenses)
    .bind(&source)
    .bind(rows.iter().map(|row| row.listed).collect::<Vec<_>>())
    .bind(rows.iter().map(|row| row.in_sbom).collect::<Vec<_>>())
    .execute(&mut *transaction)
    .await?;
    judged
        .replace(&mut *transaction, evaluation.artifact_id, &source)
        .await?;
    let fact = evidence::Fact {
        entry_type: "license.evaluated",
        subject: format!("artifact:{}", evaluation.artifact_id),
        payload: json!({
            "artifact_id": evaluation.artifact_id,
            "source": source,
            "sbom_digest": evaluation.sbom_digest,
            "package_count": packages,
            "unknown_count": unknown,
            "policy_version": policy.version,
            "violation_count": judged.violations,
            "warning_count": judged.warnings,
            "output_key": evaluation.output_key,
        }),
        payload_digest: Some(evaluation.output_key.replacen("sha256/", "sha256:", 1)),
        tool_versions: json!({ "grant": evaluation.grant_version }),
        actor: ACTOR,
    };
    evidence::append(transaction, &fact).await?;
    Ok(())
}

/// Removes the licences of the packages of one result.
async fn forget(transaction: &mut PgConnection, id: Uuid, source: &str) -> Result<(), Error> {
    sqlx::query("DELETE FROM license.package_licenses WHERE artifact_id = $1 AND source = $2")
        .bind(id)
        .bind(source)
        .execute(transaction)
        .await?;
    Ok(())
}

/// Marks the evaluation of `input` `failed` with `reason`; never a `done` one of the same SBOM and source.
/// `failed_at` is when this reason first showed, so a retry writes no history version.
pub async fn failed(pool: &PgPool, id: Uuid, input: &Input, reason: &str) -> Result<(), Error> {
    let source = input.source.to_string();
    let mut transaction = pool.begin().await?;
    let written = sqlx::query(
        "INSERT INTO license.evaluations AS e (artifact_id, source, status, sbom_digest, failure_reason, failed_at) \
         VALUES ($1, $4, 'failed', $2, $3, now()) ON CONFLICT (artifact_id, source) DO UPDATE \
         SET status = 'failed', sbom_digest = EXCLUDED.sbom_digest, grant_version = NULL, \
         package_count = NULL, unknown_count = NULL, output_key = NULL, evaluated_at = NULL, policy_version = NULL, \
         failure_reason = EXCLUDED.failure_reason, failed_at = EXCLUDED.failed_at \
         WHERE (e.status <> 'done' OR e.sbom_digest <> EXCLUDED.sbom_digest) \
         AND (e.sbom_digest, e.failure_reason) \
         IS DISTINCT FROM (EXCLUDED.sbom_digest, EXCLUDED.failure_reason)",
    )
    .bind(id)
    .bind(&input.sbom_digest)
    .bind(reason)
    .bind(&source)
    .execute(&mut *transaction)
    .await?;
    if written.rows_affected() > 0 {
        // The licences of an earlier SBOM, and what they gave, must not stay beside this failure.
        forget(&mut transaction, id, &source).await?;
        findings::forget(&mut transaction, id, &source).await?;
    }
    transaction.commit().await?;
    Ok(())
}

/// Enqueues an evaluation for each `done` SBOM without a `done` one of it from the source that counts (unique per
/// artifact while not finalised); gives the count of new jobs.
/// NOTE: each re-enumeration runs it too: a source that changes just as a job ends cannot queue it (unique while open).
/// NOTE: a new Grant evaluates only new SBOMs; compare `grant_version` here when its SPDX list must reach old ones.
pub async fn enqueue_missing(pool: &PgPool, queue: &Client) -> Result<usize, Error> {
    let mut transaction = begin_postgres(pool).await?;
    let (inserted, _) = insert_missing(&mut transaction, queue, None).await?;
    transaction.commit().await?;
    Ok(inserted)
}

/// As `enqueue_missing`, in the transaction that changed a source (of one connection with `connection`): a job
/// that waits its backoff after a failure on the source before is due now.
pub async fn enqueue_changed(
    transaction: &mut Transaction<'static, Postgres>,
    queue: &Client,
    connection: Option<Uuid>,
) -> Result<usize, Error> {
    let (inserted, waiting) = insert_missing(transaction, queue, connection).await?;
    for job in waiting {
        queue.jobs().retry(job).tx(&mut *transaction).await?;
    }
    Ok(inserted)
}

/// The count of new jobs, and the IDs of the open ones that wait for their next attempt.
async fn insert_missing(
    transaction: &mut Transaction<'static, Postgres>,
    queue: &Client,
    connection: Option<Uuid>,
) -> Result<(usize, Vec<i64>), Error> {
    let missing: Vec<Uuid> = sqlx::query_scalar(
        "SELECT s.artifact_id FROM inventory.sboms s \
         JOIN inventory.artifacts a ON a.id = s.artifact_id \
         JOIN license.current_sources c ON c.artifact_id = s.artifact_id \
         WHERE s.status = 'done' AND ($1::uuid IS NULL OR a.connection_id = $1) AND NOT EXISTS \
         (SELECT 1 FROM license.evaluations e WHERE e.artifact_id = s.artifact_id AND e.source = c.source \
         AND e.status = 'done' AND e.sbom_digest = s.sbom_digest) ORDER BY 1",
    )
    .bind(connection)
    .fetch_all(&mut **transaction)
    .await?;
    let (mut inserted, mut waiting) = (0, Vec::new());
    for batch in missing.chunks(BATCH) {
        let jobs = batch.iter().map(|artifact_id| {
            let job = License {
                artifact_id: *artifact_id,
            };
            (job, InsertOpts::default().with_priority(BACKFILL_PRIORITY))
        });
        for result in queue.insert_many(jobs).tx(&mut *transaction).await? {
            if !result.unique_skipped_as_duplicate {
                inserted += 1;
            } else if matches!(
                result.job.row.state,
                JobState::Retryable | JobState::Scheduled
            ) {
                waiting.push(result.job.row.id);
            }
        }
    }
    Ok((inserted, waiting))
}

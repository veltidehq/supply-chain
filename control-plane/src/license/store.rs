//! The license job's rows: the stored SBOM it reads, a `done` evaluation with the licences of each package and
//! its ledger entry in one transaction, a failure's reason, and the evaluations missing at a start.

use riverqueue::{Client, InsertOpts};
use serde_json::json;
use sqlx::PgPool;
use uuid::Uuid;

use super::{ACTOR, Error, License, declared::Row};
use crate::evidence;

/// The jobs inserted per batch by the start's backfill.
const BATCH: usize = 1000;
/// River's lowest priority, so new software does not wait for the backfill.
const BACKFILL_PRIORITY: i16 = 4;

/// A `done` SBOM: its object and digest.
#[derive(sqlx::FromRow)]
pub struct Sbom {
    pub object_key: String,
    pub sbom_digest: String,
}

/// A finished evaluation, as `done` records it.
pub struct Done<'a> {
    pub artifact_id: Uuid,
    pub sbom_digest: &'a str,
    pub grant_version: &'a str,
    pub output_key: &'a str,
    pub rows: &'a [Row],
}

pub async fn sbom(pool: &PgPool, id: Uuid) -> Result<Option<Sbom>, Error> {
    Ok(sqlx::query_as(
        "SELECT object_key, sbom_digest FROM inventory.sboms WHERE artifact_id = $1 AND status = 'done'",
    )
    .bind(id)
    .fetch_optional(pool)
    .await?)
}

/// The evaluation `done` (a failure reason cleared), the licences of its packages replaced and
/// `license.evaluated`, in one transaction.
pub async fn done(pool: &PgPool, evaluation: &Done<'_>) -> Result<(), Error> {
    let rows = evaluation.rows;
    let count = |rows: usize| i32::try_from(rows).unwrap_or(i32::MAX);
    let packages = count(rows.len());
    let unknown = count(rows.iter().filter(|row| row.unknown()).count());
    let licenses: Vec<String> = rows
        .iter()
        .map(|row| serde_json::to_string(&row.licenses))
        .collect::<Result<_, _>>()
        .map_err(Error::Json)?;
    let mut transaction = pool.begin().await?;
    sqlx::query(
        "INSERT INTO license.evaluations (artifact_id, status, sbom_digest, grant_version, \
         package_count, unknown_count, output_key, evaluated_at) \
         VALUES ($1, 'done', $2, $3, $4, $5, $6, now()) \
         ON CONFLICT (artifact_id) DO UPDATE SET status = 'done', sbom_digest = EXCLUDED.sbom_digest, \
         grant_version = EXCLUDED.grant_version, package_count = EXCLUDED.package_count, \
         unknown_count = EXCLUDED.unknown_count, output_key = EXCLUDED.output_key, \
         evaluated_at = EXCLUDED.evaluated_at, failure_reason = NULL, failed_at = NULL",
    )
    .bind(evaluation.artifact_id)
    .bind(evaluation.sbom_digest)
    .bind(evaluation.grant_version)
    .bind(packages)
    .bind(unknown)
    .bind(evaluation.output_key)
    .execute(&mut *transaction)
    .await?;
    sqlx::query("DELETE FROM license.package_licenses WHERE artifact_id = $1")
        .bind(evaluation.artifact_id)
        .execute(&mut *transaction)
        .await?;
    let column =
        |field: fn(&Row) -> &str| -> Vec<&str> { rows.iter().map(field).collect::<Vec<_>>() };
    sqlx::query(
        "INSERT INTO license.package_licenses (artifact_id, name, version, package_type, purl, licenses) \
         SELECT $1, n, v, t, p, l::jsonb \
         FROM unnest($2::text[], $3::text[], $4::text[], $5::text[], $6::text[]) AS r (n, v, t, p, l)",
    )
    .bind(evaluation.artifact_id)
    .bind(column(|row| &row.name))
    .bind(column(|row| &row.version))
    .bind(column(|row| &row.package_type))
    .bind(column(|row| &row.purl))
    .bind(licenses)
    .execute(&mut *transaction)
    .await?;
    let fact = evidence::Fact {
        entry_type: "license.evaluated",
        subject: format!("artifact:{}", evaluation.artifact_id),
        payload: json!({
            "artifact_id": evaluation.artifact_id,
            "sbom_digest": evaluation.sbom_digest,
            "package_count": packages,
            "unknown_count": unknown,
            "output_key": evaluation.output_key,
        }),
        payload_digest: Some(evaluation.output_key.replacen("sha256/", "sha256:", 1)),
        tool_versions: json!({ "grant": evaluation.grant_version }),
        actor: ACTOR,
    };
    evidence::append(&mut transaction, &fact).await?;
    transaction.commit().await?;
    Ok(())
}

/// Marks the evaluation of the SBOM `sbom_digest` `failed` with `reason`; never a `done` one of the same SBOM.
/// `failed_at` is when this reason first showed, so a retry writes no history version.
pub async fn failed(pool: &PgPool, id: Uuid, sbom_digest: &str, reason: &str) -> Result<(), Error> {
    let mut transaction = pool.begin().await?;
    let written = sqlx::query(
        "INSERT INTO license.evaluations AS e (artifact_id, status, sbom_digest, failure_reason, failed_at) \
         VALUES ($1, 'failed', $2, $3, now()) ON CONFLICT (artifact_id) DO UPDATE \
         SET status = 'failed', sbom_digest = EXCLUDED.sbom_digest, grant_version = NULL, \
         package_count = NULL, unknown_count = NULL, output_key = NULL, evaluated_at = NULL, \
         failure_reason = EXCLUDED.failure_reason, failed_at = EXCLUDED.failed_at \
         WHERE (e.status <> 'done' OR e.sbom_digest <> EXCLUDED.sbom_digest) \
         AND (e.sbom_digest, e.failure_reason) \
         IS DISTINCT FROM (EXCLUDED.sbom_digest, EXCLUDED.failure_reason)",
    )
    .bind(id)
    .bind(sbom_digest)
    .bind(reason)
    .execute(&mut *transaction)
    .await?;
    if written.rows_affected() > 0 {
        // The licences of an earlier SBOM must not stay beside this failure.
        sqlx::query("DELETE FROM license.package_licenses WHERE artifact_id = $1")
            .bind(id)
            .execute(&mut *transaction)
            .await?;
    }
    transaction.commit().await?;
    Ok(())
}

/// Enqueues an evaluation for each `done` SBOM without a `done` one of it (unique per artifact while not
/// finalised); gives the count of new jobs.
/// NOTE: a new Grant evaluates only new SBOMs; compare `grant_version` here when its SPDX list must reach old ones.
pub async fn enqueue_missing(pool: &PgPool, queue: &Client) -> Result<usize, Error> {
    let missing: Vec<Uuid> = sqlx::query_scalar(
        "SELECT s.artifact_id FROM inventory.sboms s WHERE s.status = 'done' AND NOT EXISTS \
         (SELECT 1 FROM license.evaluations e WHERE e.artifact_id = s.artifact_id \
         AND e.status = 'done' AND e.sbom_digest = s.sbom_digest) ORDER BY 1",
    )
    .fetch_all(pool)
    .await?;
    let mut inserted = 0;
    for batch in missing.chunks(BATCH) {
        let jobs = batch.iter().map(|artifact_id| {
            let job = License {
                artifact_id: *artifact_id,
            };
            (job, InsertOpts::default().with_priority(BACKFILL_PRIORITY))
        });
        let results = queue.insert_many(jobs).await?;
        inserted += results
            .iter()
            .filter(|result| !result.unique_skipped_as_duplicate)
            .count();
    }
    Ok(inserted)
}

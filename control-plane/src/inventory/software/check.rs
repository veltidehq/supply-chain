//! The two writes of Software: Check again (one artifact's SBOM, scan, license and signature
//! checks queued again, with its ledger entry) and Try again (a connection's enumeration due now).

use riverqueue::{Client, database::begin_postgres};
use serde_json::json;
use sqlx::PgPool;
use uuid::Uuid;

use super::store::{LICENSE_JOB, SBOM_JOB, SCAN_JOB, in_scope};
use crate::{
    evidence,
    inventory::{Error, enumerate::Enumerate, sbom::Sbom, signatures},
    license::License,
    scan::Scan,
};

/// Who asks: the actor `user:<id>` and the name the audit trail shows.
pub struct Requester<'a> {
    pub user_id: &'a str,
    pub name: &'a str,
}

/// A recheck SBOM job (Syft runs on a `done` SBOM too; its scan and licences follow; an uploaded filesystem has
/// only these two), the artifact's
/// waiting SBOM, scan and license jobs due now and `artifact.check_requested`, in one transaction; false outside scope.
pub async fn check(
    pool: &PgPool,
    queue: &Client,
    id: Uuid,
    requester: &Requester<'_>,
) -> Result<bool, Error> {
    let mut transaction = begin_postgres(pool).await?;
    if !in_scope(&mut transaction, id).await? {
        return Ok(false);
    }
    let (artifact_type, media_type): (String, Option<String>) =
        sqlx::query_as("SELECT artifact_type, media_type FROM inventory.artifacts WHERE id = $1")
            .bind(id)
            .fetch_one(&mut *transaction)
            .await?;
    if artifact_type == "filesystem" {
        // The archive of an upload is not kept, so its stored SBOM is checked.
        let artifact_id = id;
        queue
            .insert(Scan { artifact_id })
            .tx(&mut transaction)
            .await?;
        queue
            .insert(License { artifact_id })
            .tx(&mut transaction)
            .await?;
    } else {
        queue
            .insert(Sbom {
                artifact_id: id,
                recheck: true,
            })
            .tx(&mut transaction)
            .await?;
    }
    let waiting: Vec<i64> = sqlx::query_scalar(
        "SELECT id FROM river.river_job WHERE kind = ANY ($1) AND args->>'artifact_id' = $2 \
         AND state IN ('retryable', 'scheduled') ORDER BY id",
    )
    .bind([SBOM_JOB, SCAN_JOB, LICENSE_JOB])
    .bind(id.to_string())
    .fetch_all(&mut *transaction)
    .await?;
    for job in waiting {
        queue.jobs().retry(job).tx(&mut transaction).await?;
    }
    // DW-184: a digest signed after its check is checked again here.
    let media_type = media_type.as_deref();
    signatures::enqueue(&mut transaction, queue, id, &artifact_type, media_type).await?;
    let actor = format!("user:{}", requester.user_id);
    let fact = evidence::Fact {
        entry_type: "artifact.check_requested",
        subject: format!("artifact:{id}"),
        payload: json!({ "artifact_id": id, "user_name": requester.name }),
        payload_digest: None,
        tool_versions: json!({}),
        actor: &actor,
    };
    evidence::append(&mut transaction, &fact).await?;
    transaction.commit().await?;
    Ok(true)
}

/// The connection's enumeration: a new job, or its waiting one due now; false for no connection.
pub async fn retry(pool: &PgPool, queue: &Client, id: Uuid) -> Result<bool, Error> {
    let mut transaction = begin_postgres(pool).await?;
    let exists: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM inventory.connections WHERE id = $1 AND kind <> 'uploads')",
    )
    .bind(id)
    .fetch_one(&mut *transaction)
    .await?;
    if !exists {
        return Ok(false);
    }
    let job = queue
        .insert(Enumerate { connection_id: id })
        .tx(&mut transaction)
        .await?;
    // A running job is returned unchanged; a waiting one loses its backoff.
    if job.unique_skipped_as_duplicate {
        queue.jobs().retry(job.id()).tx(&mut transaction).await?;
    }
    transaction.commit().await?;
    Ok(true)
}

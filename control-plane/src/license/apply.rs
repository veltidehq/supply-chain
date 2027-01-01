//! The job that judges the stored licences by the current policy (Story 7.3), without Grant: one result after the
//! other, each in its own transaction, so one that fails does not stop the others.

use std::time::{Duration, Instant};

use riverqueue::{
    Client, InsertOpts, Job, JobArgs, JobState, UniqueOpts, WorkCancelled, WorkContext, WorkError,
    WorkOutcome, Worker, WorkerTimeout, database::begin_postgres, jiff::Timestamp,
};
use serde::{Deserialize, Serialize};
use sqlx::{AssertSqlSafe, PgPool, Postgres, Transaction};
use uuid::Uuid;

use super::{BACKFILL_RETRY, Error, findings, findings::Findings, policy};
use crate::inventory::backoff;

/// Its own queue: a policy does not wait behind Grant, and Grant not behind a policy.
pub const QUEUE: &str = "license_policy";
/// ponytail: one result at a time, each in its own transaction; batches are the upgrade.
pub const WORKERS: usize = 1;
/// A run ends itself before River's timeout aborts it, and the next one goes on with the rest.
const RUN: Duration = Duration::from_secs(15 * 60);
const TIMEOUT: Duration = Duration::from_secs(20 * 60);
const GO_ON: Duration = Duration::from_secs(1);

/// Judges what the current version has not judged. Unique per version while not finalised, so a newer version is
/// never lost; never discarded, as `License`.
#[derive(Clone, Debug, Deserialize, Serialize, JobArgs)]
#[river(
    kind = "license.policy",
    queue = "license_policy",
    max_attempts = 32767,
    unique(by_args, by_state(available, pending, running, retryable, scheduled))
)]
pub struct ApplyPolicy {
    pub version: i64,
}

/// In the transaction that saved `version`.
pub async fn enqueue(
    transaction: &mut Transaction<'static, Postgres>,
    queue: &Client,
    version: i64,
) -> Result<(), Error> {
    queue
        .insert(ApplyPolicy { version })
        .tx(transaction)
        .await?;
    Ok(())
}

/// The first `done` result after `after` (artifact and source) that the current version has not judged.
async fn left(pool: &PgPool, after: &(Uuid, String)) -> Result<Option<(Uuid, String)>, Error> {
    Ok(sqlx::query_as(AssertSqlSafe(format!(
        "SELECT artifact_id, source FROM license.evaluations WHERE status = 'done' \
         AND policy_version IS DISTINCT FROM {} AND (artifact_id, source) > ($1, $2) \
         ORDER BY artifact_id, source LIMIT 1",
        policy::CURRENT
    )))
    .bind(after.0)
    .bind(&after.1)
    .fetch_optional(pool)
    .await?)
}

fn first() -> (Uuid, String) {
    (Uuid::nil(), String::new())
}

/// Judges one result by the policy of this moment.
async fn judge(pool: &PgPool, id: Uuid, source: &str) -> Result<(), Error> {
    let mut transaction = pool.begin().await?;
    // NOTE: the row before the policy: a reading or another run that holds it ends first, so the newest policy is
    // the last one that is applied.
    let held: Option<i32> = sqlx::query_scalar(
        "SELECT 1 FROM license.evaluations WHERE artifact_id = $1 AND source = $2 AND status = 'done' \
         FOR UPDATE",
    )
    .bind(id)
    .bind(source)
    .fetch_optional(&mut *transaction)
    .await?;
    if held.is_none() {
        return Ok(());
    }
    let policy = policy::current(&mut transaction).await?;
    let rows = findings::packages(&mut transaction, id, source).await?;
    let judged = Findings::of(&rows, &policy);
    judged.replace(&mut transaction, id, source).await?;
    sqlx::query(
        "UPDATE license.evaluations SET policy_version = $3, unknown_count = $4 \
         WHERE artifact_id = $1 AND source = $2",
    )
    .bind(id)
    .bind(source)
    .bind(policy.version)
    .bind(i32::try_from(judged.unknown).unwrap_or(i32::MAX))
    .execute(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(())
}

#[derive(Clone, Debug)]
pub struct Applier {
    pool: PgPool,
}

impl Applier {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    async fn run(&self, job: &Job<ApplyPolicy>) -> Result<WorkOutcome, Error> {
        let started = Instant::now();
        let (mut after, mut judged, mut failure) = (first(), 0_u64, None);
        while let Some((id, source)) = left(&self.pool, &after).await? {
            match judge(&self.pool, id, &source).await {
                Ok(()) => judged += 1,
                Err(error) => {
                    tracing::warn!(artifact_id = %id, source, %error, "judging the licences failed");
                    failure = Some(error);
                }
            }
            after = (id, source);
            if started.elapsed() > RUN {
                return Ok(WorkOutcome::Snooze(GO_ON));
            }
        }
        tracing::info!(
            judged,
            version = job.args.version,
            "licences judged by the policy"
        );
        match failure {
            None => Ok(WorkOutcome::Complete),
            Some(_) if job.row.attempt >= job.row.max_attempts => {
                Ok(WorkOutcome::Snooze(backoff(job.row.attempt)))
            }
            Some(error) => Err(error),
        }
    }
}

impl Worker<ApplyPolicy> for Applier {
    type Error = Error;

    fn next_retry(&self, job: &Job<ApplyPolicy>, _: &WorkError, _: Timestamp) -> Option<Duration> {
        Some(backoff(job.row.attempt))
    }

    fn timeout(&self, _: &Job<ApplyPolicy>) -> WorkerTimeout {
        WorkerTimeout::After(TIMEOUT)
    }

    async fn work(
        &self,
        context: WorkContext,
        job: Job<ApplyPolicy>,
    ) -> Result<WorkOutcome, Error> {
        tokio::select! {
            () = context.cancellation_token().cancelled() => Err(WorkCancelled.into()),
            finished = self.run(&job) => finished,
        }
    }
}

/// At start: `queue_left`; waits for the database.
pub async fn enqueue_left(pool: PgPool, queue: Client) {
    while let Err(error) = queue_left(&pool, &queue).await {
        tracing::warn!(%error, "enqueueing the licence policy job failed; trying again");
        tokio::time::sleep(BACKFILL_RETRY).await;
    }
}

/// The job when something is left, for example a result from before the policy.
/// NOTE: each re-enumeration runs it too: in an upgrade the old version can store a result after the start of the new one.
pub async fn queue_left(pool: &PgPool, queue: &Client) -> Result<(), Error> {
    if left(pool, &first()).await?.is_none() {
        return Ok(());
    }
    let mut transaction = begin_postgres(pool).await?;
    let version = policy::current(&mut transaction).await?.version;
    let inserted = queue
        .insert(ApplyPolicy { version })
        .tx(&mut transaction)
        .await?;
    // NOTE: a killed process leaves its job `running` until River rescues it after 26 min; a second job beside it
    // does no harm, since each result is judged under its row lock.
    if inserted.unique_skipped_as_duplicate && inserted.job.row.state == JobState::Running {
        queue
            .insert(ApplyPolicy { version })
            .opts(InsertOpts::default().with_unique(UniqueOpts::new()))
            .tx(&mut transaction)
            .await?;
    }
    transaction.commit().await?;
    Ok(())
}

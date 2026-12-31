//! License capability: the license job runs the pinned Grant, only here in the control plane, on each stored
//! SBOM beside the scan, and stores the licences of each package and `license.evaluated` (Story 7.1).

mod declared;
mod grant;
mod store;

pub use declared::PackageLicense;

use std::{path::PathBuf, time::Duration};

use riverqueue::{
    Job, JobArgs, WorkCancelled, WorkContext, WorkError, WorkOutcome, Worker, WorkerTimeout,
    jiff::Timestamp,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{blob, inventory::backoff, tools};
use grant::{CONFIG, CONFIG_FILE, SBOM_FILE, grant_call, parse, redact};

/// The River queue of the license jobs.
pub const QUEUE: &str = "license";
/// ponytail: one Grant run at a time; 3,000 SBOMs take about 80 min (1.6 s each at the median, measured in a
/// cluster on 715), beside a scan that takes longer; more workers are the upgrade.
pub const WORKERS: usize = 1;
const GRANT_TIMEOUT: Duration = Duration::from_secs(2 * 60);
const JOB_TIMEOUT: Duration = Duration::from_secs(4 * 60);
/// An attempt ends itself before River's timeout aborts it, so its failure is recorded.
const DEADLINE: Duration = Duration::from_secs(3 * 60);
/// The name prefix of the run folders, so a start can remove those a killed process left.
pub const RUN_FOLDER: &str = "supply-chain-grant-";
const ACTOR: &str = "system:license";
/// When an evaluation runs again after a newer SBOM was stored during it.
const NEWER_SBOM_AGAIN: Duration = Duration::from_secs(1);
/// How long the start's backfill waits for the database before it tries again.
const BACKFILL_RETRY: Duration = Duration::from_secs(10);

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("license store: {0}")]
    Sql(#[from] sqlx::Error),
    #[error("job queue: {0}")]
    Queue(#[from] riverqueue::Error),
    #[error("Grant: {0}")]
    Tool(#[from] tools::Error),
    #[error("object store: {0}")]
    Blob(#[from] blob::Error),
    #[error("Grant's output: {0}")]
    Json(serde_json::Error),
    #[error("the stored SBOM: {0}")]
    Sbom(serde_json::Error),
    /// Creating the run folder or writing Grant's files into it failed.
    #[error("the run folder: {0}")]
    RunFolder(std::io::Error),
    /// Grant ended well, but its answer is the state `error` or is not about one SBOM.
    #[error("Grant could not read the SBOM")]
    Unread,
    /// Grant read the SBOM as something else, for example as a licence text, or skipped packages.
    #[error("Grant left out {missing} of the {total} packages of the SBOM")]
    LeftOut { missing: usize, total: usize },
    /// The client stops: River makes the job available again without using an attempt.
    #[error("job stopped: {0}")]
    Cancelled(#[from] WorkCancelled),
    #[error("the attempt did not finish within {} s", .0.as_secs())]
    Late(Duration),
}

/// Evaluates the stored SBOM of one artifact; unique per artifact while not finalised, and never
/// discarded: the last of River's 32767 attempts snoozes instead of failing.
#[derive(Clone, Debug, Deserialize, Serialize, JobArgs)]
#[river(
    kind = "license.artifact",
    queue = "license",
    max_attempts = 32767,
    unique(by_args, by_state(available, pending, running, retryable, scheduled))
)]
pub struct License {
    pub artifact_id: Uuid,
}

#[derive(Clone, Debug)]
pub struct Evaluator {
    pool: sqlx::PgPool,
    blob: blob::Store,
    grant: PathBuf,
}

impl Evaluator {
    pub fn new(pool: sqlx::PgPool, blob: blob::Store, grant: PathBuf) -> Self {
        Self { pool, blob, grant }
    }

    async fn evaluate(&self, id: Uuid, sbom: &store::Sbom) -> Result<(), Error> {
        let bytes = self.blob.get_content(&sbom.object_key).await?;
        let folder = tools::RunFolder::create(&std::env::temp_dir(), RUN_FOLDER).map_err(
            |error| match error {
                tools::Error::Io(io) | tools::Error::Spawn(io) => Error::RunFolder(io),
                other => Error::Tool(other),
            },
        )?;
        std::fs::write(folder.path().join(SBOM_FILE), &bytes).map_err(Error::RunFolder)?;
        std::fs::write(folder.path().join(CONFIG_FILE), CONFIG).map_err(Error::RunFolder)?;
        let (args, env) = grant_call(folder.path());
        let output = tools::run(tools::Invocation {
            program: &self.grant,
            args,
            env,
            timeout: GRANT_TIMEOUT,
            workdir: folder.path(),
        })
        .await
        .map_err(|error| Error::Tool(redact(error, folder.path())))?;
        drop(folder);
        // ponytail: the SBOM and the whole output sit in memory, as for a scan (DW-86).
        let evaluated = parse(&output.stdout)?;
        let rows = declared::rows(&bytes, &evaluated.findings)?;
        let key = self.blob.put_content(output.stdout).await?;
        let done = store::Done {
            artifact_id: id,
            sbom_digest: &sbom.sbom_digest,
            grant_version: &evaluated.grant_version,
            output_key: &key,
            rows: &rows,
        };
        store::done(&self.pool, &done).await?;
        tracing::info!(artifact_id = %id, key, packages = rows.len(), spawn_ms = tools::millis(output.spawn), run_ms = tools::millis(output.elapsed), grant = evaluated.grant_version, "SBOM licences read");
        Ok(())
    }

    async fn attempt(&self, job: &Job<License>) -> Result<WorkOutcome, Error> {
        let id = job.args.artifact_id;
        let Some(sbom) = store::sbom(&self.pool, id).await? else {
            // The SBOM's success enqueues the evaluation again.
            return Ok(WorkOutcome::Complete);
        };
        let finished = match tokio::time::timeout(DEADLINE, self.evaluate(id, &sbom)).await {
            Ok(Ok(())) => Ok(WorkOutcome::Complete),
            Ok(Err(error)) => self.failed(job, &sbom, error).await,
            Err(_) => self.failed(job, &sbom, Error::Late(DEADLINE)).await,
        };
        // NOTE: a new SBOM stored during this run could not enqueue this job again (unique while open), so
        // the job runs once more, also after a failure on the SBOM before.
        let newest = store::sbom(&self.pool, id).await?;
        if newest.is_some_and(|newest| newest.sbom_digest != sbom.sbom_digest) {
            return Ok(WorkOutcome::Snooze(NEWER_SBOM_AGAIN));
        }
        finished
    }

    /// Stores the reason (best effort), then gives River the error, so the job retries after its
    /// backoff, or a snooze on the last attempt, so it is never discarded.
    async fn failed(
        &self,
        job: &Job<License>,
        sbom: &store::Sbom,
        error: Error,
    ) -> Result<WorkOutcome, Error> {
        let id = job.args.artifact_id;
        let reason = reason(&error);
        let wait = backoff(job.row.attempt);
        tracing::warn!(artifact_id = %id, reason, retry_in = ?wait, "license evaluation failed");
        if let Err(write) = store::failed(&self.pool, id, &sbom.sbom_digest, &reason).await {
            tracing::warn!(artifact_id = %id, error = %write, "recording the license failure failed");
        }
        if job.row.attempt >= job.row.max_attempts {
            return Ok(WorkOutcome::Snooze(wait));
        }
        Err(error)
    }
}

impl Worker<License> for Evaluator {
    type Error = Error;

    fn next_retry(&self, job: &Job<License>, _: &WorkError, _: Timestamp) -> Option<Duration> {
        Some(backoff(job.row.attempt))
    }

    fn timeout(&self, _: &Job<License>) -> WorkerTimeout {
        WorkerTimeout::After(JOB_TIMEOUT)
    }

    async fn work(&self, context: WorkContext, job: Job<License>) -> Result<WorkOutcome, Error> {
        // At shutdown the attempt stops at once: dropping it kills Grant and removes its folder.
        tokio::select! {
            () = context.cancellation_token().cancelled() => Err(WorkCancelled.into()),
            finished = self.attempt(&job) => finished,
        }
    }
}

/// At start: an evaluation for each stored SBOM without one (those from before this job too); waits for
/// the database.
pub async fn enqueue_missing(pool: sqlx::PgPool, queue: riverqueue::Client) {
    loop {
        match store::enqueue_missing(&pool, &queue).await {
            Ok(enqueued) => {
                tracing::info!(
                    enqueued,
                    "license evaluations enqueued for the stored SBOMs without one"
                );
                return;
            }
            Err(error) => {
                tracing::warn!(%error, "enqueueing the missing license evaluations failed; trying again");
                tokio::time::sleep(BACKFILL_RETRY).await;
            }
        }
    }
}

/// What the artifact shows as the reason of its coverage gap, in plain words.
fn reason(error: &Error) -> String {
    match error {
        Error::Tool(tools::Error::TimedOut(limit)) => format!(
            "Grant timed out after {} min and was killed",
            limit.as_secs() / 60
        ),
        Error::Tool(tools::Error::Exit { code, stderr }) => {
            let ended = match code {
                Some(code) => format!("Grant exited with status {code}"),
                None => "Grant was stopped by a signal".to_owned(),
            };
            if stderr.is_empty() {
                ended
            } else {
                format!("{ended}: {stderr}")
            }
        }
        Error::Tool(other) => format!("Grant could not run: {other}"),
        Error::Json(error) => format!("Grant's output is not a JSON licence result: {error}"),
        Error::Sbom(error) => format!("the stored SBOM is not a syft-json SBOM: {error}"),
        Error::Unread | Error::LeftOut { .. } => error.to_string(),
        Error::Blob(error) => {
            format!("the object store did not give the SBOM or keep the result: {error}")
        }
        Error::RunFolder(error) => {
            format!("Supply Chain could not write the SBOM into Grant's run folder: {error}")
        }
        Error::Late(limit) => format!(
            "the licence evaluation did not finish within {} min and was stopped",
            limit.as_secs() / 60
        ),
        _ => "Supply Chain could not read or record these licences in its database; it tries again"
            .to_owned(),
    }
}

#[cfg(test)]
mod tests;

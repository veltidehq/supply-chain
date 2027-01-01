//! License capability: the license job runs the pinned Grant, only here in the control plane, for each stored
//! SBOM beside the scan, on the SBOM or on the image itself (Story 7.2), and stores the licences of each package
//! and `license.evaluated` (Story 7.1).

mod api;
pub mod apply;
mod declared;
mod findings;
mod grant;
mod image;
mod judge;
pub mod policy;
mod reading;
mod reason;
mod source;
mod store;

pub use declared::PackageLicense;
pub(crate) use reading::{Reading, read_folder};
pub(crate) use reason::reason;
pub(crate) use store::{Done, enqueue_changed, enqueue_missing as queue_missing, write};

use std::{
    path::{Path, PathBuf},
    time::Duration,
};

use riverqueue::{
    Job, JobArgs, WorkCancelled, WorkContext, WorkError, WorkOutcome, Worker, WorkerTimeout,
    jiff::Timestamp,
};
use serde::{Deserialize, Serialize};
use supply_chain_httpapi::models::LicenseResultSource;
use uuid::Uuid;

use crate::{
    blob,
    inventory::{self, Inventory, backoff},
    tools,
};
use grant::{SBOM_FILE, parse};
use reading::{direct, run};

/// The River queue of the license jobs.
pub const QUEUE: &str = "license";
/// ponytail: one Grant run at a time; 3,000 SBOMs take about 80 min (1.6 s each at the median, measured in a
/// cluster on 715), beside a scan that takes longer, and 3,000 images 8 to 40 h (10 to 48 s each); more workers are the upgrade.
pub const WORKERS: usize = 1;
/// Grant on a stored SBOM, and the whole evaluation of it.
const SBOM_TIMEOUT: Duration = Duration::from_secs(2 * 60);
const SBOM_DEADLINE: Duration = Duration::from_secs(3 * 60);
const JOB_TIMEOUT: Duration = Duration::from_secs(25 * 60);
/// An attempt ends itself before River's timeout aborts it, so its failure is recorded.
const DEADLINE: Duration = Duration::from_secs(24 * 60);
/// The name prefix of the run folders, so a start can remove those a killed process left.
pub const RUN_FOLDER: &str = "supply-chain-grant-";
const ACTOR: &str = "system:license";
/// When an evaluation runs again after a newer SBOM was stored, or its source changed, during it.
const CHANGED_AGAIN: Duration = Duration::from_secs(1);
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
    /// A direct reading failed, and Grant says nothing about it.
    #[error("Grant could not read {0} and gave no reason")]
    Silent(&'static str),
    #[error(
        "Grant reads images over HTTPS only, and {0} answers plain HTTP. Choose the stored SBOM as the source of \
         licences for this connection"
    )]
    HttpsOnly(String),
    #[error(
        "Grant cannot use a registry token. Choose the stored SBOM as the source of licences for this connection"
    )]
    Token,
    #[error("the registry connection of this image was deleted")]
    NoConnection,
    #[error("the connection: {0}")]
    Connection(#[from] inventory::Error),
    #[error("a stored licence source {0:?} is not in the contract")]
    UnknownSource(String),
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
    inventory: Inventory,
    grant: PathBuf,
}

impl Evaluator {
    pub fn new(inventory: Inventory, grant: PathBuf) -> Self {
        Self { inventory, grant }
    }

    fn pool(&self) -> &sqlx::PgPool {
        self.inventory.store.pool()
    }

    async fn evaluate(&self, id: Uuid, input: &store::Input) -> Result<(), Error> {
        let started = std::time::Instant::now();
        let sbom = self.inventory.blob.get_content(&input.object_key).await?;
        let folder = tools::RunFolder::create(&std::env::temp_dir(), RUN_FOLDER).map_err(
            |error| match error {
                tools::Error::Io(io) | tools::Error::Spawn(io) => Error::RunFolder(io),
                other => Error::Tool(other),
            },
        )?;
        // ponytail: the SBOM and the whole output sit in memory, as for a scan (DW-86).
        let read = if input.source == LicenseResultSource::Image {
            self.read_image(id, &sbom, folder.path()).await?
        } else {
            self.read_sbom(&sbom, folder.path()).await?
        };
        drop(folder);
        let key = self.inventory.blob.put_content(read.output).await?;
        let done = Done {
            artifact_id: id,
            source: input.source,
            sbom_digest: &input.sbom_digest,
            grant_version: &read.grant_version,
            output_key: &key,
            rows: &read.rows,
        };
        store::done(self.pool(), &done).await?;
        tracing::info!(artifact_id = %id, source = %input.source, key, packages = read.rows.len(), run_ms = tools::millis(started.elapsed()), grant = read.grant_version, "licences read");
        Ok(())
    }

    async fn read_sbom(&self, sbom: &[u8], folder: &Path) -> Result<Reading, Error> {
        std::fs::write(folder.join(SBOM_FILE), sbom).map_err(Error::RunFolder)?;
        let ran = run(
            &self.grant,
            SBOM_FILE,
            Vec::new(),
            &[],
            folder,
            SBOM_TIMEOUT,
        );
        let output = ran.await?;
        let evaluated = parse(&output.stdout)?;
        Ok(Reading {
            rows: declared::rows(sbom, &evaluated.findings)?,
            grant_version: evaluated.grant_version,
            output: output.stdout,
        })
    }

    /// The image that Syft read, with the credentials of its connection only in Grant's environment.
    async fn read_image(&self, id: Uuid, sbom: &[u8], folder: &Path) -> Result<Reading, Error> {
        let image = store::image(self.pool(), id).await?;
        let (connection, repository, digest) = image.ok_or(Error::NoConnection)?;
        let opened = self.inventory.open(connection).await?;
        let opened = opened.ok_or(Error::NoConnection)?;
        let found = opened.connector.image(&repository, &digest).await;
        let (access, child) = found.map_err(|failure| {
            Error::Connection(inventory::Error::Registry(
                failure.redacted(&opened.secrets),
            ))
        })?;
        let (target, env) = image::image_call(&access, &repository, &child, folder)?;
        let ran = run(
            &self.grant,
            &target,
            env,
            &opened.secrets,
            folder,
            reading::TIMEOUT,
        );
        direct(ran.await, "the image", sbom)
    }

    async fn attempt(&self, job: &Job<License>) -> Result<WorkOutcome, Error> {
        let id = job.args.artifact_id;
        let Some(input) = store::input(self.pool(), id).await? else {
            // The SBOM's success enqueues the evaluation again.
            return Ok(WorkOutcome::Complete);
        };
        let deadline = if input.source == LicenseResultSource::Image {
            DEADLINE
        } else {
            SBOM_DEADLINE
        };
        let finished = match tokio::time::timeout(deadline, self.evaluate(id, &input)).await {
            Ok(Ok(())) => Ok(WorkOutcome::Complete),
            Ok(Err(error)) => self.failed(job, &input, error).await,
            Err(_) => self.failed(job, &input, Error::Late(deadline)).await,
        };
        // NOTE: a new SBOM or source during this run could not enqueue this job again (unique while open), so
        // the job runs once more, also after a failure on the one before.
        let newest = store::input(self.pool(), id).await?;
        if newest.is_some_and(|newest| newest != input) {
            return Ok(WorkOutcome::Snooze(CHANGED_AGAIN));
        }
        finished
    }

    /// Stores the reason (best effort), then gives River the error, so the job retries after its
    /// backoff, or a snooze on the last attempt, so it is never discarded.
    async fn failed(
        &self,
        job: &Job<License>,
        input: &store::Input,
        error: Error,
    ) -> Result<WorkOutcome, Error> {
        let id = job.args.artifact_id;
        let reason = reason(&error);
        let wait = backoff(job.row.attempt);
        tracing::warn!(artifact_id = %id, source = %input.source, reason, retry_in = ?wait, "license evaluation failed");
        if let Err(write) = store::failed(self.pool(), id, input, &reason).await {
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

#[cfg(test)]
mod tests;

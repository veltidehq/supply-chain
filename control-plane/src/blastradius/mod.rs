//! Blast radius (FR17, Story 6.2): which software has a vulnerability or a package, or what an image digest
//! has, and where it runs. The graph gives the paths and the tables the details, in one snapshot; an ID that
//! no finding has is looked up in the Grype DB, so an unknown one is never a zero.

mod aliases;
mod answer;
mod api;
mod found;
mod operations;
mod paths;
mod question;
mod read;
mod store;

pub use api::take_over;
pub use found::Order;

use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use sqlx::{PgConnection, PgPool, Postgres, Transaction};
use supply_chain_httpapi::models::{self, OperationStatus};
use tokio::sync::Semaphore;
use uuid::Uuid;

use crate::{
    feeds::{self, Feeds},
    graph,
    inventory::{self, Software},
    posture::{self, Posture},
};
use answer::Answer;
use operations::{Operation, Operations, Outcome, Pages, Read};
use question::Question;

/// How long the first response takes at most, unless its coverage takes longer: less than the 2 s after which
/// the UI shows a part.
const WAIT: Duration = Duration::from_millis(1500);
/// The most questions that work at one time; each one holds a database connection.
const AT_ONCE: usize = 4;

const NO_SEARCH: &str = "The vulnerability data could not be searched for this ID. Ask again.";
const NO_ANSWER: &str = "The answer could not be read. Ask again.";
const NO_AGENT: &str =
    "No cluster agent has reported yet, so this answer does not say where the software runs.";

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("the blast-radius store: {0}")]
    Sql(#[from] sqlx::Error),
    #[error("a path of the graph: {0}")]
    Path(serde_json::Error),
    #[error("a review status: {0}")]
    Status(String),
    #[error("{0}")]
    Posture(#[from] posture::Error),
    #[error("the software: {0}")]
    Software(#[from] inventory::Error),
    #[error("the vulnerability data: {0}")]
    Feeds(#[from] feeds::Error),
    #[error("the software {0} is not in the snapshot of its answer")]
    Missing(Uuid),
}

#[derive(Clone, Debug)]
pub struct BlastRadius {
    pool: PgPool,
    posture: Posture,
    feeds: Feeds,
    software: Software,
    operations: Operations,
    turns: Arc<Semaphore>,
}

/// A held answer with all its rows.
#[derive(Debug)]
pub enum Whole {
    Answer(Box<models::BlastRadiusQuery>),
    /// It still runs, or it failed.
    NotComplete,
    /// No answer has the ID now.
    Gone,
}

type Snapshot = Transaction<'static, Postgres>;

impl BlastRadius {
    pub fn new(pool: PgPool, posture: Posture, feeds: Feeds, software: Software) -> Self {
        Self {
            pool,
            posture,
            feeds,
            software,
            operations: Operations::default(),
            turns: Arc::new(Semaphore::new(AT_ONCE)),
        }
    }

    /// The answer `id` that a reader sees, with every row in `order`.
    pub fn whole(&self, id: Uuid, order: Option<Order>) -> Whole {
        let Some(operation) = self.operations.find(id) else {
            return Whole::Gone;
        };
        let all = Pages {
            findings: None,
            software: None,
            order,
            limit: usize::MAX,
        };
        match operation.read(all) {
            Read::Answer(answer) if answer.status == OperationStatus::Completed => {
                Whole::Answer(answer)
            }
            _ => Whole::NotComplete,
        }
    }

    /// Starts the work on a question and gives it back when it has ended, or `WAIT` after the request.
    async fn ask(&self, text: &str, question: Question) -> Result<Arc<Operation>, Error> {
        let started = Instant::now();
        let turn = self.turns.clone().try_acquire_owned().ok();
        let mut snapshot = self.snapshot().await?;
        let answer = self.scope(&mut snapshot, &question).await?;
        let kind = match question {
            Question::Vulnerability(_) => "vulnerability",
            Question::Package(_) => "package",
            Question::Digest(_) => "digest",
        };
        let operation = Arc::new(Operation::new(text.to_owned(), kind, answer));
        // NOTE: a question that must wait for its turn gives its connection back and reads again later,
        // else the waiting ones would use up the pool.
        let ready = turn.map(|turn| (turn, snapshot));
        let work = tokio::spawn({
            let (this, operation) = (self.clone(), operation.clone());
            async move { this.work(&question, &operation, ready).await }
        });
        operation.runs_as(work.abort_handle());
        self.operations.hold(operation.clone());
        tokio::spawn({
            let operation = operation.clone();
            async move {
                let failed = |reason| Outcome::Failed(reason);
                operation.end(match work.await {
                    Ok(Ok(outcome)) => outcome,
                    Ok(Err(error)) => {
                        tracing::error!(%error, id = %operation.id, "a blast-radius question failed");
                        failed(if matches!(error, Error::Feeds(_)) { NO_SEARCH } else { NO_ANSWER })
                    }
                    Err(error) if error.is_cancelled() => {
                        tracing::info!(id = %operation.id, "newer blast-radius questions replaced one that ran");
                        failed(NO_ANSWER)
                    }
                    Err(error) => {
                        tracing::error!(%error, id = %operation.id, "a blast-radius question stopped");
                        failed(NO_ANSWER)
                    }
                });
            }
        });
        operation.wait(WAIT.saturating_sub(started.elapsed())).await;
        Ok(operation)
    }

    /// The one snapshot of an answer.
    async fn snapshot(&self) -> Result<Snapshot, Error> {
        let mut transaction = self
            .pool
            .begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
            .await?;
        // NOTE: each statement runs once, and compiling a large one took 0.8 s for no gain (measured).
        sqlx::raw_sql("SET LOCAL statement_timeout = '60s'; SET LOCAL jit = off")
            .execute(&mut *transaction)
            .await?;
        Ok(transaction)
    }

    /// An answer that knows only what it can cover.
    async fn scope(&self, sql: &mut PgConnection, question: &Question) -> Result<Answer, Error> {
        let (mut provenance, checked_at) = self.posture.provenance(&mut *sql).await?;
        provenance.caveats.extend(graph::waiting(&mut *sql).await?);
        let reported = self.software.reported(sql).await?;
        if !reported {
            provenance.caveats.push(NO_AGENT.to_owned());
        }
        let total = match question {
            Question::Vulnerability(_) => provenance.coverage.scanned,
            Question::Package(_) => provenance.coverage.sbomd,
            Question::Digest(_) => provenance.coverage.in_scope,
        };
        let ids = match question {
            Question::Vulnerability(id) => vec![id.clone()],
            _ => Vec::new(),
        };
        Ok(Answer {
            provenance,
            checked_at,
            reported,
            total,
            ids,
            vulnerability: None,
            found: None,
            software: Vec::new(),
            findings: Vec::new(),
            unmatched_places: Vec::new(),
        })
    }
}

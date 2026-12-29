//! Blast radius (FR17, Story 6.2): which software has a vulnerability or a package, or what an image digest
//! or a place has, and where it runs. The graph gives the paths and the tables the details, in one snapshot; an ID that
//! no finding has is looked up in the Grype DB, so an unknown one is never a zero.

mod aliases;
mod answer;
mod api;
mod found;
mod latency;
mod neighbours;
mod operations;
mod paths;
mod question;
mod read;
mod select;
mod store;

pub use api::take_over;
pub use found::Order;
pub use latency::{Latency, warning as latency_warning};
pub use question::{Question, parse as question_in};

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
use latency::{Stage, Stages, Took, millis};
use operations::{Operation, Operations, Outcome, Pages, Read};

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
    /// The times of the questions, which the storage health reads.
    latency: Latency,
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
    pub fn new(
        pool: PgPool,
        posture: Posture,
        feeds: Feeds,
        software: Software,
        latency: Latency,
    ) -> Self {
        Self {
            pool,
            posture,
            feeds,
            software,
            operations: Operations::default(),
            turns: Arc::new(Semaphore::new(AT_ONCE)),
            latency,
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
            select: None,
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
        let mut stages = Stages::default();
        let kind = question.kind();
        let (snapshot, answer) = match self.covered(&question, &mut stages).await {
            Ok(covered) => covered,
            Err(error) => {
                self.ended(None, kind, &Outcome::Failed(NO_ANSWER), started, stages);
                return Err(error);
            }
        };
        let operation = Arc::new(Operation::new(text.to_owned(), kind, answer));
        operation.add(Stage::Provenance, stages.provenance);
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
            let (this, operation) = (self.clone(), operation.clone());
            async move {
                let failed = |reason| Outcome::Failed(reason);
                let outcome = match work.await {
                    Ok(Ok(outcome)) => outcome,
                    Ok(Err(error)) => {
                        tracing::error!(%error, id = %operation.id, "a blast-radius question failed");
                        failed(if matches!(error, Error::Feeds(_)) {
                            NO_SEARCH
                        } else {
                            NO_ANSWER
                        })
                    }
                    Err(error) if error.is_cancelled() => {
                        tracing::info!(id = %operation.id, "newer blast-radius questions replaced one that ran");
                        failed(NO_ANSWER)
                    }
                    Err(error) => {
                        tracing::error!(%error, id = %operation.id, "a blast-radius question stopped");
                        failed(NO_ANSWER)
                    }
                };
                // First, so that a reader of the end finds the question in the health.
                let id = Some(operation.id);
                this.ended(id, kind, &outcome, started, operation.stages());
                operation.end(outcome);
            }
        });
        operation.wait(WAIT.saturating_sub(started.elapsed())).await;
        Ok(operation)
    }

    /// The snapshot of a new question, and what it can cover.
    async fn covered(
        &self,
        question: &Question,
        stages: &mut Stages,
    ) -> Result<(Snapshot, Answer), Error> {
        let mut snapshot = self.snapshot().await?;
        let started = Instant::now();
        let answer = self.scope(&mut snapshot, question).await;
        stages.add(Stage::Provenance, started.elapsed());
        Ok((snapshot, answer?))
    }

    /// Records the times of a question that ended. NOTE: neither the log nor the health has its text.
    fn ended(
        &self,
        id: Option<Uuid>,
        kind: &'static str,
        outcome: &Outcome,
        started: Instant,
        stages: Stages,
    ) {
        let total = started.elapsed();
        self.latency.record(Took {
            total,
            stages,
            failed: matches!(outcome, Outcome::Failed(_)),
        });
        tracing::info!(
            id = id.map(tracing::field::display),
            kind,
            outcome = outcome.name(),
            total_ms = millis(total),
            graph_ms = millis(stages.graph),
            provenance_ms = millis(stages.provenance),
            "blast-radius question ended"
        );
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
            Question::Package(_) | Question::Exact(_) => provenance.coverage.sbomd,
            Question::Digest(_) | Question::Place(_) => provenance.coverage.in_scope,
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

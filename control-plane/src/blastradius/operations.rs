//! The questions of the last 10 minutes and their answers, in the memory of this process (ARCH33).
//! ponytail: one control plane, and a restart loses them; upgrade path: a table once more than one runs.

use std::{
    collections::VecDeque,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::{Duration, Instant},
};

use jiff::Timestamp;
use supply_chain_httpapi::models::{self, OperationStatus};
use tokio::{sync::watch, task::AbortHandle};
use uuid::Uuid;

use super::{
    answer::{Answer, Range},
    found::Order,
    latency::{Stage, Stages},
    select::Select,
};
use crate::httpapi::cursor;

/// How long an answer can be read.
const LIFETIME: Duration = Duration::from_secs(10 * 60);
/// The most answers held; the oldest goes first.
const MOST: usize = 32;

#[derive(Clone, Debug)]
pub enum Outcome {
    Running,
    Completed,
    /// Why, in plain words.
    Failed(&'static str),
    /// The vulnerability data has no record of the ID: the body of the 422.
    NoRecord(Box<models::Error>),
}

impl Outcome {
    /// The outcome in the log.
    pub fn name(&self) -> &'static str {
        match self {
            Self::Running => "running",
            Self::Completed => "completed",
            Self::Failed(_) => "failed",
            Self::NoRecord(_) => "no_record",
        }
    }
}

#[derive(Debug)]
struct State {
    outcome: Outcome,
    ended_at: Option<Timestamp>,
    answer: Answer,
}

#[derive(Debug)]
pub struct Operation {
    pub id: Uuid,
    text: String,
    kind: &'static str,
    created_at: Timestamp,
    created: Instant,
    state: Mutex<State>,
    ended: watch::Sender<bool>,
    task: Mutex<Option<AbortHandle>>,
    stages: Mutex<Stages>,
}

/// The pages that a reader asks for; None is the first one.
#[derive(Clone, Copy, Debug)]
pub struct Pages<'a> {
    pub findings: Option<&'a str>,
    pub software: Option<&'a str>,
    /// None is the first order, which an answer that is not completed always has.
    pub order: Option<Order>,
    pub limit: usize,
    /// Only the rows of this node, without pages and in the first order.
    pub select: Option<&'a Select>,
}

/// What a reader gets.
#[derive(Debug)]
pub enum Read {
    Answer(Box<models::BlastRadiusQuery>),
    NoRecord(Box<models::Error>),
    BadCursor,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Operation {
    pub fn new(text: String, kind: &'static str, answer: Answer) -> Self {
        Self {
            id: Uuid::now_v7(),
            text,
            kind,
            created_at: Timestamp::now(),
            created: Instant::now(),
            state: Mutex::new(State {
                outcome: Outcome::Running,
                ended_at: None,
                answer,
            }),
            ended: watch::Sender::new(false),
            task: Mutex::new(None),
            stages: Mutex::default(),
        }
    }

    /// Changes the answer; a reader sees all of `change` or nothing.
    pub fn update<T>(&self, change: impl FnOnce(&mut Answer) -> T) -> T {
        change(&mut lock(&self.state).answer)
    }

    /// Waits for `work` and adds its time to `stage`.
    pub async fn time<T>(&self, stage: Stage, work: impl Future<Output = T>) -> T {
        let _timer = Timer {
            operation: self,
            stage,
            started: Instant::now(),
        };
        work.await
    }

    pub fn add(&self, stage: Stage, took: Duration) {
        lock(&self.stages).add(stage, took);
    }

    pub fn stages(&self) -> Stages {
        *lock(&self.stages)
    }

    pub fn end(&self, outcome: Outcome) {
        let mut state = lock(&self.state);
        state.outcome = outcome;
        state.ended_at = Some(Timestamp::now());
        drop(state);
        self.ended.send_replace(true);
    }

    pub fn runs_as(&self, task: AbortHandle) {
        *lock(&self.task) = Some(task);
    }

    /// Returns when the operation has ended, or after `limit`.
    pub async fn wait(&self, limit: Duration) {
        let mut ended = self.ended.subscribe();
        // Late is no error: the answer is then `running`.
        let _ = tokio::time::timeout(limit, ended.wait_for(|ended| *ended)).await;
    }

    /// Where a page of `list` starts; None for a cursor that this answer did not give.
    fn start(&self, list: &str, cursor: Option<&str>, all: i64) -> Option<usize> {
        let Some(cursor) = cursor else {
            return Some(0);
        };
        let (id, of, start): (Uuid, String, usize) = cursor::decode(cursor)?;
        let given = id == self.id && of == list && i64::try_from(start).is_ok_and(|at| at < all);
        given.then_some(start)
    }

    fn page(&self, list: &str, next: Option<usize>, all: i64) -> models::Page {
        let mut page = models::Page::new(all);
        page.next_cursor = next.and_then(|start| cursor::encode(&(self.id, list, start)));
        page
    }

    pub fn read(&self, pages: Pages<'_>) -> Read {
        let state = lock(&self.state);
        let answer = &state.answer;
        let (status, failure) = match &state.outcome {
            Outcome::Running => (OperationStatus::Running, None),
            Outcome::Completed => (OperationStatus::Completed, None),
            Outcome::Failed(reason) => (OperationStatus::Failed, Some((*reason).to_owned())),
            Outcome::NoRecord(body) => return Read::NoRecord(body.clone()),
        };
        let counts = answer.counts();
        let order = (pages.order).filter(|_| status == OperationStatus::Completed);
        let list = order.map_or_else(|| "software".to_owned(), Order::name);
        let range = |list: &str, cursor, all| {
            self.start(list, cursor, all).map(|start| Range {
                start,
                limit: pages.limit,
            })
        };
        // The rows of one node have no pages, so a cursor beside them says nothing.
        let paged = |cursor| pages.select.map_or(cursor, |_| None);
        let (Some(findings), Some(software)) = (
            range("findings", paged(pages.findings), counts.findings),
            range(&list, paged(pages.software), counts.software),
        ) else {
            return Read::BadCursor;
        };
        // What a failed answer did not read never comes.
        let more = |next: Option<usize>, read: usize| {
            next.filter(|next| status != OperationStatus::Failed || *next < read)
        };
        let (findings, next) = answer.findings(findings);
        let next_finding = more(next, answer.findings.len());
        let (software, next) = answer.software(software, order);
        let next_software = more(next, answer.software.len());
        let (findings, software) = match pages.select {
            None => (
                models::BlastRadiusFindingList::new(
                    findings,
                    self.page("findings", next_finding, counts.findings),
                ),
                models::BlastRadiusSoftwareList::new(
                    software,
                    self.page(&list, next_software, counts.software),
                ),
            ),
            Some(select) => {
                let of = answer.selected(select, pages.limit);
                (
                    models::BlastRadiusFindingList::new(
                        of.findings,
                        models::Page::new(of.all_findings),
                    ),
                    models::BlastRadiusSoftwareList::new(
                        of.software,
                        models::Page::new(of.all_software),
                    ),
                )
            }
        };
        let mut query = models::BlastRadiusQuery::new(
            self.id,
            models::BlastRadiusQuestion::new(
                self.text.clone(),
                self.kind.to_owned(),
                answer.ids.clone(),
            ),
            status,
            answer.progress(status == OperationStatus::Completed),
            self.created_at,
            counts.clone(),
            answer.packages(),
            findings,
            software,
            answer.unmatched_places.clone(),
            answer.provenance.clone(),
        );
        query.completed_at = state.ended_at;
        query.checked_at = answer.checked_at;
        query.failure = failure;
        query.vulnerability = answer.vulnerability.clone();
        Read::Answer(Box::new(query))
    }
}

/// Adds its time when it goes, so that a stage of an aborted question counts too.
struct Timer<'a> {
    operation: &'a Operation,
    stage: Stage,
    started: Instant,
}

impl Drop for Timer<'_> {
    fn drop(&mut self) {
        self.operation.add(self.stage, self.started.elapsed());
    }
}

#[derive(Clone, Debug, Default)]
pub struct Operations(Arc<Mutex<VecDeque<Arc<Operation>>>>);

impl Operations {
    /// Holds `operation`; the expired ones and the oldest above the limit go, and their work stops.
    pub fn hold(&self, operation: Arc<Operation>) {
        let mut held = lock(&self.0);
        held.push_back(operation);
        Self::expire(&mut held, Instant::now());
    }

    pub fn find(&self, id: Uuid) -> Option<Arc<Operation>> {
        let mut held = lock(&self.0);
        Self::expire(&mut held, Instant::now());
        held.iter().find(|operation| operation.id == id).cloned()
    }

    fn expire(held: &mut VecDeque<Arc<Operation>>, now: Instant) {
        let old = |operation: &Arc<Operation>| {
            now.saturating_duration_since(operation.created) >= LIFETIME
        };
        while held.len() > MOST || held.front().is_some_and(old) {
            let task = held.pop_front().and_then(|gone| lock(&gone.task).take());
            if let Some(task) = task {
                task.abort();
            }
        }
    }
}

#[cfg(test)]
mod tests;

//! How long questions take (NFR2, Story 6.7): the times of the last 24 hours in the memory of this process,
//! their percentiles against the objective, and the health warning. A restart clears them, as it clears the answers.

use std::{
    collections::VecDeque,
    sync::{Arc, Mutex, PoisonError},
    time::{Duration, Instant},
};

use supply_chain_httpapi::models;

const P50_TARGET: Duration = Duration::from_secs(5);
const P95_TARGET: Duration = Duration::from_secs(30);
/// Every question must take less than this.
const LIMIT: Duration = Duration::from_secs(60);
/// Below this many questions a percentile says too little for a warning.
const ENOUGH: i64 = 20;
const WINDOW: Duration = Duration::from_secs(24 * 60 * 60);
/// The most questions held; the oldest goes first.
const MOST: usize = 1000;

/// A part of the work that is timed on its own; the rest is the details from the
/// tables, a search in the Grype DB and the wait for a turn.
#[derive(Clone, Copy, Debug)]
pub enum Stage {
    /// The Cypher reads.
    Graph,
    /// Coverage, sources and freshness.
    Provenance,
}

/// The time of each stage of one question, added up.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stages {
    pub graph: Duration,
    pub provenance: Duration,
}

impl Stages {
    pub fn add(&mut self, stage: Stage, took: Duration) {
        match stage {
            Stage::Graph => self.graph += took,
            Stage::Provenance => self.provenance += took,
        }
    }
}

/// One question that ended.
#[derive(Clone, Copy, Debug)]
pub struct Took {
    /// From the request until the end, with the wait for a turn.
    pub total: Duration,
    pub stages: Stages,
    pub failed: bool,
}

/// The questions that ended, shared with the storage health. It never holds the text of a question.
#[derive(Clone, Debug, Default)]
pub struct Latency(Arc<Mutex<VecDeque<(Instant, Took)>>>);

impl Latency {
    pub(super) fn record(&self, took: Took) {
        self.record_at(Instant::now(), took);
    }

    pub fn report(&self) -> models::BlastRadiusLatency {
        self.report_at(Instant::now())
    }

    fn record_at(&self, now: Instant, took: Took) {
        let mut held = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        held.push_back((now, took));
        if held.len() > MOST {
            held.pop_front();
        }
    }

    fn report_at(&self, now: Instant) -> models::BlastRadiusLatency {
        let questions: Vec<Took> = {
            let held = self.0.lock().unwrap_or_else(PoisonError::into_inner);
            let recent = held
                .iter()
                .filter(|(ended, _)| now.saturating_duration_since(*ended) < WINDOW);
            recent.map(|(_, took)| *took).collect()
        };
        let failed = questions.iter().filter(|took| took.failed).count();
        let targets = models::BlastRadiusLatencyTargets::new(
            millis(P50_TARGET),
            millis(P95_TARGET),
            millis(LIMIT),
        );
        let mut report =
            models::BlastRadiusLatency::new(count(questions.len()), count(failed), targets);
        let of = |time: fn(&Took) -> Duration, percent| {
            percentile(questions.iter().map(time).collect(), percent).map(millis)
        };
        report.p50_ms = of(|took| took.total, 50);
        report.p95_ms = of(|took| took.total, 95);
        report.longest_ms = of(|took| took.total, 100);
        report.graph_p95_ms = of(|took| took.stages.graph, 95);
        report.provenance_p95_ms = of(|took| took.stages.provenance, 95);
        report
    }
}

/// Why the questions of `report` miss the objective, for the health warning; None when they meet it.
pub fn warning(report: &models::BlastRadiusLatency) -> Option<String> {
    let targets = &report.targets;
    let mut missed = Vec::new();
    if report.failed > 0 {
        missed.push(format!("{} had no answer", report.failed));
    }
    if let Some(longest) = report.longest_ms.filter(|ms| *ms >= targets.longest_ms) {
        missed.push(format!(
            "the longest took {} and each must take less than {}",
            seconds(longest),
            seconds(targets.longest_ms)
        ));
    }
    if report.questions >= ENOUGH {
        for (name, found, target) in [
            ("p50", report.p50_ms, targets.p50_ms),
            ("p95", report.p95_ms, targets.p95_ms),
        ] {
            if let Some(found) = found.filter(|ms| *ms > target) {
                let (found, target) = (seconds(found), seconds(target));
                missed.push(format!("the {name} is {found} and its target is {target}"));
            }
        }
    }
    (!missed.is_empty()).then(|| {
        format!(
            "Exposure questions of the last 24 hours ({}): {}.",
            report.questions,
            missed.join("; ")
        )
    })
}

/// The nearest-rank percentile; None without a time.
fn percentile(mut times: Vec<Duration>, percent: usize) -> Option<Duration> {
    times.sort_unstable();
    let rank = (times.len() * percent).div_ceil(100);
    times.get(rank.checked_sub(1)?).copied()
}

pub fn millis(time: Duration) -> i64 {
    i64::try_from(time.as_millis()).unwrap_or(i64::MAX)
}

fn count(questions: usize) -> i64 {
    i64::try_from(questions).unwrap_or(i64::MAX)
}

/// `5 s` or `31.2 s`; rounded up, so that a time above its target never reads as the target.
fn seconds(ms: i64) -> String {
    let tenths = ms.saturating_add(99) / 100;
    match (tenths / 10, tenths % 10) {
        (whole, 0) => format!("{whole} s"),
        (whole, tenth) => format!("{whole}.{tenth} s"),
    }
}

#[cfg(test)]
mod tests;

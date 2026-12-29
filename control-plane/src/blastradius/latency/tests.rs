//! Unit tests of the latency window: the percentiles, the stages, the age and the number of the questions, and
//! when the warning shows.

use super::*;

const HOUR: Duration = Duration::from_secs(60 * 60);

fn took(ms: u64) -> Took {
    Took {
        total: Duration::from_millis(ms),
        stages: Stages::default(),
        failed: false,
    }
}

/// The report on questions that all ended now.
fn report(questions: impl IntoIterator<Item = Took>) -> models::BlastRadiusLatency {
    let (latency, now) = (Latency::default(), Instant::now());
    for one in questions {
        latency.record_at(now, one);
    }
    latency.report_at(now)
}

#[test]
fn a_new_control_plane_has_the_targets_and_neither_times_nor_a_warning() {
    let none = report([]);
    assert_eq!((none.questions, none.failed), (0, 0));
    let times = [
        none.p50_ms,
        none.p95_ms,
        none.longest_ms,
        none.graph_p95_ms,
        none.provenance_p95_ms,
    ];
    assert_eq!(times, [None; 5]);
    let targets = &none.targets;
    assert_eq!(
        (targets.p50_ms, targets.p95_ms, targets.longest_ms),
        (5_000, 30_000, 60_000)
    );
    assert_eq!(warning(&none), None);
}

#[test]
fn the_percentiles_are_nearest_rank_and_each_stage_has_its_own() {
    let hundred = report((1..=100).rev().map(|n| Took {
        stages: Stages {
            graph: Duration::from_millis(n * 2),
            provenance: Duration::from_millis(n * 3),
        },
        ..took(n * 10)
    }));
    assert_eq!(
        (hundred.p50_ms, hundred.p95_ms, hundred.longest_ms),
        (Some(500), Some(950), Some(1_000))
    );
    assert_eq!(
        (hundred.graph_p95_ms, hundred.provenance_p95_ms),
        (Some(190), Some(285))
    );
    let one = report([took(7)]);
    assert_eq!(
        (one.p50_ms, one.p95_ms, one.longest_ms),
        (Some(7), Some(7), Some(7))
    );
}

#[test]
fn a_percentile_above_its_target_warns_from_20_questions_on() {
    let slow = |questions| warning(&report((0..questions).map(|_| took(6_000))));
    assert_eq!(slow(5), None);
    assert_eq!(slow(19), None);
    assert_eq!(
        slow(20).as_deref(),
        Some("Exposure questions of the last 24 hours (20): the p50 is 6 s and its target is 5 s.")
    );
    // Two of 20 are above the p95 target.
    let tail = |ms| (0..20).map(move |n| took(if n < 18 { 100 } else { ms }));
    assert_eq!(
        warning(&report(tail(31_020))).as_deref(),
        Some(
            "Exposure questions of the last 24 hours (20): the p95 is 31.1 s and its target is 30 s."
        )
    );
    // The targets themselves meet the objective.
    assert_eq!(warning(&report(tail(30_000))), None);
    assert_eq!(warning(&report((0..20).map(|_| took(5_000)))), None);
}

#[test]
fn one_failed_question_or_one_of_60_s_warns_at_once() {
    assert_eq!(warning(&report([took(59_999)])), None);
    for (ms, text) in [(60_000, "60 s"), (61_000, "61 s")] {
        let expected = format!(
            "Exposure questions of the last 24 hours (1): the longest took {text} and each must take less than 60 s."
        );
        assert_eq!(warning(&report([took(ms)])), Some(expected));
    }
    let failed = report([
        took(10),
        Took {
            failed: true,
            ..took(20)
        },
    ]);
    assert_eq!((failed.questions, failed.failed), (2, 1));
    assert_eq!(
        warning(&failed).as_deref(),
        Some("Exposure questions of the last 24 hours (2): 1 had no answer.")
    );
}

#[test]
fn a_question_counts_for_24_hours_and_only_the_newest_1000_are_held() {
    let (latency, start) = (Latency::default(), Instant::now());
    latency.record_at(start, took(61_000));
    latency.record_at(start + 2 * HOUR, took(10));
    let day = 24 * HOUR;
    let before = latency.report_at(start + day - Duration::from_millis(1));
    assert_eq!((before.questions, before.longest_ms), (2, Some(61_000)));
    let after = latency.report_at(start + day);
    assert_eq!((after.questions, after.longest_ms), (1, Some(10)));
    assert_eq!(warning(&after), None);
    assert_eq!(latency.report_at(start + 27 * HOUR).questions, 0);

    let latency = Latency::default();
    latency.record_at(start, took(61_000));
    for _ in 0..999 {
        latency.record_at(start, took(10));
    }
    assert_eq!(latency.report_at(start).longest_ms, Some(61_000));
    latency.record_at(start, took(10));
    let full = latency.report_at(start);
    assert_eq!((full.questions, full.longest_ms), (1_000, Some(10)));
}

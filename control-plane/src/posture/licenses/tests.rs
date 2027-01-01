//! Unit tests of the license coverage in the posture answer (Story 7.1): its gap, source, caveat and backlog, and
//! that an answer without it says nothing of licences.

use super::super::tests::{DB, NOW_US, checked, connected};
use super::*;

fn part(state: &str, url: &str, count: i64) -> GapPart {
    GapPart {
        state: state.to_owned(),
        connection_id: uuid::Uuid::now_v7(),
        url: url.to_owned(),
        count,
    }
}

fn facts(parts: Vec<GapPart>) -> Facts {
    Facts {
        parts,
        versions: vec![Version {
            name: "grant".to_owned(),
            version: "0.8.1".to_owned(),
            count: 5,
            at_us: Some(NOW_US),
        }],
        judging: 0,
    }
}

#[tokio::test]
async fn failed_licences_are_a_gap_after_the_states_and_waiting_ones_keep_checking_active() {
    let mut read = checked(DB, 12);
    read.gaps = vec![part("failed", "https://a.example", 1)];
    read.failing = vec![crate::posture::store::Failing {
        connection_id: uuid::Uuid::now_v7(),
        url: "https://down.example".to_owned(),
        since_us: None,
        count: 1,
    }];
    read.licenses = Some(facts(vec![
        part("done", "https://a.example", 5),
        part("failed", "https://a.example", 1),
        part("failed", "https://b.example", 2),
        part("waiting", "https://a.example", 4),
    ]));
    let posture = connected(&read);
    let kinds: Vec<_> = posture.gaps.iter().map(|gap| gap.kind).collect();
    assert_eq!(
        kinds,
        [
            GapKind::Failed,
            GapKind::LicenseFailed,
            GapKind::Unreachable
        ]
    );
    let gap = &posture.gaps[1];
    let source = gap.source.as_ref().map(|top| (top.url.as_str(), top.count));
    assert_eq!((gap.count, source), (3, Some(("https://b.example", 2))));
    let caveats = &posture.provenance.caveats;
    let caveat = "3 pieces of software have a failed license evaluation.";
    assert!(caveats.iter().any(|one| one == caveat), "{caveats:?}");
    assert_eq!(
        posture.provenance.coverage.licenses,
        Some(models::LicenseCoverage::new(5, 3, 4))
    );
    assert_eq!(posture.checking.licensing, Some(4));
    assert!(posture.checking.active, "nothing else waits");
    assert_eq!(posture.checking.estimate_seconds, Some(60));
    let sources = posture.provenance.sources.iter();
    let grant: Vec<_> = sources.filter(|source| source.name == "grant").collect();
    assert_eq!(grant.len(), 1);
    assert_eq!((grant[0].version.as_str(), grant[0].count), ("0.8.1", 5));
}

#[tokio::test]
async fn licences_that_the_policy_has_not_judged_keep_checking_active() {
    let mut read = checked(DB, 5);
    let mut licenses = facts(vec![part("done", "https://a.example", 5)]);
    licenses.judging = 3;
    read.licenses = Some(licenses);
    let checking = connected(&read).checking;
    assert!(checking.active, "nothing else waits");
    assert_eq!((checking.judging, checking.licensing), (Some(3), None));
}

#[tokio::test]
async fn read_licences_and_an_answer_without_them_add_no_gap() {
    let mut read = checked(DB, 5);
    read.licenses = Some(facts(vec![part("done", "https://a.example", 5)]));
    let posture = connected(&read);
    assert!(posture.gaps.is_empty());
    assert!(!posture.checking.active);
    assert_eq!(posture.checking.licensing, None);
    assert_eq!(posture.checking.judging, None);

    // The provenance of a vulnerability answer has no license facts.
    let without = connected(&checked(DB, 5));
    assert_eq!(without.provenance.coverage.licenses, None);
    let named = |source: &models::ProvenanceSource| source.name == "grant";
    assert!(!without.provenance.sources.iter().any(named));
}

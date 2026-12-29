//! Unit tests of the held operations: how many and how long, the wait, the pages and the progress.

use super::*;
use models::{ArtifactSource, ArtifactState, ArtifactType, ConnectionKind};

use crate::{
    blastradius::{
        found::Found,
        paths::{Contains, Package},
    },
    inventory::Named,
};

fn answer() -> Answer {
    let coverage = models::Coverage::new(5, 5, 5, 0, 0, 0, 0);
    Answer {
        provenance: models::Provenance::new(Vec::new(), coverage, Vec::new(), Vec::new()),
        checked_at: None,
        reported: false,
        total: 5,
        ids: Vec::new(),
        vulnerability: None,
        found: None,
        software: Vec::new(),
        findings: Vec::new(),
        unmatched_places: Vec::new(),
    }
}

fn operation() -> Arc<Operation> {
    Arc::new(Operation::new("lib@1.x".to_owned(), "package", answer()))
}

fn software(id: Uuid) -> models::Artifact {
    let source = ArtifactSource::new(ConnectionKind::Registry, id, "ghcr.io".to_owned());
    let (kind, state) = (ArtifactType::Image, ArtifactState::Checked);
    models::Artifact::new(id, id.to_string(), kind, source, state)
}

fn read(operation: &Operation, software: Option<&str>, limit: usize) -> models::BlastRadiusQuery {
    match operation.read(Pages {
        findings: None,
        software,
        order: None,
        limit,
        select: None,
    }) {
        Read::Answer(answer) => *answer,
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn the_oldest_operation_goes_first_and_its_work_stops() {
    let operations = Operations::default();
    let first = operation();
    let work = tokio::spawn(std::future::pending::<()>());
    first.runs_as(work.abort_handle());
    operations.hold(first.clone());
    let others: Vec<_> = (1..MOST).map(|_| operation()).collect();
    for other in &others {
        operations.hold(other.clone());
    }
    assert!(operations.find(first.id).is_some(), "the 32nd is held too");
    operations.hold(operation());
    assert!(operations.find(first.id).is_none());
    assert!(operations.find(others[0].id).is_some());
    assert!(work.await.unwrap_err().is_cancelled());
}

#[test]
fn an_operation_expires_after_its_lifetime() {
    let one = operation();
    let mut held = VecDeque::from([one.clone()]);
    let ten_minutes = Duration::from_secs(600);
    Operations::expire(
        &mut held,
        one.created + ten_minutes - Duration::from_millis(1),
    );
    assert_eq!(held.len(), 1);
    Operations::expire(&mut held, one.created + ten_minutes);
    assert!(held.is_empty());
}

#[tokio::test]
async fn a_reader_waits_for_the_end_but_not_longer_than_the_limit() {
    let one = operation();
    let limit = Duration::from_millis(50);
    let started = Instant::now();
    one.wait(limit).await;
    assert!(started.elapsed() >= limit);
    let running = read(&one, None, 25);
    assert_eq!(running.status, OperationStatus::Running);
    assert_eq!((running.progress.done, running.progress.total), (0, 5));
    assert_eq!(running.completed_at, None);

    one.end(Outcome::Failed("no reason"));
    let long = Duration::from_secs(60);
    let started = Instant::now();
    one.wait(long).await;
    assert!(started.elapsed() < long);
    let failed = read(&one, None, 25);
    assert_eq!(failed.status, OperationStatus::Failed);
    assert_eq!(failed.failure.as_deref(), Some("no reason"));
}

#[test]
fn a_running_answer_shows_what_is_read_and_its_cursor_stays_valid() {
    let one = operation();
    let ids: Vec<Uuid> = (1..=3).map(Uuid::from_u128).collect();
    let package = Package {
        package_type: "npm".to_owned(),
        name: "lib".to_owned(),
        version: "1.0".to_owned(),
    };
    let paths = ids.iter().map(|id| Contains {
        artifact: *id,
        package: package.clone(),
        vulnerabilities: Vec::new(),
    });
    let named = ids.iter().map(|id| Named {
        id: *id,
        digest: "sha256:0".to_owned(),
    });
    let found = Found::new(
        paths.collect(),
        Vec::new(),
        Vec::new(),
        named.collect(),
        Default::default(),
        true,
    );
    one.update(|answer| {
        answer.found = Some(found.unwrap());
        answer.software.push(software(ids[0]));
    });
    let first = read(&one, None, 2);
    assert_eq!((first.progress.done, first.progress.total), (3, 5));
    assert_eq!((first.counts.software, first.counts.deployed), (3, None));
    assert_eq!(
        (first.software.items.len(), first.software.page.total),
        (1, 3)
    );
    let cursor = first.software.page.next_cursor.unwrap();

    // The next page starts at the first software that was not read, and is empty until it is.
    let waiting = read(&one, Some(&cursor), 2).software;
    assert!(waiting.items.is_empty());
    assert_eq!(waiting.page.next_cursor.as_ref(), Some(&cursor));
    // A failed answer names no page that never comes.
    one.end(Outcome::Failed("no reason"));
    let failed = read(&one, None, 2);
    assert_eq!(failed.software.items.len(), 1);
    assert_eq!(failed.software.page.next_cursor, None);
    one.update(|answer| answer.software.extend([software(ids[1]), software(ids[2])]));
    one.end(Outcome::Completed);
    let last = read(&one, Some(&cursor), 2);
    let names: Vec<Uuid> = last
        .software
        .items
        .iter()
        .map(|item| item.software.id)
        .collect();
    assert_eq!(names, ids[1..]);
    assert_eq!(last.software.page.next_cursor, None);
    assert_eq!(last.progress.done, 5);

    // An answer that is not completed keeps its first order.
    let by_name = Some(Order {
        by: models::BlastRadiusSoftwareSort::Name,
        descending: true,
    });
    let first_name = |operation: &Operation| {
        let pages = Pages {
            findings: None,
            software: None,
            order: by_name,
            limit: 1,
            select: None,
        };
        match operation.read(pages) {
            Read::Answer(answer) => answer.software.items[0].software.id,
            other => panic!("{other:?}"),
        }
    };
    assert_eq!(first_name(&one), ids[2]);
    one.end(Outcome::Running);
    assert_eq!(first_name(&one), ids[0]);
    one.end(Outcome::Completed);

    // A cursor belongs to one list of one answer.
    let bad = |operation: &Operation, findings, software| {
        matches!(
            operation.read(Pages {
                findings,
                software,
                order: None,
                limit: 2,
                select: None,
            }),
            Read::BadCursor
        )
    };
    assert!(bad(&one, Some(cursor.as_str()), None));
    assert!(bad(&operation(), None, Some(cursor.as_str())));
    assert!(bad(&one, None, Some("W10")));
    let beyond = cursor::encode(&(one.id, "software", 3)).unwrap();
    assert!(bad(&one, None, Some(beyond.as_str())));
}

#[tokio::test]
async fn an_operation_adds_up_the_time_of_each_stage() {
    let one = operation();
    let second = Duration::from_secs(1);
    assert_eq!(one.stages(), Stages::default());
    one.add(Stage::Provenance, second);
    let work = std::future::ready("done");
    assert_eq!(one.time(Stage::Graph, work).await, "done");
    one.add(Stage::Graph, second);
    one.add(Stage::Graph, second);
    let Stages { graph, provenance } = one.stages();
    assert_eq!(provenance, second);
    assert!((2 * second..3 * second).contains(&graph), "{graph:?}");

    // A question that newer ones replaced is dropped inside a stage.
    let stuck = one.time(Stage::Provenance, std::future::pending::<()>());
    let limit = Duration::from_millis(50);
    assert!(tokio::time::timeout(limit, stuck).await.is_err());
    assert!(one.stages().provenance >= second + limit);
}

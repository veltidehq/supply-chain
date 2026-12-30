//! The work on one question in its snapshot: the IDs of a vulnerability, the paths of the graph, then the
//! details from the tables, step by step for a reader to see.

use std::collections::HashMap;

use sqlx::PgConnection;
use supply_chain_httpapi::models;
use tokio::sync::OwnedSemaphorePermit;
use uuid::Uuid;

use super::{
    BlastRadius, Error, Snapshot,
    aliases::{Aliases, Record},
    answer::Answer,
    found::Found,
    latency::Stage,
    operations::{Operation, Outcome},
    paths,
    question::{Fingerprint, Question},
    store,
};
use crate::posture::issues;

/// How much one step reads before a reader sees it.
const SOFTWARE_STEP: usize = 500;
/// NOTE: a step of 500 findings costs about as much as one of 50, because both read the findings of the fleet.
const FINDINGS_STEP: usize = 500;

impl BlastRadius {
    pub(super) async fn work(
        &self,
        question: &Question,
        operation: &Operation,
        started: Option<(OwnedSemaphorePermit, Snapshot)>,
    ) -> Result<Outcome, Error> {
        let (_turn, mut snapshot) = match started {
            Some(started) => started,
            None => {
                // The semaphore is never closed, so this gives a permit.
                let turn = self.turns.clone().acquire_owned().await;
                let turn = turn.map_err(|_| sqlx::Error::PoolClosed)?;
                let mut snapshot = self.snapshot().await?;
                let scope = self.scope(&mut snapshot, question);
                let answer = operation.time(Stage::Provenance, scope).await?;
                operation.update(|old| *old = answer);
                (turn, snapshot)
            }
        };
        let sql = &mut *snapshot;
        let graph = Stage::Graph;
        let paths = match question {
            Question::Vulnerability(id) => {
                let Some(keys) = self.keys(sql, id, operation).await? else {
                    let current = self.feeds.current()?.map(|database| database.version);
                    let body = operation.update(|answer| answer.no_record(id, current.as_deref()));
                    return Ok(Outcome::NoRecord(Box::new(body)));
                };
                let paths = paths::of_vulnerabilities(sql, &keys);
                let paths = operation.time(graph, paths).await?;
                self.found(sql, paths, Some(&keys), None, false, operation)
                    .await?
            }
            Question::Package(asked) => {
                let asked = paths::of_package(sql, asked);
                let asked = operation.time(graph, asked).await?;
                if let Some(caveat) = asked.caveat() {
                    operation.update(|answer| answer.caveat(caveat));
                }
                self.found(sql, asked.paths, None, None, true, operation)
                    .await?
            }
            Question::Exact(exact) => {
                let asked = paths::of_exact(sql, exact);
                let asked = operation.time(graph, asked).await?;
                if let Some(caveat) = asked.caveat() {
                    operation.update(|answer| answer.caveat(caveat));
                }
                self.found(sql, asked.paths, None, None, true, operation)
                    .await?
            }
            Question::Digest(Fingerprint { digest, name }) => {
                let ids = self.software.with_digest(sql, digest).await?;
                if ids.is_empty() {
                    let places = self.software.places_of(sql, digest).await?;
                    operation.update(|answer| answer.unmatched(places));
                }
                let paths = operation.time(graph, paths::of_software(sql, &ids)).await?;
                let first = self.software.called(sql, &ids, name.as_deref()).await?;
                let mut found = self
                    .found(sql, paths, None, Some(ids), false, operation)
                    .await?;
                found.put_first(&first);
                found
            }
            Question::Place(place) => {
                let running = operation.time(graph, paths::places(sql)).await?;
                let there = running
                    .into_iter()
                    .filter(|(_, places)| places.iter().any(|one| place.is(one)));
                let ids: Vec<Uuid> = there.map(|(id, _)| id).collect();
                let others = self.unmatched_at(sql, place).await?;
                operation.update(|answer| answer.at_place(ids.is_empty(), &others));
                let paths = operation.time(graph, paths::of_software(sql, &ids)).await?;
                let mut found = self
                    .found(sql, paths, None, Some(ids), false, operation)
                    .await?;
                found.only_at(place);
                found
            }
        };
        if let Some(caveat) = paths.caveat().filter(|_| question.kind() != "package") {
            operation.update(|answer| answer.caveat(caveat));
        }
        self.details(sql, paths, operation).await?;
        if matches!(question, Question::Digest(_) | Question::Place(_)) {
            operation.update(Answer::unchecked);
        }
        snapshot.commit().await?;
        Ok(Outcome::Completed)
    }

    /// The key IDs of the question, and what the sources say about it; None when it is unknown. Grype is
    /// asked only when no finding has the ID (N5 item 2).
    async fn keys(
        &self,
        sql: &mut PgConnection,
        id: &str,
        operation: &Operation,
    ) -> Result<Option<Vec<String>>, Error> {
        let mut aliases = Aliases::new(id);
        let mut keys = aliases.read(sql).await?;
        let mut searched = None;
        if keys.is_empty() {
            let Some(database) = self.feeds.current()? else {
                return Ok(None);
            };
            let Some(found) = self.feeds.search(&database, &aliases.ids()).await? else {
                return Ok(None);
            };
            let record = |ids: &Vec<String>| Record {
                key: None,
                ids: ids.clone(),
            };
            let records: Vec<Record> = found.records.iter().map(record).collect();
            if aliases.join(&records) {
                keys = aliases.read(sql).await?;
            }
            searched = Some((found, database.version));
        }
        let (id, ids) = (aliases.id(), aliases.ids());
        let (asked, others) = aliases.not_covered();
        let stored = match searched {
            Some((found, version)) if keys.is_empty() => issues::Stored {
                description: found.description,
                cvss: Some(serde_json::to_string(&found.cvss).map_err(Error::Path)?),
                retrieved_us: issues::retrieved(sql, &version).await?,
            },
            _ => issues::described_by(sql, &keys, &id).await?,
        };
        let known = issues::vulnerability(sql, &id, &ids, stored.described()).await?;
        operation.update(|answer| {
            answer.not_covered(&asked, &others);
            answer.ids = ids;
            answer.vulnerability = Some(known);
        });
        Ok(Some(keys))
    }

    /// The whole answer as keys. `software` is that of a digest or a place, which is in the answer without a path too.
    async fn found(
        &self,
        sql: &mut PgConnection,
        paths: Vec<paths::Contains>,
        keys: Option<&[String]>,
        software: Option<Vec<Uuid>>,
        bare: bool,
        operation: &Operation,
    ) -> Result<Found, Error> {
        let distinct = |mut ids: Vec<Uuid>| {
            ids.sort();
            ids.dedup();
            ids
        };
        let on_path = distinct(paths.iter().map(|path| path.artifact).collect());
        // Every finding of a vulnerability, so that one without a path is seen.
        let of = match &software {
            Some(ids) => Some(ids.as_slice()),
            None => bare.then_some(on_path.as_slice()),
        };
        if of.is_some_and(<[Uuid]>::is_empty) {
            return Ok(Found::default());
        }
        let mut names: Vec<String> = paths.iter().map(|path| path.package.name.clone()).collect();
        names.sort();
        names.dedup();
        let statuses = store::statuses(sql, of, keys, bare.then_some(&names)).await?;
        let mut groups: Vec<issues::Key> = statuses.iter().map(|one| one.key.clone()).collect();
        groups.sort();
        groups.dedup();
        let groups = issues::ordered(sql, &groups).await?;
        let ids = software.as_ref().unwrap_or(&on_path);
        let named = self.software.named(sql, ids).await?;
        let places = if named.is_empty() {
            HashMap::new()
        } else {
            operation.time(Stage::Graph, paths::places(sql)).await?
        };
        let found = Found::new(paths, statuses, groups, named, places, bare)?;
        // The software of a digest is in the answer without a package too.
        Ok(if software.is_some() {
            found
        } else {
            found.only_with_packages()
        })
    }

    /// Reads the software and then the findings of `found`, each step for a reader to see.
    async fn details(
        &self,
        sql: &mut PgConnection,
        found: Found,
        operation: &Operation,
    ) -> Result<(), Error> {
        let (software, ranked) = (found.software_ids(), found.ranked());
        operation.update(|answer| answer.found = Some(found));
        for step in software.chunks(SOFTWARE_STEP) {
            let items = self.software.items(sql, step).await?;
            let mut items: HashMap<Uuid, models::Artifact> =
                items.into_iter().map(|item| (item.id, item)).collect();
            let ordered: Vec<models::Artifact> = step
                .iter()
                .map(|id| items.remove(id).ok_or(Error::Missing(*id)))
                .collect::<Result<_, _>>()?;
            operation.update(|answer| answer.software.extend(ordered));
        }
        for step in ranked.chunks(FINDINGS_STEP) {
            let groups = issues::groups(sql, step).await?;
            operation.update(|answer| {
                let findings = groups.into_iter();
                answer.findings.extend(
                    findings.map(|(issue, claims)| models::BlastRadiusFinding::new(issue, claims)),
                );
            });
        }
        Ok(())
    }
}

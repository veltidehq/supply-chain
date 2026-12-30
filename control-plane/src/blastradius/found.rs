//! What an answer holds as keys: the paths of the graph joined with the findings of the tables, in the order
//! of the lists; order.rs: another order of the software; selected.rs: the rows of one node; shown.rs: the
//! counts and the contract form.

mod order;
mod selected;
mod shown;

use std::collections::{BTreeSet, HashMap, HashSet};

use supply_chain_httpapi::models::{self, Severity, SeverityGroup, TriageStatus};
use uuid::Uuid;

use super::{
    Error,
    paths::{Contains, Package},
    question::Workload,
    store::Status,
};
use crate::{
    inventory::Named,
    posture::issues::{Key, Listed, Ranked},
};
pub use order::Order;

/// One finding group of the answer.
#[derive(Debug)]
struct Group {
    id: String,
    key: Key,
    group: SeverityGroup,
    severity: Option<Severity>,
    kev: bool,
    listed: Listed,
}

/// The findings on one package in one piece of software, by the index of their group.
type Findings = Vec<(usize, TriageStatus)>;

/// One piece of software of the answer: its packages by their index, with their findings.
#[derive(Debug)]
struct Affected {
    id: Uuid,
    digest: String,
    places: Vec<models::BlastRadiusPlace>,
    packages: Vec<(usize, Findings)>,
}

/// The whole answer in its order, as keys: known before the details are read.
#[derive(Debug, Default)]
pub struct Found {
    packages: Vec<Package>,
    groups: Vec<Group>,
    software: Vec<Affected>,
    /// The findings of the tables, each at one piece of software, that no path reaches.
    without_path: usize,
}

pub fn count(length: usize) -> i64 {
    i64::try_from(length).unwrap_or(i64::MAX)
}

impl Package {
    fn of(key: &Key) -> Self {
        Self {
            package_type: key.package_type.clone(),
            name: key.package_name.clone(),
            version: key.package_version.clone(),
        }
    }
}

impl Found {
    /// Joins the paths of the graph with the findings of the tables. A finding is in the answer only when
    /// both have it; a package without one stays when `bare`. `software` has the order by name, and `ranked`
    /// that of the findings list.
    pub fn new(
        paths: Vec<Contains>,
        statuses: Vec<Status>,
        ranked: Vec<Ranked>,
        software: Vec<Named>,
        mut places: HashMap<Uuid, Vec<models::BlastRadiusPlace>>,
        bare: bool,
    ) -> Result<Self, Error> {
        let mut at: HashMap<(Uuid, Package), HashMap<String, Status>> = HashMap::new();
        for status in statuses {
            at.entry((status.artifact_id, Package::of(&status.key)))
                .or_default()
                .insert(status.key.vulnerability_id.clone(), status);
        }
        let rank: HashMap<Key, (usize, Ranked)> = (0..)
            .zip(ranked)
            .map(|(rank, one)| (one.key.clone(), (rank, one)))
            .collect();
        // Every group of `ranked` that a path reaches, by its rank.
        let mut groups: Vec<Option<Group>> = rank.iter().map(|_| None).collect();
        let mut contained: HashMap<Uuid, Vec<(Package, Findings)>> = HashMap::new();
        // Two key IDs of one question can reach the same package in the same software.
        let mut merged: HashMap<(Uuid, Package), BTreeSet<String>> = HashMap::new();
        // The graph can still have software that left the scope.
        let in_scope: HashSet<Uuid> = software.iter().map(|one| one.id).collect();
        for path in (paths.into_iter()).filter(|path| in_scope.contains(&path.artifact)) {
            let ids = merged.entry((path.artifact, path.package)).or_default();
            ids.extend(path.vulnerabilities);
        }
        for ((artifact, package), vulnerabilities) in merged {
            let mut none = HashMap::new();
            let stored = at
                .get_mut(&(artifact, package.clone()))
                .unwrap_or(&mut none);
            let mut findings = Vec::new();
            for id in &vulnerabilities {
                let Some(Status {
                    id, key, status, ..
                }) = stored.remove(id)
                else {
                    continue;
                };
                let status = status.parse().map_err(Error::Status)?;
                let Some((rank, one)) = rank.get(&key) else {
                    continue;
                };
                if let Some(group) = groups.get_mut(*rank) {
                    findings.push((*rank, status));
                    group.get_or_insert_with(|| Group {
                        id,
                        key,
                        group: one.group,
                        severity: one.severity,
                        kev: one.kev,
                        listed: one.listed.clone(),
                    });
                }
            }
            if bare || !findings.is_empty() {
                findings.sort_by_key(|(rank, _)| *rank);
                contained
                    .entry(artifact)
                    .or_default()
                    .push((package, findings));
            }
        }
        let without_path = at.values().map(HashMap::len).sum();
        // The index of each group without the ranks that no path reaches.
        let mut index = Vec::with_capacity(groups.len());
        let mut kept = 0;
        for group in &groups {
            index.push(kept);
            kept += usize::from(group.is_some());
        }
        let mut packages: Vec<Package> = contained
            .values()
            .flatten()
            .map(|(package, _)| package.clone())
            .collect();
        let order = |a: &Package, b: &Package| {
            (&a.name, &a.version, &a.package_type).cmp(&(&b.name, &b.version, &b.package_type))
        };
        packages.sort_by(order);
        packages.dedup();
        let mut software: Vec<Affected> = software
            .into_iter()
            .map(|Named { id, digest }| {
                let mut inside: Vec<(usize, Findings)> =
                    (contained.remove(&id).unwrap_or_default().into_iter())
                        .filter_map(|(package, findings)| {
                            let at = packages.binary_search_by(|one| order(one, &package)).ok()?;
                            let findings = findings
                                .into_iter()
                                .filter_map(|(rank, status)| Some((*index.get(rank)?, status)));
                            Some((at, findings.collect()))
                        })
                        .collect();
                inside.sort_by_key(|(package, _)| *package);
                let places = places.remove(&id).unwrap_or_default();
                Affected {
                    id,
                    digest,
                    places,
                    packages: inside,
                }
            })
            .collect();
        // Stable, so the order by name stays inside each part.
        software.sort_by_key(|one| one.places.is_empty());
        Ok(Self {
            packages,
            groups: groups.into_iter().flatten().collect(),
            software,
            without_path,
        })
    }

    /// Leaves out software without a package: its paths and its findings do not agree.
    pub fn only_with_packages(mut self) -> Self {
        self.software.retain(|one| !one.packages.is_empty());
        self
    }

    /// Software with the asked name comes before other software with the same digest.
    pub fn put_first(&mut self, ids: &[Uuid]) {
        self.software.sort_by_key(|one| !ids.contains(&one.id));
    }

    /// The answer about a place counts no copy that runs somewhere else.
    pub fn only_at(&mut self, place: &Workload) {
        for one in &mut self.software {
            one.places.retain(|other| place.is(other));
        }
    }

    /// The caveat of the findings that no path reaches, so that a graph that is behind is no silent zero.
    pub fn caveat(&self) -> Option<String> {
        let (findings, them) = match self.without_path {
            0 => return None,
            1 => ("1 finding".to_owned(), "it"),
            count => (format!("{count} findings"), "them"),
        };
        Some(format!(
            "The exposure data does not have {findings} that this answer asks for, so the answer leaves {them} out."
        ))
    }

    /// How many pieces of software and finding groups it has.
    pub fn size(&self) -> (usize, usize) {
        (self.software.len(), self.groups.len())
    }

    pub fn software_ids(&self) -> Vec<Uuid> {
        self.software.iter().map(|one| one.id).collect()
    }

    pub fn ranked(&self) -> Vec<Listed> {
        let groups = self.groups.iter();
        groups.map(|group| group.listed.clone()).collect()
    }
}

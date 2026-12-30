//! The contract form of what an answer holds: its counts, its packages and a page of its software.

use std::collections::{HashMap, HashSet};

use supply_chain_httpapi::models::{self, SeverityGroup, TriageStatus};
use uuid::Uuid;

use super::{Affected, Found, Order, Package, count};

impl Package {
    fn model(&self) -> models::FindingPackage {
        let Self {
            package_type,
            name,
            version,
        } = self.clone();
        models::FindingPackage::new(name, version, package_type)
    }
}

impl Found {
    pub fn counts(&self, reported: bool) -> models::BlastRadiusCounts {
        let of = |group| {
            count(
                (self.groups.iter())
                    .filter(|one| one.group == group)
                    .count(),
            )
        };
        let vulnerabilities: HashSet<&str> = (self.groups.iter())
            .map(|one| one.key.vulnerability_id.as_str())
            .collect();
        let mut counts = models::BlastRadiusCounts::new(
            count(self.software.len()),
            count(self.packages.len()),
            count(vulnerabilities.len()),
            count(self.groups.len()),
            models::SeverityGroupCounts::new(
                of(SeverityGroup::Exploited),
                of(SeverityGroup::Licence),
                of(SeverityGroup::Critical),
                of(SeverityGroup::High),
                of(SeverityGroup::Medium),
                of(SeverityGroup::Low),
                of(SeverityGroup::Negligible),
                of(SeverityGroup::Unrated),
            ),
        );
        if reported {
            let deployed = self.software.iter().filter(|one| !one.places.is_empty());
            let deployed = count(deployed.count());
            // The copies of one digest in two repositories or connections are the same containers.
            let mut seen: HashSet<&str> = HashSet::new();
            let copies = (self.software.iter())
                .filter(|one| seen.insert(one.digest.as_str()))
                .flat_map(|one| &one.places);
            counts.deployed = Some(deployed);
            counts.not_deployed = Some(counts.software - deployed);
            counts.copies = Some(copies.map(|place| place.copies).sum());
            let places: HashSet<_> = (self.software.iter().flat_map(|one| &one.places))
                .map(|place| {
                    (
                        place.cluster_id,
                        &place.namespace,
                        &place.workload_kind,
                        &place.workload_name,
                    )
                })
                .collect();
            counts.places = Some(count(places.len()));
        }
        counts
    }

    pub fn packages(&self) -> Vec<models::BlastRadiusPackage> {
        let mut software = vec![0_i64; self.packages.len()];
        for (package, _) in self.software.iter().flat_map(|one| &one.packages) {
            if let Some(count) = software.get_mut(*package) {
                *count += 1;
            }
        }
        let mut findings: HashMap<Package, i64> = HashMap::new();
        for group in &self.groups {
            *findings.entry(Package::of(&group.key)).or_default() += 1;
        }
        let packages = self.packages.iter().zip(software);
        packages
            .map(|(package, software)| {
                let findings = findings.get(package).copied().unwrap_or(0);
                models::BlastRadiusPackage::new(package.model(), software, findings)
            })
            .collect()
    }

    fn shown(&self, one: &Affected, item: &models::Artifact) -> models::BlastRadiusSoftware {
        let finding = |(at, status): &(usize, TriageStatus)| {
            let group = self.groups.get(*at)?;
            let mut finding = models::BlastRadiusFindingStatus::new(
                group.id.clone(),
                group.key.vulnerability_id.clone(),
                group.group,
                group.kev,
                count(*at + 1),
                *status,
            );
            finding.severity = group.severity;
            Some(finding)
        };
        let packages = one.packages.iter().filter_map(|(package, findings)| {
            Some(models::BlastRadiusSoftwarePackage::new(
                self.packages.get(*package)?.model(),
                findings.iter().filter_map(finding).collect(),
            ))
        });
        let mut item = item.clone();
        // One answer agrees with itself: where software runs comes from the graph.
        if let Some(deployment) = &mut item.deployment {
            let mut clusters: Vec<Uuid> = one.places.iter().map(|place| place.cluster_id).collect();
            clusters.sort();
            clusters.dedup();
            deployment.copies = one.places.iter().map(|place| place.copies).sum();
            deployment.clusters = count(clusters.len());
            deployment.cluster = one.places.first().map(|place| place.cluster.clone());
            if one.places.is_empty() {
                deployment.as_of = None;
            } else {
                deployment.last_deployed_at = None;
            }
        }
        models::BlastRadiusSoftware::new(
            item,
            one.digest.clone(),
            one.places.clone(),
            packages.collect(),
        )
    }

    /// The software at the places `at` of the first order that is read, `limit` at most.
    pub fn at(
        &self,
        at: &[usize],
        items: &[models::Artifact],
        limit: usize,
    ) -> Vec<models::BlastRadiusSoftware> {
        (at.iter())
            .filter_map(|at| Some(self.shown(self.software.get(*at)?, items.get(*at)?)))
            .take(limit)
            .collect()
    }

    /// The software of `items`, which are the details of the first ones, in `order` from `start`; `limit` at
    /// most. None is the first order.
    pub fn software(
        &self,
        items: &[models::Artifact],
        order: Option<Order>,
        start: usize,
        limit: usize,
    ) -> Vec<models::BlastRadiusSoftware> {
        let read = self.software.iter().zip(items);
        let shown = |(one, item)| self.shown(one, item);
        match order {
            None => read.skip(start).take(limit).map(shown).collect(),
            Some(order) => {
                let mut read: Vec<_> = read.collect();
                order.sort(self, &mut read);
                read.into_iter()
                    .skip(start)
                    .take(limit)
                    .map(shown)
                    .collect()
            }
        }
    }
}

//! Which findings and which software of an answer one node has (Story 6.6), by their index in the first order.

use supply_chain_httpapi::models;

use super::{super::select::Select, Affected, Found, Group, Package};
use crate::blastradius::question::Question;

impl Found {
    /// The groups and the software of `select`. `aliased` says whether the group at an index has an ID as an
    /// alias; `items` are the details of the software that is read.
    pub fn selected(
        &self,
        select: &Select,
        items: &[models::Artifact],
        aliased: impl Fn(usize, &str) -> bool,
    ) -> (Vec<usize>, Vec<usize>) {
        match select {
            Select::Software(id) => (Vec::new(), self.software_at(|one| one.id == *id)),
            Select::Finding(id) => (self.groups_at(|_, group| group.id == *id), Vec::new()),
            Select::Of(Question::Vulnerability(id)) => {
                let groups = self.groups_at(|at, group| {
                    group.key.vulnerability_id.eq_ignore_ascii_case(id) || aliased(at, id)
                });
                let has = |(group, _): &(usize, _)| groups.contains(group);
                let software = self.software_at(|one| {
                    (one.packages.iter()).any(|(_, findings)| findings.iter().any(has))
                });
                (groups, software)
            }
            Select::Of(Question::Package(asked)) => self.of_package(|one| {
                asked.names(&one.name, &one.package_type) && asked.covers(&one.version)
            }),
            Select::Of(Question::Exact(exact)) => {
                self.of_package(|one| exact.is(&one.name, &one.version, &one.package_type))
            }
            Select::Of(Question::Digest(asked)) => {
                let mut software = self.software_at(|one| one.digest == asked.digest);
                let named =
                    |at: &usize| items.get(*at).map(|item| &item.name) == asked.name.as_ref();
                software.sort_by_key(|at| !named(at));
                (Vec::new(), software)
            }
            Select::Of(Question::Place(place)) => {
                let there = |one: &Affected| one.places.iter().any(|other| place.is(other));
                (Vec::new(), self.software_at(there))
            }
        }
    }

    fn of_package(&self, is: impl Fn(&Package) -> bool) -> (Vec<usize>, Vec<usize>) {
        let packages: Vec<bool> = self.packages.iter().map(&is).collect();
        let has = |at: usize| packages.get(at).copied().unwrap_or(false);
        (
            self.groups_at(|_, group| is(&Package::of(&group.key))),
            self.software_at(|one| one.packages.iter().any(|(package, _)| has(*package))),
        )
    }

    fn groups_at(&self, is: impl Fn(usize, &Group) -> bool) -> Vec<usize> {
        (self.groups.iter().enumerate())
            .filter(|(at, group)| is(*at, group))
            .map(|(at, _)| at)
            .collect()
    }

    fn software_at(&self, is: impl Fn(&Affected) -> bool) -> Vec<usize> {
        (self.software.iter().enumerate())
            .filter(|(_, one)| is(one))
            .map(|(at, _)| at)
            .collect()
    }
}

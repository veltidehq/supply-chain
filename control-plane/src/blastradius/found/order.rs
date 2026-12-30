//! The order of the software that a reader asks for. The whole answer is in memory, so each page sorts it.
//! ponytail: 3,000 rows for each request; upgrade path: keep the permutation with the operation.

use std::cmp::{Ordering, Reverse};

use supply_chain_httpapi::models::{self, BlastRadiusSoftwareSort as By, Severity, TriageStatus};

use super::{Affected, Found};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Order {
    pub by: By,
    pub descending: bool,
}

/// A part of a version: a number sorts as a number, so 2.9 is before 2.10.
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Part {
    Text(String),
    Number(u64),
}

/// What one piece of software is sorted by; an answer has one kind only.
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Value<'a> {
    Name(String),
    Version(Vec<Part>),
    Deployed(bool),
    Place(&'a str, &'a str, &'a str),
    Copies(i64),
    /// Whether a finding is actively exploited, then the highest severity: the worst one is the highest value.
    Severity(bool, Reverse<Severity>),
    /// The most that waits for a review is the lowest value: none, a part or all of it reviewed.
    Review(u8, TriageStatus),
}

type Item<'a> = (&'a Affected, &'a models::Artifact);

impl Order {
    /// What a cursor names, so that it belongs to one order.
    pub fn name(self) -> String {
        let direction = if self.descending {
            "descending"
        } else {
            "ascending"
        };
        format!("software {} {direction}", self.by)
    }

    /// Sorts `items`, which have the first order; that order stays among equal ones.
    pub(super) fn sort(self, found: &Found, items: &mut Vec<Item<'_>>) {
        let mut keyed: Vec<(Option<Value<'_>>, Item<'_>)> = (items.drain(..))
            .map(|item| (self.value(found, item), item))
            .collect();
        keyed.sort_by(|(a, _), (b, _)| self.compare(a.as_ref(), b.as_ref()));
        items.extend(keyed.into_iter().map(|(_, item)| item));
    }

    /// Software without a value is last in both directions.
    fn compare(self, a: Option<&Value<'_>>, b: Option<&Value<'_>>) -> Ordering {
        match (a, b) {
            (Some(a), Some(b)) if self.descending => b.cmp(a),
            (Some(a), Some(b)) => a.cmp(b),
            (None, None) => Ordering::Equal,
            (None, Some(_)) => Ordering::Greater,
            (Some(_), None) => Ordering::Less,
        }
    }

    fn value<'a>(self, found: &Found, (one, item): Item<'a>) -> Option<Value<'a>> {
        let findings = || one.packages.iter().flat_map(|(_, findings)| findings);
        match self.by {
            By::Name => Some(Value::Name(item.name.to_lowercase())),
            By::Version => item
                .version
                .as_deref()
                .map(|text| Value::Version(parts(text))),
            By::Deployed => Some(Value::Deployed(!one.places.is_empty())),
            By::Place => (one.places.first())
                .map(|place| Value::Place(&place.cluster, &place.namespace, &place.workload_name)),
            By::Copies => Some(Value::Copies(
                one.places.iter().map(|place| place.copies).sum(),
            )),
            By::Severity => {
                let groups = || findings().filter_map(|(group, _)| found.groups.get(*group));
                let worst = groups().filter_map(|group| group.severity).min()?;
                Some(Value::Severity(
                    groups().any(|group| group.kev),
                    Reverse(worst),
                ))
            }
            By::Review => {
                let lowest = findings().map(|(_, status)| *status).min()?;
                let waits = |status: &TriageStatus| *status == TriageStatus::Untriaged;
                let reviewed = match findings().filter(|(_, status)| waits(status)).count() {
                    0 => 2,
                    some if some == findings().count() => 0,
                    _ => 1,
                };
                Some(Value::Review(reviewed, lowest))
            }
        }
    }
}

/// The runs of digits and of letters, without a leading `v`, so `v9` is before `v10` and `rc9` before `rc10`.
fn parts(version: &str) -> Vec<Part> {
    let lower = version.to_lowercase();
    let lower = lower
        .strip_prefix('v')
        .filter(|rest| rest.starts_with(|c: char| c.is_ascii_digit()))
        .unwrap_or(&lower);
    let kind = |c: char| (c.is_ascii_digit(), c.is_alphabetic());
    let mut runs: Vec<String> = Vec::new();
    let mut last = None;
    for c in lower.chars() {
        let same = last == Some(kind(c));
        last = Some(kind(c));
        if !c.is_alphanumeric() {
            continue;
        }
        match runs.last_mut().filter(|_| same) {
            Some(run) => run.push(c),
            None => runs.push(c.to_string()),
        }
    }
    runs.into_iter()
        .map(|run| run.parse().map_or(Part::Text(run), Part::Number))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_version_sorts_by_its_numbers() {
        let mut versions = ["2.10.0", "2.9.1", "latest", "2.9", "2.9.1-rc1"];
        versions.sort_by_key(|version| parts(version));
        assert_eq!(versions, ["latest", "2.9", "2.9.1", "2.9.1-rc1", "2.10.0"]);
        let mut tags = ["v10.0", "3.20-alpine10", "v9.0", "3.20-alpine9"];
        tags.sort_by_key(|tag| parts(tag));
        assert_eq!(tags, ["3.20-alpine9", "3.20-alpine10", "v9.0", "v10.0"]);
    }

    #[test]
    fn software_without_a_value_is_last_in_both_directions() {
        let (one, two) = (Value::Copies(1), Value::Copies(2));
        for descending in [false, true] {
            let order = Order {
                by: By::Copies,
                descending,
            };
            assert_eq!(order.compare(None, Some(&one)), Ordering::Greater);
            assert_eq!(order.compare(Some(&one), None), Ordering::Less);
            assert_eq!(order.compare(Some(&one), Some(&two)).is_gt(), descending);
        }
    }
}

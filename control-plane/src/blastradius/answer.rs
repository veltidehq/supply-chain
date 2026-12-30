//! An answer as it grows: its progress, one page of its findings and of its software, and the caveats and
//! the error that only a blast-radius answer has.

use jiff::Timestamp;
use serde_json::{Value, json};
use supply_chain_httpapi::{
    models::{self, ArtifactState},
    types::Object,
};

use super::{
    found::{Found, Order, count},
    select::Select,
};
use crate::{httpapi::error_body, inventory::MOST_LOCATIONS};

#[derive(Debug)]
pub struct Answer {
    pub provenance: models::Provenance,
    pub checked_at: Option<Timestamp>,
    /// Any cluster agent has reported, so the answer says where software runs.
    pub reported: bool,
    /// The software that the question can cover.
    pub total: i64,
    pub ids: Vec<String>,
    pub vulnerability: Option<models::BlastRadiusVulnerability>,
    /// None until the paths are read.
    pub found: Option<Found>,
    /// The details that are read so far, in the order of `found`.
    pub software: Vec<models::Artifact>,
    pub findings: Vec<models::BlastRadiusFinding>,
    pub unmatched_places: Vec<models::BlastRadiusPlace>,
}

/// The rows of one node.
#[derive(Debug, Default)]
pub struct Selected {
    pub findings: Vec<models::BlastRadiusFinding>,
    pub all_findings: i64,
    pub software: Vec<models::BlastRadiusSoftware>,
    pub all_software: i64,
}

/// The containers of one name and image that run at a place and match no software in scope.
#[derive(Debug, sqlx::FromRow)]
pub struct Unmatched {
    pub container: String,
    pub image: String,
    pub copies: i64,
}

/// How many of them a caveat names.
const NAMED: usize = 5;

/// "4 containers there match no software in scope, so …: proxy (docker.io/envoy:1.2)."
fn unmatched_there(others: &[Unmatched]) -> Option<String> {
    let all: i64 = others.iter().map(|one| one.copies).sum();
    let (match_none, is_in) = match all {
        0 => return None,
        1 => ("1 container there matches".to_owned(), "it"),
        _ => (format!("{all} containers there match"), "them"),
    };
    let named: Vec<String> = (others.iter().take(NAMED))
        .map(|one| format!("{} ({})", one.container, one.image))
        .collect();
    let more = match others.len().saturating_sub(NAMED) {
        0 => String::new(),
        more => format!(" and {more} more"),
    };
    Some(format!(
        "{match_none} no software in scope, so what is in {is_in} is not known: {}{more}.",
        named.join(", ")
    ))
}

/// How many CVEs of an advisory its caveat names.
const NAMED_CVES: usize = 20;

/// "The records about ELSA-2021-5206 name vulnerabilities that this answer does not cover: …"
/// NOTE: the web app finds this caveat by "that this answer does not cover:" (`lib/exposure/answer.ts`).
fn advisory(id: &str, cves: &[String]) -> Option<String> {
    let named = cves.iter().take(NAMED_CVES).cloned().collect::<Vec<_>>();
    let more = match cves.len().saturating_sub(NAMED_CVES) {
        0 => String::new(),
        more => format!(" and {more} more"),
    };
    let (what, them, each) = match cves.len() {
        0 => return None,
        1 => ("a vulnerability", "it", "it"),
        _ => ("vulnerabilities", "them", "each one"),
    };
    Some(format!(
        "The records about {id} name {what} that this answer does not cover: {}{more}. Other software can \
         have {them}, so ask about {each} too.",
        named.join(", ")
    ))
}

/// The part of a list that a response has.
#[derive(Clone, Copy, Debug)]
pub struct Range {
    pub start: usize,
    pub limit: usize,
}

impl Answer {
    pub fn counts(&self) -> models::BlastRadiusCounts {
        let none = Found::default();
        self.found.as_ref().unwrap_or(&none).counts(self.reported)
    }

    pub fn packages(&self) -> Vec<models::BlastRadiusPackage> {
        self.found.as_ref().map(Found::packages).unwrap_or_default()
    }

    /// The total without the affected software that is not read yet; nothing is done before the paths.
    pub fn progress(&self, completed: bool) -> models::OperationProgress {
        let done = match &self.found {
            _ if completed => self.total,
            None => 0,
            Some(found) => {
                let waiting = found.size().0.saturating_sub(self.software.len());
                (self.total - count(waiting)).max(0)
            }
        };
        models::OperationProgress::new(done, self.total)
    }

    /// The software of `range` in `order` that is read, and where the next page starts.
    pub fn software(
        &self,
        range: Range,
        order: Option<Order>,
    ) -> (Vec<models::BlastRadiusSoftware>, Option<usize>) {
        let Some(found) = &self.found else {
            return (Vec::new(), None);
        };
        let items = found.software(&self.software, order, range.start, range.limit);
        let next = range.start + items.len();
        (items, (next < found.size().0).then_some(next))
    }

    pub fn findings(&self, range: Range) -> (Vec<models::BlastRadiusFinding>, Option<usize>) {
        let page = self.findings.iter().skip(range.start).take(range.limit);
        let items: Vec<_> = page.cloned().collect();
        let next = range.start + items.len();
        let all = self.found.as_ref().map_or(0, |found| found.size().1);
        (items, (next < all).then_some(next))
    }

    /// The first `limit` findings and software of the node `select` that are read, in the order of the answer,
    /// and how many of each it has.
    pub fn selected(&self, select: &Select, limit: usize) -> Selected {
        let aliased = |at: usize, id: &str| {
            let details = (self.findings.get(at)).and_then(|one| one.issue.details.as_ref());
            details.is_some_and(|details| {
                let mut aliases = details.aliases.iter();
                aliases.any(|alias| alias.eq_ignore_ascii_case(id))
            })
        };
        let Some(found) = &self.found else {
            return Selected::default();
        };
        let (groups, software) = found.selected(select, &self.software, aliased);
        let findings = groups.iter().filter_map(|at| self.findings.get(*at));
        Selected {
            findings: findings.take(limit).cloned().collect(),
            all_findings: count(groups.len()),
            software: found.at(&software, &self.software, limit),
            all_software: count(software.len()),
        }
    }

    pub fn caveat(&mut self, caveat: String) {
        self.provenance.caveats.push(caveat);
    }

    /// The caveat of an advisory for several CVEs: a zero about it is no zero about them.
    pub fn not_covered(&mut self, id: &str, cves: &[String]) {
        self.provenance.caveats.extend(advisory(id, cves));
    }

    /// The caveats of a place: whether software in scope runs there, and the containers that match none.
    pub fn at_place(&mut self, nothing: bool, others: &[Unmatched]) {
        if nothing && self.reported {
            self.caveat("No software in scope runs at this place now.".to_owned());
        }
        self.provenance.caveats.extend(unmatched_there(others));
    }

    /// The caveats of software that has the asked digest or runs at the asked place and is not checked, so it
    /// shows no findings.
    pub fn unchecked(&mut self) {
        let caveats: Vec<String> = (self.software.iter())
            .filter_map(|item| {
                let why = match item.state {
                    ArtifactState::Checked => return None,
                    ArtifactState::Waiting => "is not checked yet",
                    ArtifactState::Failed => "is not checked, because its last check failed",
                    ArtifactState::Unsupported => "is of a type that cannot be checked",
                    ArtifactState::NoDatabase => {
                        "is not checked, because no vulnerability data is loaded"
                    }
                };
                Some(format!(
                    "{} {why}, so its findings are not known.",
                    item.name
                ))
            })
            .collect();
        self.provenance.caveats.extend(caveats);
    }

    /// The caveat of a digest that no software in scope has: whether it runs all the same.
    pub fn unmatched(&mut self, places: Vec<models::BlastRadiusPlace>) {
        let runs = match (self.reported, places.len()) {
            (false, _) => "",
            (true, 0) => " No connected cluster runs it now.",
            (true, _) => " A cluster runs it, so what runs there is not checked.",
        };
        self.caveat(format!("No software in scope has this digest.{runs}"));
        if places.len() >= MOST_LOCATIONS {
            self.caveat(format!(
                "Only the first {MOST_LOCATIONS} places that run it are listed."
            ));
        }
        self.unmatched_places = places;
    }

    /// The 422 of an ID without a record, with the versions and the age of the feeds (AC 6).
    pub fn no_record(&self, id: &str, db_version: Option<&str>) -> models::Error {
        let message = match db_version {
            Some(_) => format!("The vulnerability data has no record of {id}."),
            None => format!("No vulnerability data is loaded yet, so nothing is known about {id}."),
        };
        let mut body = error_body("no_vulnerability_record", &message);
        let feeds = self.provenance.sources.iter().filter(|source| {
            !matches!(source.name.as_str(), "syft" | "grype") && source.current != Some(false)
        });
        let details: [(&str, Value); 4] = [
            ("id", json!(id)),
            ("db_version", json!(db_version)),
            ("sources", json!(feeds.collect::<Vec<_>>())),
            ("freshness", json!(self.provenance.freshness)),
        ];
        let details = details.map(|(name, value)| (name.to_owned(), Object(value)));
        body.error.details = Some(details.into_iter().collect());
        body
    }
}

#[cfg(test)]
mod tests;

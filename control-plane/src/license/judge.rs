//! The pure judgement of the licences of one package by a policy (Story 7.3): the most exact entry wins, `AND` takes
//! the strictest part and `OR` the least strict one.

use std::{cmp::Reverse, collections::HashSet};

use supply_chain_httpapi::models::LicenseTreatment;

use super::{
    PackageLicense,
    policy::{
        Rules,
        normal::{self, Node, Normal},
    },
};

/// What made a result; of equal results, the later one here is the one that shows.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Rule {
    Allowed,
    Unknown,
    Unlisted,
    Denied,
}

impl Rule {
    pub fn name(self) -> &'static str {
        match self {
            Self::Allowed => "allowed",
            Self::Unknown => "unknown",
            Self::Unlisted => "unlisted",
            Self::Denied => "denied",
        }
    }
}

/// One violation or warning of a package.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Found {
    /// Never `ignore`.
    pub treatment: LicenseTreatment,
    /// The stored value; `""` for the unknown licences of the package.
    pub license: String,
    pub rule: Rule,
    /// The deny entry, or the licence on neither list; None for `Unknown`.
    pub rule_license: Option<String>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Judged {
    pub found: Vec<Found>,
    /// A licence of the package is unknown, whatever the policy does with it.
    pub unknown: bool,
}

/// The result of one value, or of one part of it.
struct Verdict {
    treatment: LicenseTreatment,
    rule: Rule,
    license: Option<String>,
    unknown: bool,
}

const fn strictness(treatment: LicenseTreatment) -> u8 {
    match treatment {
        LicenseTreatment::Ignore => 0,
        LicenseTreatment::Warning => 1,
        LicenseTreatment::Violation => 2,
    }
}

pub struct Judge<'a> {
    rules: &'a Rules,
    allow: HashSet<&'a str>,
    deny: HashSet<&'a str>,
}

impl<'a> Judge<'a> {
    pub fn new(rules: &'a Rules) -> Self {
        Self {
            rules,
            allow: rules.allow.iter().map(String::as_str).collect(),
            deny: rules.deny.iter().map(String::as_str).collect(),
        }
    }

    /// Each licence of a package applies, so each is judged alone; none at all is unknown.
    pub fn package(&self, licenses: &[PackageLicense]) -> Judged {
        let mut verdicts: Vec<(&str, Verdict)> = licenses
            .iter()
            .map(|license| (license.value.as_str(), self.value(license)))
            .collect();
        if verdicts.is_empty() {
            verdicts.push(("", self.unknown()));
        }
        let unknown = verdicts.iter().any(|(_, verdict)| verdict.unknown);
        let mut found: Vec<Found> = Vec::new();
        for (value, verdict) in verdicts {
            let of_unknown = verdict.rule == Rule::Unknown;
            if verdict.treatment == LicenseTreatment::Ignore
                || (of_unknown && found.iter().any(|found| found.rule == Rule::Unknown))
            {
                continue;
            }
            found.push(Found {
                treatment: verdict.treatment,
                license: if of_unknown { "" } else { value }.to_owned(),
                rule: verdict.rule,
                rule_license: verdict.license,
            });
        }
        Judged { found, unknown }
    }

    fn value(&self, license: &PackageLicense) -> Verdict {
        match normal::stored(&license.value) {
            Some(expression) => self.part(&expression, license.spdx),
            // NOTE: Grant's SPDX list can be newer than the one here, so what it knows is known.
            None if license.spdx => self.unlisted(&license.value),
            None => self.unknown(),
        }
    }

    fn part(&self, part: &Normal, spdx: bool) -> Verdict {
        if let Some(verdict) = self.entry(&part.text) {
            return verdict;
        }
        let (Node::And(parts) | Node::Or(parts)) = &part.node else {
            return self.license(part, spdx);
        };
        let verdicts: Vec<Verdict> = parts.iter().map(|part| self.part(part, spdx)).collect();
        let unknown = verdicts.iter().any(|verdict| verdict.unknown);
        let strict = |verdict: &Verdict| strictness(verdict.treatment);
        let chosen = if matches!(part.node, Node::And(_)) {
            (verdicts.into_iter()).max_by_key(|verdict| (strict(verdict), verdict.rule))
        } else {
            (verdicts.into_iter()).min_by_key(|verdict| (strict(verdict), Reverse(verdict.rule)))
        };
        // An expression always has parts.
        let chosen = chosen.unwrap_or_else(|| self.unknown());
        Verdict { unknown, ..chosen }
    }

    /// One licence that has no entry with its exception.
    fn license(&self, license: &Normal, spdx: bool) -> Verdict {
        let (plain, listed) = match &license.node {
            Node::License { plain, listed } => (plain.as_deref(), *listed),
            Node::And(_) | Node::Or(_) => (None, false),
        };
        if let Some(verdict) = plain.and_then(|plain| self.entry(plain)) {
            verdict
        } else if spdx || listed {
            self.unlisted(&license.text)
        } else {
            self.unknown()
        }
    }

    /// The result of the entry for exactly `text`.
    fn entry(&self, text: &str) -> Option<Verdict> {
        let (treatment, rule) = if self.deny.contains(text) {
            (LicenseTreatment::Violation, Rule::Denied)
        } else if self.allow.contains(text) {
            (LicenseTreatment::Ignore, Rule::Allowed)
        } else {
            return None;
        };
        Some(Verdict {
            treatment,
            rule,
            license: Some(text.to_owned()),
            unknown: false,
        })
    }

    fn unlisted(&self, license: &str) -> Verdict {
        Verdict {
            treatment: self.rules.unlisted,
            rule: Rule::Unlisted,
            license: Some(license.to_owned()),
            unknown: false,
        }
    }

    fn unknown(&self) -> Verdict {
        Verdict {
            treatment: self.rules.unknown,
            rule: Rule::Unknown,
            license: None,
            unknown: true,
        }
    }
}

#[cfg(test)]
mod tests;

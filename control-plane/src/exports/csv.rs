//! The CSV form (RFC 4180, UTF-8 with a byte order mark): the facts first, so that a spreadsheet shows the caveats
//! before the numbers, then an empty line, the header with technical names and the rows.

use std::collections::BTreeSet;

use supply_chain_httpapi::models::{self, ArtifactState, Severity};

use super::{
    store::Record,
    view::{Rows, View},
    words,
};

const AFFECTED: [&str; 12] = [
    "software",
    "version",
    "digest",
    "state",
    "deployed",
    "copies",
    "places",
    "packages",
    "vulnerabilities",
    "severity",
    "kev",
    "triage_status",
];
const FINDINGS: [&str; 18] = [
    "vulnerability",
    "aliases",
    "package",
    "version",
    "package_type",
    "purl",
    "group",
    "severity",
    "kev",
    "cvss",
    "cvss_version",
    "fix_state",
    "fix_versions",
    "triage_status",
    "places",
    "places_with_other_status",
    "first_place",
    "sources",
];
const SOFTWARE: [&str; 11] = [
    "software",
    "version",
    "type",
    "source",
    "state",
    "findings",
    "packages",
    "deployed",
    "copies",
    "clusters",
    "last_deployed_at",
];

pub fn file(view: &View, record: &Record) -> Vec<u8> {
    let mut out = "\u{feff}".to_owned();
    for (name, value) in facts(view, record) {
        line(&mut out, &[name.to_owned(), value]);
    }
    out.push_str("\r\n");
    let header = |out: &mut String, names: &[&str]| {
        line(
            out,
            &names
                .iter()
                .map(|&name| name.to_owned())
                .collect::<Vec<_>>(),
        );
    };
    // Without the list of exploited vulnerabilities, nobody knows that one is not on it.
    let listed = view.provenance.sources.iter().any(|one| one.name == "kev");
    match &view.rows {
        Rows::Affected { items, reported } => {
            header(&mut out, &AFFECTED);
            for one in items {
                line(&mut out, &affected(one, *reported, listed));
            }
        }
        Rows::Inside(items) => {
            header(&mut out, &FINDINGS);
            for one in items {
                line(&mut out, &finding(&one.issue, listed));
            }
        }
        Rows::Findings(items) => {
            header(&mut out, &FINDINGS);
            for one in items {
                line(&mut out, &finding(one, listed));
            }
        }
        Rows::Software { items, reported } => {
            header(&mut out, &SOFTWARE);
            for one in items {
                line(&mut out, &software(one, *reported));
            }
        }
    }
    out.into_bytes()
}

fn facts(view: &View, record: &Record) -> Vec<(&'static str, String)> {
    let mut facts = view.facts.clone();
    if let Some(at) = view.checked_at {
        facts.push(("Last checked", at.to_string()));
    }
    facts.push((
        "Exported",
        format!("{} by {}", record.created_at, record.created_by),
    ));
    facts.push(("Export ID", record.id.to_string()));
    facts.push(("Coverage", words::coverage(&view.provenance.coverage)));
    for source in &view.provenance.sources {
        let of = format!("{} {}", source.name, source.version);
        let at = source.at.map(|at| format!(" of {at}")).unwrap_or_default();
        facts.push(("Source", format!("{of}{at}")));
    }
    for caveat in &view.provenance.caveats {
        facts.push(("Caveat", caveat.clone()));
    }
    facts
}

/// One record. A spreadsheet runs a cell that starts like a formula, so such a cell gets a leading `'`.
fn line(out: &mut String, cells: &[String]) {
    for (at, cell) in cells.iter().enumerate() {
        if at > 0 {
            out.push(',');
        }
        let runs = cell.starts_with(['=', '+', '-', '@', '\t', '\r']);
        let quoted = cell.contains(['"', ',', '\r', '\n']);
        let safe = if runs { "'" } else { "" };
        if quoted {
            out.push('"');
            out.push_str(safe);
            out.push_str(&cell.replace('"', "\"\""));
            out.push('"');
        } else {
            out.push_str(safe);
            out.push_str(cell);
        }
    }
    out.push_str("\r\n");
}

/// The values one time each, in their first order.
fn distinct(values: impl Iterator<Item = String>) -> String {
    let mut seen = BTreeSet::new();
    let kept: Vec<String> = values.filter(|value| seen.insert(value.clone())).collect();
    kept.join("; ")
}

/// `value` when it is known, else an empty cell: unknown is never a "no" or a zero.
fn known(is: bool, value: impl ToString) -> String {
    if is { value.to_string() } else { String::new() }
}

fn affected(one: &models::BlastRadiusSoftware, reported: bool, listed: bool) -> Vec<String> {
    // In the order of the answer, not of the package names.
    let mut found: Vec<_> = (one.packages.iter())
        .flat_map(|package| &package.findings)
        .collect();
    found.sort_by_key(|finding| finding.position);
    let findings = || found.iter();
    let worst: Option<Severity> = findings().filter_map(|finding| finding.severity).min();
    let places = one.places.iter().map(words::place);
    let kev = findings().any(|finding| finding.kev);
    let checked = one.software.state == ArtifactState::Checked;
    let packages =
        (one.packages.iter()).map(|one| format!("{}@{}", one.package.name, one.package.version));
    let copies: i64 = one.places.iter().map(|place| place.copies).sum();
    vec![
        one.software.name.clone(),
        one.software.version.clone().unwrap_or_default(),
        one.digest.clone(),
        one.software.state.to_string(),
        known(reported, !one.places.is_empty()),
        known(reported, copies),
        places.collect::<Vec<_>>().join("; "),
        distinct(packages),
        distinct(findings().map(|finding| finding.vulnerability_id.clone())),
        worst
            .map(|severity| severity.to_string())
            .unwrap_or_default(),
        known(kev || (listed && checked), kev),
        distinct(findings().map(|finding| finding.status.to_string())),
    ]
}

fn finding(one: &models::FindingGroup, listed: bool) -> Vec<String> {
    let details = one.details.as_ref();
    let cvss = details.and_then(|details| details.cvss.as_ref()?.first());
    let status = one.artifact_status.unwrap_or(one.triage_status);
    let first = &one.first_place;
    let place = [Some(first.name.as_str()), first.version.as_deref()];
    vec![
        one.vulnerability_id.clone(),
        details.map_or_else(String::new, |details| details.aliases.join("; ")),
        one.package.name.clone(),
        one.package.version.clone(),
        one.package.r_type.clone(),
        one.package.purl.clone().unwrap_or_default(),
        one.group.to_string(),
        one.severity
            .map(|severity| severity.to_string())
            .unwrap_or_default(),
        known(one.kev || listed, one.kev),
        cvss.map(|cvss| cvss.base_score.to_string())
            .unwrap_or_default(),
        cvss.map(|cvss| cvss.version.clone()).unwrap_or_default(),
        one.fix.state.clone(),
        one.fix.versions.join("; "),
        status.to_string(),
        one.places.to_string(),
        one.mixed.to_string(),
        place.into_iter().flatten().collect::<Vec<_>>().join(" "),
        distinct(one.sources.iter().map(ToString::to_string)),
    ]
}

fn software(one: &models::Artifact, reported: bool) -> Vec<String> {
    let runs = one.deployment.as_ref();
    let copies = runs.map_or(0, |runs| runs.copies);
    let count = |count: Option<i64>| count.map(|count| count.to_string()).unwrap_or_default();
    vec![
        one.name.clone(),
        one.version.clone().unwrap_or_default(),
        one.r_type.to_string(),
        one.source.host.clone(),
        one.state.to_string(),
        count(one.issues),
        count(one.package_count),
        known(reported, copies > 0),
        known(reported, copies),
        known(reported, runs.map_or(0, |runs| runs.clusters)),
        (runs.and_then(|runs| runs.last_deployed_at))
            .map(|at| at.to_string())
            .unwrap_or_default(),
    ]
}

#[cfg(test)]
mod tests;

//! The tables of the Exposure report: its findings, its software, where that runs and the sources.

use supply_chain_httpapi::models;

use super::{super::words, mono, reviewed, section, severity, text};
use crate::print::{Block, Cell, Label, Line, Section, Table};

pub(super) fn findings(label: &str, term: &str, found: &[&models::FindingGroup]) -> Section {
    let rows = found.iter().map(|one| {
        let review = match one.artifact_status {
            Some(status) => reviewed(status),
            None if one.mixed > 0 => text(words::mixed(one.mixed, one.places)),
            None => reviewed(one.triage_status),
        };
        vec![
            mono(&one.vulnerability_id),
            text(format!("{} {}", one.package.name, one.package.version)),
            severity(one.severity, one.kev),
            text(words::fix(&one.fix)),
            review,
        ]
    });
    let table = Table {
        widths: vec![24, 27, 17, 16, 16],
        head: vec![
            Label::new("Vulnerability", "ID"),
            Label::new("Package", ""),
            Label::new("Severity", ""),
            Label::new("The fix", ""),
            Label::new("Review", "triage status"),
        ],
        rows: rows.collect(),
    };
    let licences = found.iter().any(|one| one.severity.is_none());
    let order = Block::Paragraph(format!("{}.", words::order(licences)));
    Section {
        heading: Label::new(label, term),
        blocks: vec![order, Block::Table(table)],
    }
}

pub(super) fn software(items: &[models::BlastRadiusSoftware], reported: bool) -> Section {
    let rows = items.iter().map(|one| {
        let found: Vec<_> = (one.packages.iter())
            .flat_map(|package| &package.findings)
            .collect();
        let worst = found.iter().filter_map(|finding| finding.severity).min();
        let kev = found.iter().any(|finding| finding.kev);
        let packages = one
            .packages
            .iter()
            .map(|one| Line::Text(format!("{} {}", one.package.name, one.package.version)));
        let copies: i64 = one.places.iter().map(|place| place.copies).sum();
        let (deployed, copies) = match (reported, one.places.is_empty()) {
            (false, _) => ("Not known", "Not known".to_owned()),
            (true, empty) => (if empty { "No" } else { "Yes" }, words::number(copies)),
        };
        vec![
            vec![
                Line::Text(words::software(&one.software)),
                Line::Mono(one.digest.clone()),
            ],
            text(deployed),
            text(copies),
            packages.collect(),
            if found.is_empty() {
                text(words::no_finding(one.software.state))
            } else {
                severity(worst, kev)
            },
            match words::review(&found) {
                None => Cell::new(),
                Some(Ok(status)) => reviewed(status),
                Some(Err(words)) => text(words),
            },
        ]
    });
    let table = Table {
        widths: vec![36, 11, 10, 17, 14, 14],
        head: vec![
            Label::new("Software", "artifact, digest"),
            Label::new("Deployed?", ""),
            Label::new("Copies", ""),
            Label::new("Package", ""),
            Label::new("Severity", ""),
            Label::new("Review", "triage status"),
        ],
        rows: rows.collect(),
    };
    section("Software", "artifacts", Block::Table(table))
}

type Placed<'a> = (
    Option<&'a models::BlastRadiusSoftware>,
    &'a models::BlastRadiusPlace,
);

pub(super) fn where_it_runs(places: &[Placed<'_>], reported: bool) -> Section {
    let heading = ("Where it runs", "cluster, namespace, workload");
    if places.is_empty() {
        let none = if reported {
            "No connected cluster runs it now."
        } else {
            words::NO_AGENT
        };
        return section(heading.0, heading.1, Block::Paragraph(none.to_owned()));
    }
    let rows = places.iter().map(|(software, place)| {
        vec![
            text(&place.cluster),
            text(&place.namespace),
            vec![
                Line::Text(place.workload_name.clone()),
                Line::Quiet(place.workload_kind.clone()),
            ],
            text(software.map_or_else(
                || "Not matched to any source".to_owned(),
                |one| words::software(&one.software),
            )),
            text(words::number(place.copies)),
        ]
    });
    let table = Table {
        widths: vec![21, 18, 24, 29, 8],
        head: vec![
            Label::new("Cluster", ""),
            Label::new("Namespace", ""),
            Label::new("Workload", ""),
            Label::new("Software", ""),
            Label::new("Copies", ""),
        ],
        rows: rows.collect(),
    };
    section(heading.0, heading.1, Block::Table(table))
}

/// A source by its plain name, with its technical one.
pub(super) fn source_label(name: &str) -> Label {
    match name {
        "syft" => Label::new("Package lists", "Syft"),
        "grype" => Label::new("Checks", "Grype"),
        "grype_db" => Label::new("Vulnerability data", "Grype DB"),
        "kev" => Label::new("Exploited list", "KEV"),
        "epss" => Label::new("Exploit prediction", "EPSS"),
        "cve_list" => Label::new("CVE records", "CVE List"),
        "osv" => Label::new("Open source advisories", "OSV"),
        "live_inventory" => Label::new("Cluster agents", "live inventory"),
        other => Label::new(other, ""),
    }
}

pub(super) fn how_we_know(provenance: &models::Provenance) -> Section {
    if provenance.sources.is_empty() {
        let none = "No source has given data yet.".to_owned();
        return section("How we know", "provenance", Block::Paragraph(none));
    }
    let rows = provenance.sources.iter().map(|source| {
        let label = source_label(&source.name);
        let mut name = text(label.label);
        name.extend(label.term.map(Line::Quiet));
        vec![
            name,
            mono(&source.version),
            text(source.at.map(words::time).unwrap_or_default()),
        ]
    });
    let table = Table {
        widths: vec![30, 42, 28],
        head: vec![
            Label::new("Source", ""),
            Label::new("Version", ""),
            Label::new("As of", ""),
        ],
        rows: rows.collect(),
    };
    section("How we know", "provenance", Block::Table(table))
}

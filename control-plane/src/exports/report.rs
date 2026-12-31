//! The Exposure report (DESIGN.md "Exposure report"): an answer as the typed content of `answer.typ`. Every
//! sentence and label is made here, so the template only lays out.

mod tables;

use serde::Serialize;
use supply_chain_httpapi::models::{
    self, BlastRadiusQuery, BlastRadiusSoftwareSort as By, Severity, TriageStatus,
};

use super::{
    store::Record,
    view::{Rows, View},
    words,
};
use crate::print::{Block, Cell, Footer, Label, Line, Section};
use tables::{findings, how_we_know, software, source_label, where_it_runs};

pub const TEMPLATE: &str = include_str!("answer.typ");

/// The question; its subject is set apart, because an ID has a face of its own.
#[derive(Debug, Serialize)]
struct Question {
    before: &'static str,
    subject: String,
    is_id: bool,
    after: &'static str,
}

#[derive(Debug, Serialize)]
pub struct Report {
    title: &'static str,
    question: Question,
    answer: String,
    footer: Footer,
    sections: Vec<Section>,
}

pub fn report(answer: &BlastRadiusQuery, view: &View, record: &Record) -> Report {
    let complete = answer.completed_at.unwrap_or(answer.created_at);
    let mut sections = vec![covers(view)];
    sections.extend(
        answer
            .vulnerability
            .as_ref()
            .map(|one| vulnerability(one, view)),
    );
    let mut places = Vec::new();
    match &view.rows {
        Rows::Affected { items, reported } => {
            let found: Vec<_> = answer.findings.items.iter().map(|one| &one.issue).collect();
            if !found.is_empty() {
                sections.push(findings("Vulnerabilities", "in each package", &found));
            }
            if !items.is_empty() {
                sections.push(software(items, *reported));
            }
            for one in items {
                places.extend(one.places.iter().map(|place| (Some(one), place)));
            }
        }
        Rows::Inside(items) => {
            sections.extend(answer.software.items.first().map(centre));
            let found: Vec<_> = items.iter().map(|one| &one.issue).collect();
            if !found.is_empty() {
                sections.push(findings("Findings", "finding groups", &found));
            }
            if let Some(one) = answer.software.items.first() {
                places.extend(one.places.iter().map(|place| (Some(one), place)));
            }
        }
        Rows::Findings(_) | Rows::Software { .. } => {}
    }
    places.extend(answer.unmatched_places.iter().map(|place| (None, place)));
    sections.push(where_it_runs(&places, answer.counts.deployed.is_some()));
    sections.push(how_we_know(&view.provenance));
    sections.push(this_report(record, complete, view.checked_at));
    let [before, after] = words::question(answer);
    // A fingerprint that some software has is asked by the name of the software.
    let named = !answer.software.items.is_empty() && words::is_digest(answer);
    Report {
        title: "Exposure report",
        question: Question {
            before,
            subject: words::subject(answer),
            is_id: matches!(answer.query.kind.as_str(), "vulnerability" | "digest") && !named,
            after,
        },
        answer: words::answer(answer),
        footer: Footer {
            report_id: record.id.to_string(),
            window: format!("Answer of {}", words::time(complete)),
            made: words::time(record.created_at),
        },
        sections,
    }
}

fn text(value: impl Into<String>) -> Cell {
    vec![Line::Text(value.into())]
}

fn mono(value: impl Into<String>) -> Cell {
    vec![Line::Mono(value.into())]
}

fn section(label: &str, term: &str, block: Block) -> Section {
    Section {
        heading: Label::new(label, term),
        blocks: vec![block],
    }
}

/// The coverage and every caveat, before any table.
fn covers(view: &View) -> Section {
    let caveats = &view.provenance.caveats;
    let coverage = words::coverage(&view.provenance.coverage);
    let mut blocks = vec![Block::Paragraph(format!("{coverage}."))];
    blocks.push(if caveats.is_empty() {
        Block::Paragraph("This answer has no caveat.".to_owned())
    } else {
        Block::List(caveats.clone())
    });
    Section {
        heading: Label::new("What this covers", "scan coverage"),
        blocks,
    }
}

/// Without a severity it is a licence, which has only its word.
fn severity(level: Option<Severity>, kev: bool) -> Cell {
    let mut cell = vec![level.map_or_else(
        || Line::Quiet(words::LICENCES.to_owned()),
        |level| Line::Severity {
            level,
            word: words::severity(level).to_owned(),
        },
    )];
    if kev {
        cell.push(Line::Text(words::EXPLOITED.to_owned()));
        cell.push(Line::Quiet("KEV".to_owned()));
    }
    cell
}

fn reviewed(status: TriageStatus) -> Cell {
    vec![
        Line::Text(words::status(status).to_owned()),
        Line::Quiet(status.to_string()),
    ]
}

fn vulnerability(one: &models::BlastRadiusVulnerability, view: &View) -> Section {
    let mut facts = vec![(Label::new("Vulnerability", "key ID"), mono(&one.id))];
    let others: Vec<&str> = (one.aliases.iter())
        .filter(|alias| **alias != one.id)
        .map(String::as_str)
        .collect();
    if !others.is_empty() {
        facts.push((Label::new("Other IDs", "aliases"), mono(others.join(", "))));
    }
    if let Some(sentence) = &one.sentence {
        let source = source_label(&sentence.source).term.unwrap_or_default();
        let from = format!("{source}, retrieved {}", words::time(sentence.retrieved_at));
        let said = vec![Line::Text(sentence.text.clone()), Line::Quiet(from)];
        facts.push((Label::new("What it is", "description"), said));
    }
    let loaded = view.provenance.sources.iter().any(|one| one.name == "kev");
    let exploited = match (&one.details.kev, one.kev, loaded) {
        (Some(kev), _, _) => format!("Yes, listed since {}", kev.added),
        (None, true, _) => "Yes".to_owned(),
        (None, false, true) => "Not listed".to_owned(),
        (None, false, false) => "Not known: the exploited list is not here yet".to_owned(),
    };
    facts.push((Label::new(words::EXPLOITED, "KEV"), text(exploited)));
    let scores = one.details.cvss.iter().flatten().map(|cvss| {
        Line::Mono(format!(
            "{:.1}  CVSS {}  {}",
            cvss.base_score, cvss.version, cvss.vector
        ))
    });
    let scores: Cell = scores.collect();
    if !scores.is_empty() {
        facts.push((Label::new("Score", "CVSS"), scores));
    }
    section("The vulnerability", "", Block::Facts(facts))
}

/// The one piece of software of a fingerprint.
fn centre(one: &models::BlastRadiusSoftware) -> Section {
    let facts = vec![
        (
            Label::new("Software", "artifact"),
            text(words::software(&one.software)),
        ),
        (Label::new("Fingerprint", "digest"), mono(&one.digest)),
        (
            Label::new("Source", ""),
            text(words::source(&one.software.source)),
        ),
    ];
    section("The software", "", Block::Facts(facts))
}

fn this_report(
    record: &Record,
    complete: jiff::Timestamp,
    checked: Option<jiff::Timestamp>,
) -> Section {
    let asked = &record.asked;
    let descending = asked.software_descending == Some(true);
    let order = asked.software_sort.map(|by| match (by, descending) {
        (By::Severity, true) => "Actively exploited first, then the highest severity".to_owned(),
        (By::Severity, false) => "The lowest severity first, actively exploited last".to_owned(),
        (_, true) => format!("By {by}, descending"),
        (_, false) => format!("By {by}, ascending"),
    });
    let mut facts = vec![
        (
            Label::new("Question", "as asked"),
            mono(asked.query.clone().unwrap_or_default()),
        ),
        (Label::new("Answered", ""), text(words::time(complete))),
        (
            Label::new("Last checked", ""),
            text(checked.map_or_else(|| "Not yet".to_owned(), words::time)),
        ),
        (
            Label::new("Made", ""),
            text(format!(
                "{} by {}",
                words::time(record.created_at),
                record.created_by
            )),
        ),
        (
            Label::new("Report ID", "export"),
            mono(record.id.to_string()),
        ),
    ];
    facts.extend(order.map(|order| (Label::new("Order", ""), text(order))));
    facts.push((
        Label::new("Fingerprint of this file", "SHA-256"),
        vec![
            Line::Text(
                "Kept in the audit trail, because a file cannot hold its own. Compare it with the SHA-256 of this file. The entry is about:"
                    .to_owned(),
            ),
            Line::Mono(format!("export:{}", record.id)),
        ],
    ));
    section("This report", "", Block::Facts(facts))
}

#[cfg(test)]
mod tests;

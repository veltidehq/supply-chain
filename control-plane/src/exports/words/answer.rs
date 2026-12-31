//! The question and the answer of Exposure in words, as the web app says them (`web/src/lib/exposure/answer.ts`).

use supply_chain_httpapi::models::{self, ArtifactState};

use super::{NO_AGENT, list, pieces, plural, software, source};
use crate::blastradius::{Question, question_in};

pub fn is_digest(answer: &models::BlastRadiusQuery) -> bool {
    answer.query.kind == "digest"
}

/// What a question is about: "log4j-core 2.17.0", the ID as asked, the software of a fingerprint or a place.
pub fn subject(answer: &models::BlastRadiusQuery) -> String {
    let text = &answer.query.text;
    let named = |name: &str, version: &str| format!("{} {}", name.trim(), version.trim());
    match question_in(text) {
        Some(Question::Digest(asked)) => {
            let short: String = asked.digest.chars().take(19).collect();
            (answer.software.items.first())
                .map_or_else(|| format!("{short}…"), |one| software(&one.software))
        }
        Some(Question::Exact(exact)) => {
            // Only the package of the answer says where a name with an `@` ends.
            let found =
                (answer.packages.first()).map(|one| (&*one.package.name, &*one.package.version));
            let (name, version) = found
                .or_else(|| exact.splits().last())
                .unwrap_or((text, ""));
            named(name, version).trim_end().to_owned()
        }
        Some(Question::Place(place)) => {
            format!("{}/{}/{}", place.cluster, place.namespace, place.name)
        }
        Some(Question::Vulnerability(_)) => text
            .strip_prefix("vulnerability:")
            .unwrap_or(text)
            .to_owned(),
        Some(Question::Package(_)) | None => match text.rsplit_once('@') {
            Some((name, version)) => named(name, version),
            None => text.clone(),
        },
    }
}

/// The question around its subject.
pub fn question(answer: &models::BlastRadiusQuery) -> [&'static str; 2] {
    match answer.query.kind.as_str() {
        "digest" => ["What is in ", ", and where does it run?"],
        "place" => ["What runs in ", "?"],
        _ => ["Where are we exposed to ", "?"],
    }
}

/// The answer in words, as the header of Exposure says it.
pub fn answer(answer: &models::BlastRadiusQuery) -> String {
    let counts = &answer.counts;
    let covered = answer.progress.total;
    let sentences = if answer.query.kind == "place" {
        of_place(answer)
    } else if covered == 0 && answer.unmatched_places.is_empty() {
        vec!["We haven’t checked any software yet, so we can’t say if any has it.".to_owned()]
    } else if is_digest(answer) {
        of_fingerprint(answer)
    } else if counts.software == 0 {
        let all = answer.provenance.coverage.in_scope;
        let percent = (covered * 100).checked_div(all).unwrap_or(0);
        vec![format!(
            "No software has it — across the {} we’ve checked ({percent}%).",
            pieces(covered)
        )]
    } else {
        let have = plural(
            counts.software,
            "piece of software has it",
            "pieces of software have it",
        );
        let split = counts.deployed.map_or_else(
            || NO_AGENT.to_owned(),
            |deployed| split(deployed, counts.software),
        );
        vec![format!("{have}."), split]
    };
    sentences.join(" ")
}

fn split(deployed: i64, all: i64) -> String {
    let not = all - deployed;
    match (deployed, not) {
        (1, 0) => "It is deployed.".to_owned(),
        (0, 1) => "It is not deployed.".to_owned(),
        (_, 0) => "All are deployed.".to_owned(),
        (0, _) => "None is deployed.".to_owned(),
        _ => format!(
            "{} deployed, {} not deployed.",
            plural(deployed, "is", "are"),
            plural(not, "is", "are")
        ),
    }
}

/// NOTE: the last words of the caveat of software that is not checked (`blastradius/answer.rs`), which can be
/// about software that is not in the first rows.
const UNKNOWN: &str = "so its findings are not known.";

/// "1 piece of software runs there, with 4 copies. It has 2 open findings."
fn of_place(answer: &models::BlastRadiusQuery) -> Vec<String> {
    let counts = &answer.counts;
    let Some(copies) = counts.copies else {
        return vec![NO_AGENT.to_owned()];
    };
    if counts.software == 0 {
        return vec!["We know no software that runs there now.".to_owned()];
    }
    let runs = plural(
        counts.software,
        "piece of software runs there",
        "pieces of software run there",
    );
    let one = counts.software == 1;
    let has = if one { "It has" } else { "They have" };
    let caveats = &answer.provenance.caveats;
    let unknown = caveats.iter().any(|caveat| caveat.ends_with(UNKNOWN));
    let findings = if counts.findings > 0 {
        let open = plural(counts.findings, "open finding", "open findings");
        let more = if unknown {
            " Not all of it is checked, so there can be more."
        } else {
            ""
        };
        format!("{has} {open}.{more}")
    } else if !unknown {
        format!("{has} no open findings.")
    } else if one {
        "It isn’t checked, so its findings are unknown, not absent.".to_owned()
    } else {
        "Not all of it is checked, so its findings are unknown, not absent.".to_owned()
    };
    vec![
        format!("{runs}, with {}.", plural(copies, "copy", "copies")),
        findings,
    ]
}

fn of_fingerprint(answer: &models::BlastRadiusQuery) -> Vec<String> {
    let reported = answer.counts.deployed.is_some();
    let Some(centre) = answer.software.items.first() else {
        let unknown = format!(
            "No software we know has this fingerprint — across the {} in your sources.",
            pieces(answer.progress.total)
        );
        let places = i64::try_from(answer.unmatched_places.len()).unwrap_or(i64::MAX);
        let runs = match (places, reported) {
            (0, false) => NO_AGENT.to_owned(),
            (0, true) => "No connected cluster runs it now.".to_owned(),
            _ => format!(
                "It runs in {}, but we can’t match it to any source, so its findings are unknown, not absent.",
                plural(places, "place", "places")
            ),
        };
        return vec![unknown, runs];
    };
    let name = software(&centre.software);
    let findings = answer.counts.findings;
    let open = if findings > 0 {
        format!(
            "{name} has {}.",
            plural(findings, "open finding", "open findings")
        )
    } else if centre.software.state == ArtifactState::Checked {
        format!("{name} has no open findings.")
    } else {
        format!("{name} isn’t checked, so its findings are unknown, not absent.")
    };
    let copies: i64 = centre.places.iter().map(|place| place.copies).sum();
    let places = i64::try_from(centre.places.len()).unwrap_or(i64::MAX);
    let runs = match (reported, places) {
        (false, _) => NO_AGENT.to_owned(),
        (true, 0) => "It is not deployed.".to_owned(),
        (true, _) => format!(
            "It runs in {}, with {}.",
            plural(places, "place", "places"),
            plural(copies, "copy", "copies")
        ),
    };
    let from: Vec<String> = (answer.packages.iter())
        .filter(|one| one.findings > 0)
        .map(|one| format!("{} {}", one.package.name, one.package.version))
        .collect();
    let also: Vec<String> = (answer.software.items.iter().skip(1))
        .map(|one| {
            format!(
                "{} ({})",
                software(&one.software),
                source(&one.software.source)
            )
        })
        .collect();
    let mut sentences = vec![open, runs];
    if !from.is_empty() {
        let count = i64::try_from(from.len()).unwrap_or(i64::MAX);
        sentences.push(format!(
            "The findings come from {}: {}.",
            plural(count, "package", "packages"),
            list(&from)
        ));
    }
    if !also.is_empty() {
        sentences.push(format!("The same fingerprint is also in {}.", list(&also)));
    }
    sentences
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_split_reads_as_the_screen_says_it() {
        for (deployed, all, text) in [
            (1, 1, "It is deployed."),
            (0, 1, "It is not deployed."),
            (3, 3, "All are deployed."),
            (0, 3, "None is deployed."),
            (9, 14, "9 are deployed, 5 are not deployed."),
            (1, 3, "1 is deployed, 2 are not deployed."),
        ] {
            assert_eq!(split(deployed, all), text);
        }
    }
}

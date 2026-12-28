//! The plain words of an export, as the web app says them (`web/src/lib/messages/`): numbers, labels, titles and
//! the answer in sentences.

use supply_chain_httpapi::models::{
    self, ArtifactState, BlastRadiusFindingStatus, ExportFilters, FindingKind, SeverityGroup,
    TriageStatus,
};

pub const NO_AGENT: &str = "We don’t know where it runs: no cluster agent has reported yet.";
pub const EXPLOITED: &str = "Actively exploited";

/// "3,176"
pub fn number(count: i64) -> String {
    let digits = count.unsigned_abs().to_string();
    let first = digits.len() % 3;
    let mut text = if count < 0 { "-" } else { "" }.to_owned();
    for (at, digit) in digits.chars().enumerate() {
        if at > 0 && at % 3 == first {
            text.push(',');
        }
        text.push(digit);
    }
    text
}

pub fn plural(count: i64, one: &str, many: &str) -> String {
    format!("{} {}", number(count), if count == 1 { one } else { many })
}

fn pieces(count: i64) -> String {
    plural(count, "piece of software", "pieces of software")
}

/// "prod/shop/Deployment/web (2)", with its copies.
pub fn place(place: &models::BlastRadiusPlace) -> String {
    format!(
        "{}/{}/{}/{} ({})",
        place.cluster, place.namespace, place.workload_kind, place.workload_name, place.copies
    )
}

/// "a, b, c and 2 more"
fn list(names: &[String]) -> String {
    let (shown, rest) = names.split_at(names.len().min(3));
    let shown = shown.join(", ");
    if rest.is_empty() {
        shown
    } else {
        let more = i64::try_from(rest.len()).unwrap_or(i64::MAX);
        format!("{shown} and {} more", number(more))
    }
}

/// "28 Dec 2026, 19:04 UTC"
pub fn time(at: jiff::Timestamp) -> String {
    at.strftime("%-d %b %Y, %H:%M UTC").to_string()
}

pub fn group(group: SeverityGroup) -> &'static str {
    match group {
        SeverityGroup::Licence => "Licences",
        SeverityGroup::Critical => "Critical",
        SeverityGroup::High => "High",
        SeverityGroup::Medium => "Medium",
        SeverityGroup::Low => "Low",
        SeverityGroup::Negligible => "Negligible",
        SeverityGroup::Unrated => "Not rated yet",
    }
}

pub fn status(status: TriageStatus) -> &'static str {
    match status {
        TriageStatus::Untriaged => "Not reviewed yet",
        TriageStatus::NotAffected => "Not impacted",
        TriageStatus::FixPlanned => "Fix planned",
        TriageStatus::Mitigated => "Mitigated",
        TriageStatus::Accepted => "Risk accepted",
    }
}

/// What software without a finding says: only checked software has none that we know of.
pub fn no_finding(state: ArtifactState) -> &'static str {
    match state {
        ArtifactState::Checked => "No known findings",
        ArtifactState::Waiting => "Not checked yet",
        ArtifactState::Failed => "Couldn’t check",
        ArtifactState::Unsupported => "Can’t check this type",
        ArtifactState::NoDatabase => "Waiting for vulnerability data",
    }
}

/// The review of a finding whose places differ: `differ` of its `places` have a status of their own.
pub fn mixed(differ: i64, places: i64) -> String {
    match (differ < places, places) {
        (true, _) => format!(
            "Mixed: {} of {} places {} a different status",
            number(differ),
            number(places),
            if differ == 1 { "has" } else { "have" }
        ),
        (false, 1) => "The only place has its own status".to_owned(),
        (false, _) => format!("All {} places have their own status", number(places)),
    }
}

/// The review of several findings in one place: the status that all have, or how many still wait.
pub fn review(findings: &[&BlastRadiusFindingStatus]) -> Option<Result<TriageStatus, String>> {
    let first = findings.first()?.status;
    if findings.iter().all(|one| one.status == first) {
        return Some(Ok(first));
    }
    let waiting = findings
        .iter()
        .filter(|one| one.status == TriageStatus::Untriaged)
        .count();
    let all = findings.len();
    Some(Err(if waiting == 0 {
        format!("All {all} reviewed")
    } else {
        format!("{waiting} of {all} not reviewed yet")
    }))
}

pub fn fix(fix: &models::FindingFix) -> String {
    match fix.state.as_str() {
        "fixed" if !fix.versions.is_empty() => format!("Fixed in {}", fix.versions.join(" or ")),
        "not-fixed" => "No fix yet".to_owned(),
        "wont-fix" => "Will not be fixed".to_owned(),
        _ => "Not known".to_owned(),
    }
}

/// "payments-api 3.4.1"
pub fn software(item: &models::Artifact) -> String {
    match &item.version {
        Some(version) => format!("{} {version}", item.name),
        None => item.name.clone(),
    }
}

/// "Not reviewed yet · High · “log4j”"
pub fn filters(filters: &ExportFilters) -> String {
    let mut parts = Vec::new();
    if filters.needs_attention == Some(true) {
        parts.push("Needs attention".to_owned());
    }
    parts.extend(filters.status.map(|one| status(one).to_owned()));
    if parts.is_empty() {
        parts.push("All statuses".to_owned());
    }
    parts.extend(filters.kind.map(|kind| {
        match kind {
            FindingKind::Vulnerability => "Vulnerabilities",
            FindingKind::Licence => "Licences",
        }
        .to_owned()
    }));
    parts.extend(filters.group.map(|one| group(one).to_owned()));
    parts.extend(filters.q.as_ref().map(|text| format!("“{text}”")));
    parts.join(" · ")
}

pub fn is_digest(answer: &models::BlastRadiusQuery) -> bool {
    answer.query.kind == "digest"
}

/// What a question is about: "log4j-core 2.17.0", the ID as asked, or the software of a fingerprint.
pub fn subject(answer: &models::BlastRadiusQuery) -> String {
    let text = &answer.query.text;
    if is_digest(answer) {
        let digest = text
            .rsplit_once('@')
            .map_or(text.as_str(), |(_, digest)| digest);
        let short: String = digest.chars().take(19).collect();
        return (answer.software.items.first())
            .map_or_else(|| format!("{short}…"), |one| software(&one.software));
    }
    match text.rsplit_once('@') {
        Some((name, version)) if !name.is_empty() => {
            format!("{} {}", name.trim(), version.trim())
        }
        _ => text.clone(),
    }
}

/// The question around its subject.
pub fn question(answer: &models::BlastRadiusQuery) -> [&'static str; 2] {
    if is_digest(answer) {
        ["What is in ", ", and where does it run?"]
    } else {
        ["Where are we exposed to ", "?"]
    }
}

/// "3,176 of 3,847 pieces of software checked"
pub fn coverage(coverage: &models::Coverage) -> String {
    format!(
        "{} of {} checked",
        number(coverage.scanned),
        pieces(coverage.in_scope)
    )
}

/// The answer in words, as the header of Exposure says it.
pub fn answer(answer: &models::BlastRadiusQuery) -> String {
    let counts = &answer.counts;
    let covered = answer.progress.total;
    let sentences = if covered == 0 && answer.unmatched_places.is_empty() {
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
        .map(|one| format!("{} ({})", software(&one.software), one.software.source.host))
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
    fn a_number_has_its_thousands_apart() {
        for (count, text) in [
            (0, "0"),
            (999, "999"),
            (1_000, "1,000"),
            (12_345, "12,345"),
            (1_234_567, "1,234,567"),
        ] {
            assert_eq!(number(count), text);
        }
    }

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

    #[test]
    fn a_mixed_review_reads_as_its_chip() {
        for (differ, places, text) in [
            (1, 3, "Mixed: 1 of 3 places has a different status"),
            (3, 14, "Mixed: 3 of 14 places have a different status"),
            (3, 3, "All 3 places have their own status"),
            (1, 1, "The only place has its own status"),
        ] {
            assert_eq!(mixed(differ, places), text);
        }
    }

    #[test]
    fn the_filters_read_as_the_scope_line() {
        let mut some = ExportFilters::new();
        assert_eq!(filters(&some), "All statuses");
        some.status = Some(TriageStatus::Untriaged);
        some.group = Some(SeverityGroup::High);
        some.q = Some("log4j".to_owned());
        assert_eq!(filters(&some), "Not reviewed yet · High · “log4j”");
    }
}

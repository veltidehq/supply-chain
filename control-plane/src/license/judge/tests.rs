//! Unit tests of the judgement (Story 7.3): the cases of the spec's matrix, the entry that wins, and the licences that
//! nobody knows.

use LicenseTreatment::{Ignore, Violation, Warning};

use super::*;
use crate::license::policy::normal::entry;

fn rules(allow: &[&str], deny: &[&str], unlisted: LicenseTreatment) -> Rules {
    let normal = |entries: &[&str]| -> Vec<String> {
        entries
            .iter()
            .map(|text| entry(text).unwrap_or_else(|reason| panic!("{text}: {reason}")))
            .collect()
    };
    Rules {
        allow: normal(allow),
        deny: normal(deny),
        unlisted,
        ..Rules::default()
    }
}

fn judged(rules: &Rules, licenses: &[(&str, bool)]) -> Judged {
    let licenses: Vec<PackageLicense> = licenses
        .iter()
        .map(|(value, spdx)| PackageLicense {
            value: (*value).to_owned(),
            spdx: *spdx,
        })
        .collect();
    Judge::new(rules).package(&licenses)
}

fn found(
    treatment: LicenseTreatment,
    license: &str,
    rule: Rule,
    rule_license: Option<&str>,
) -> Found {
    Found {
        treatment,
        license: license.to_owned(),
        rule,
        rule_license: rule_license.map(str::to_owned),
    }
}

/// What one known licence gives.
fn one(rules: &Rules, value: &str) -> Vec<Found> {
    let judged = judged(rules, &[(value, true)]);
    assert!(!judged.unknown, "{value}");
    judged.found
}

#[test]
fn the_default_has_no_violation_and_one_warning_for_unknown_licences() {
    let default = Rules::default();
    assert_eq!(one(&default, "AGPL-3.0-only"), []);
    let unknown = [found(Warning, "", Rule::Unknown, None)];
    for licenses in [
        &[][..],
        &[("Public", false)],
        &[("Public", false), ("AND", false), ("MIT", true)],
        &[("MIT AND LicenseRef-x", false)],
    ] {
        let judged = judged(&default, licenses);
        assert_eq!(judged.found, unknown, "{licenses:?}");
        assert!(judged.unknown, "{licenses:?}");
    }
}

#[test]
fn and_takes_the_strictest_part_and_or_the_least_strict_one() {
    let deny = rules(&[], &["GPL-3.0-only"], Ignore);
    let violation = |value: &str| {
        let entry = Some("GPL-3.0-only");
        [found(Violation, value, Rule::Denied, entry)]
    };
    assert_eq!(one(&deny, "MIT OR GPL-3.0-only"), []);
    for value in [
        "GPL-3.0",
        "MIT AND GPL-3.0-only",
        "(MIT OR ISC) AND GPL-3.0-only",
        "GPL-3.0-only OR GPL-3.0-only",
    ] {
        assert_eq!(one(&deny, value), violation(value), "{value}");
    }
    assert_eq!(one(&deny, "GPL-3.0-or-later"), [], "another licence");

    let allow = rules(&["MIT"], &[], Violation);
    assert_eq!(one(&allow, "MIT OR Apache-2.0"), []);
    let unlisted = found(
        Violation,
        "MIT AND Apache-2.0",
        Rule::Unlisted,
        Some("Apache-2.0"),
    );
    assert_eq!(one(&allow, "MIT AND Apache-2.0"), [unlisted]);
}

#[test]
fn each_separate_licence_is_judged_alone() {
    let rules = rules(&[], &["ISC"], Warning);
    assert_eq!(
        judged(&rules, &[("ISC", true), ("MIT", true), ("odd", false)]).found,
        [
            found(Violation, "ISC", Rule::Denied, Some("ISC")),
            found(Warning, "MIT", Rule::Unlisted, Some("MIT")),
            found(Warning, "", Rule::Unknown, None),
        ]
    );
}

#[test]
fn the_most_exact_entry_wins() {
    const CLASSPATH: &str = "GPL-2.0-only WITH Classpath-exception-2.0";
    let plain = rules(&[], &["GPL-2.0-only"], Ignore);
    let denied = |value: &str| [found(Violation, value, Rule::Denied, Some("GPL-2.0-only"))];
    assert_eq!(one(&plain, CLASSPATH), denied(CLASSPATH), "it covers both");
    let exact = rules(&[CLASSPATH], &["GPL-2.0-only"], Ignore);
    assert_eq!(one(&exact, CLASSPATH), []);
    assert_eq!(one(&exact, "GPL-2.0-with-classpath-exception"), []);
    assert_eq!(one(&exact, "GPL-2.0"), denied("GPL-2.0"));

    let whole = rules(&["MIT AND GPL-2.0-only"], &["GPL-2.0-only"], Ignore);
    assert_eq!(one(&whole, "GPL-2.0 and mit"), []);
    let value = "MIT AND GPL-2.0-only AND ISC";
    assert_eq!(one(&whole, value), denied(value), "another expression");
}

#[test]
fn of_equal_results_the_clearer_one_shows() {
    let all = Rules {
        unknown: Violation,
        ..rules(&[], &["GPL-3.0-only"], Violation)
    };
    let value = "LicenseRef-x AND MIT AND GPL-3.0-only";
    let judged_all = judged(&all, &[(value, false)]);
    let denied = found(Violation, value, Rule::Denied, Some("GPL-3.0-only"));
    assert_eq!(judged_all.found, [denied]);
    assert!(judged_all.unknown, "and a part is still unknown");
}

#[test]
fn an_own_licence_with_an_entry_is_known() {
    let own = [("LicenseRef-Acme", false)];
    let allowed = judged(&rules(&["LicenseRef-Acme"], &[], Violation), &own);
    assert_eq!((allowed.found, allowed.unknown), (vec![], false));
    let denied = judged(&rules(&[], &["LicenseRef-Acme"], Ignore), &own);
    assert_eq!(denied.found.len(), 1);
    assert!(!denied.unknown);
}

#[test]
fn what_grant_knows_is_known_and_an_ignored_unknown_stays_unknown() {
    let warning = rules(&[], &[], Warning);
    for value in ["New-1.0", "New licence 1.0"] {
        let unlisted = found(Warning, value, Rule::Unlisted, Some(value));
        assert_eq!(one(&warning, value), [unlisted], "{value}");
    }
    let quiet = Rules {
        unknown: Ignore,
        ..Rules::default()
    };
    let judged = judged(&quiet, &[("odd", false)]);
    assert_eq!((judged.found, judged.unknown), (vec![], true));
}

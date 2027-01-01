//! Tests of the join of Grant's licences with the SBOM: a package that one of both does not have, Java groups
//! and expressions.

use serde_json::json;

use super::*;
use crate::license::tests::unknown;

fn finding(name: &str, group: Option<&str>, licenses: &[(&str, bool)]) -> Finding {
    Finding {
        name: name.to_owned(),
        group: group.map(str::to_owned),
        package_type: "java-archive".to_owned(),
        version: "1".to_owned(),
        licenses: licenses
            .iter()
            .map(|(value, spdx)| Detected {
                value: (*value).to_owned(),
                spdx: *spdx,
            })
            .collect(),
    }
}

fn entry(name: &str, purl: &str, expression: &str) -> serde_json::Value {
    json!({ "name": name, "version": "1", "type": "java-archive", "purl": purl,
        "licenses": [{ "value": expression, "spdxExpression": expression }] })
}

fn sbom(entries: &[serde_json::Value]) -> Vec<u8> {
    json!({ "artifacts": entries }).to_string().into_bytes()
}

fn values(rows: &[Row]) -> Vec<(&str, Vec<&str>)> {
    rows.iter()
        .map(|row| {
            let licenses = row.licenses.iter().map(|one| one.value.as_str());
            (row.purl.as_str(), licenses.collect())
        })
        .collect()
}

#[test]
fn a_package_that_grant_left_out_is_a_failure() {
    // A name that the package index does not hold is not missed.
    let entries = [
        entry("a", "", "MIT"),
        entry("b", "", "MIT"),
        entry("", "", "MIT"),
        entry(&"x".repeat(2001), "", "MIT"),
    ];
    let left_out = rows(&sbom(&entries), &[finding("a", None, &[("MIT", true)])]);
    assert!(matches!(
        left_out,
        Err(Error::LeftOut {
            missing: 1,
            total: 2
        })
    ));
    assert!(matches!(rows(b"licence text", &[]), Err(Error::Sbom(_))));
}

#[test]
fn a_direct_reading_keeps_what_only_one_of_both_has() {
    let entries = [
        entry("both", "pkg:a/both@1", "MIT OR GPL-3.0-only"),
        entry("module", "pkg:a/module@1", "MIT"),
        entry("module", "pkg:a/twin@1", "MIT"),
        entry("bare", "", "MIT"),
    ];
    let findings = [
        finding("both", None, &[("MIT", true), ("GPL-3.0-only", true)]),
        finding("bare", None, &[]),
        finding("extra", Some("org.a"), &[("Zlib", true)]),
        finding("extra", Some("org.b"), &[("own terms", false)]),
        finding("", None, &[("MIT", true)]),
    ];
    let rows = direct_rows(&sbom(&entries), &findings).unwrap();
    let shown: Vec<_> = rows
        .iter()
        .map(|row| {
            let licenses: Vec<&str> = row.licenses.iter().map(|one| one.value.as_str()).collect();
            let (name, purl) = (row.name.as_str(), row.purl.as_str());
            (name, purl, licenses, row.listed, row.in_sbom, unknown(row))
        })
        .collect();
    assert_eq!(
        shown,
        [
            ("bare", "", vec![], true, true, true),
            // The expression comes from the stored SBOM.
            (
                "both",
                "pkg:a/both@1",
                vec!["MIT OR GPL-3.0-only"],
                true,
                true,
                false
            ),
            // Left out: its licences are unknown, whatever the SBOM declares.
            ("module", "pkg:a/module@1", vec![], false, true, true),
            ("module", "pkg:a/twin@1", vec![], false, true, true),
            ("extra", "", vec!["Zlib", "own terms"], true, false, true),
        ]
    );
}

#[test]
fn a_group_that_no_finding_has_gets_the_licences_of_all() {
    let findings = [
        finding("jar", Some("org.a"), &[("MIT", true)]),
        finding("jar", Some("org.b"), &[("ISC", true)]),
        finding("jar", None, &[("Zlib", true)]),
    ];
    let entries = [
        entry("jar", "pkg:maven/org.a/jar@1", "MIT"),
        entry("jar", "pkg:maven/org.b/jar@1?type=jar", "ISC"),
        entry("jar", "pkg:maven/org.c/jar@1", "MIT"),
        entry("jar", "", "Zlib"),
    ];
    let rows = rows(&sbom(&entries), &findings).unwrap();
    assert_eq!(
        values(&rows),
        [
            ("", vec!["Zlib"]),
            ("pkg:maven/org.a/jar@1", vec!["MIT"]),
            ("pkg:maven/org.b/jar@1?type=jar", vec!["ISC"]),
            ("pkg:maven/org.c/jar@1", vec!["ISC", "MIT", "Zlib"]),
        ]
    );
}

#[test]
fn an_expression_needs_each_of_its_parts_from_grant() {
    let one = |expression: &str, detected: &[(&str, bool)]| -> Vec<(String, bool)> {
        let rows = rows(
            &sbom(&[entry("a", "", expression)]),
            &[finding("a", None, detected)],
        );
        let licenses = rows.unwrap().remove(0).licenses.into_iter();
        licenses.map(|one| (one.value, one.spdx)).collect()
    };
    // Grant did not find `ISC`, so what it says stays.
    assert_eq!(
        one("MIT OR ISC", &[("MIT", true)]),
        [("MIT".to_owned(), true)]
    );
    // A licence outside the expression stays beside it; the case and `+` do not matter.
    assert_eq!(
        one(
            "(mit OR GPL-2.0+)",
            &[("MIT", true), ("GPL-2.0-or-later", true), ("Zlib", true)]
        ),
        [
            ("(mit OR GPL-2.0+)".to_owned(), true),
            ("Zlib".to_owned(), true)
        ]
    );
    // `WITH` joins an exception and is no operator; `OR` inside a word is none either.
    assert_eq!(
        one("GPL-2.0+ WITH X", &[("GPL-2.0-or-later WITH X", true)]),
        [("GPL-2.0-or-later WITH X".to_owned(), true)]
    );
    assert_eq!(
        one("FLORIAN", &[("FLORIAN", false)]),
        [("FLORIAN".to_owned(), false)]
    );
    assert_eq!(
        one("( OR )", &[("Zlib", true)]),
        [("Zlib".to_owned(), true)]
    );
}

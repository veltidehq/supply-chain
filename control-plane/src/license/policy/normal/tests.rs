//! Unit tests of the normal form (Story 7.3): IDs in any case, old spellings, expressions, and the reason for a text
//! that is none.

use super::*;

#[test]
fn an_id_gets_its_current_spdx_spelling() {
    for (text, normal) in [
        ("MIT", "MIT"),
        (" mit ", "MIT"),
        ("apache-2.0", "Apache-2.0"),
        ("GPL-3.0", "GPL-3.0-only"),
        ("gpl-3.0+", "GPL-3.0-or-later"),
        ("GPL-3.0-only", "GPL-3.0-only"),
        ("GPL-3.0-or-later", "GPL-3.0-or-later"),
        ("GFDL-1.3-no-invariants", "GFDL-1.3-no-invariants-only"),
        ("Apache-1.0+", "Apache-1.0+"),
        (
            "gpl-2.0 with classpath-exception-2.0",
            "GPL-2.0-only WITH Classpath-exception-2.0",
        ),
        (
            "GPL-2.0-with-classpath-exception",
            "GPL-2.0-only WITH Classpath-exception-2.0",
        ),
        (
            "GPL-3.0-with-GCC-exception+",
            "GPL-3.0-or-later WITH GCC-exception-3.1",
        ),
        ("LicenseRef-Acme", "LicenseRef-Acme"),
        ("mit with AdditionRef-Acme", "MIT WITH AdditionRef-Acme"),
        (
            "DocumentRef-spdx:LicenseRef-Acme",
            "DocumentRef-spdx:LicenseRef-Acme",
        ),
    ] {
        assert_eq!(entry(text).as_deref(), Ok(normal), "{text}");
        assert_eq!(entry(normal).as_deref(), Ok(normal), "again: {normal}");
    }
}

#[test]
fn each_old_id_with_an_exception_has_a_current_form() {
    for (old, ..) in COMBINED {
        assert!(license_id(old).is_some(), "{old}");
        let normal = entry(old).unwrap_or_default();
        let listed = stored(&normal).map(|found| found.node);
        assert!(
            matches!(listed, Some(Node::License { listed: true, .. })),
            "{normal}"
        );
    }
    let old = LICENSES
        .iter()
        .filter(|license| license.name.contains("-with-"));
    assert_eq!(old.count(), COMBINED.len(), "the list has another one");
}

#[test]
fn one_expression_has_one_normal_form() {
    for (text, normal) in [
        ("MIT or Apache-2.0", "Apache-2.0 OR MIT"),
        ("MIT OR (Apache-2.0 OR MIT)", "Apache-2.0 OR MIT"),
        ("(MIT)", "MIT"),
        ("MIT AND mit", "MIT"),
        ("MIT OR ISC AND Zlib", "ISC AND Zlib OR MIT"),
        ("((MIT OR ISC)AND Zlib)", "(ISC OR MIT) AND Zlib"),
        ("Zlib AND (ISC AND MIT)", "ISC AND MIT AND Zlib"),
    ] {
        assert_eq!(entry(text).as_deref(), Ok(normal), "{text}");
        assert_eq!(entry(normal).as_deref(), Ok(normal), "again: {normal}");
    }
}

#[test]
fn a_text_that_is_no_licence_has_its_reason() {
    let no_id = "is not an SPDX licence ID; an own licence starts with LicenseRef-";
    for (text, reason) in [
        ("GPL3", format!("GPL3 {no_id}")),
        ("MIT OR GPL3", format!("GPL3 {no_id}")),
        ("LicenseRef-", format!("LicenseRef- {no_id}")),
        ("MIT++", format!("MIT++ {no_id}")),
        ("MIT,ISC", format!("MIT,ISC {no_id}")),
        ("MIT WITH Foo", "Foo is not an SPDX exception ID".to_owned()),
        ("NOASSERTION", "NOASSERTION is not a licence".to_owned()),
        ("none", "none is not a licence".to_owned()),
        ("", "it is empty".to_owned()),
        ("MIT OR", "a licence is missing at its end".to_owned()),
        (
            "MIT Apache-2.0",
            "Apache-2.0 cannot be there; write AND or OR between two licences".to_owned(),
        ),
        (
            "AND MIT",
            "AND cannot be there; write AND or OR between two licences".to_owned(),
        ),
        ("(MIT OR ISC", "a bracket is not closed".to_owned()),
        ("MIT)", "a bracket is closed and not opened".to_owned()),
    ] {
        assert_eq!(entry(text), Err(reason), "{text}");
    }
}

#[test]
fn a_stored_value_keeps_an_id_that_is_not_in_the_list() {
    let node = |plain: Option<&str>, listed| Node::License {
        plain: plain.map(str::to_owned),
        listed,
    };
    let found = stored("New-1.0 or mit").unwrap_or_else(|| Normal {
        text: String::new(),
        node: node(None, true),
    });
    assert_eq!(found.text, "MIT OR New-1.0");
    let Node::Or(parts) = found.node else {
        panic!("an OR");
    };
    let nodes: Vec<Node> = parts.into_iter().map(|part| part.node).collect();
    assert_eq!(nodes, [node(None, true), node(None, false)]);
    assert_eq!(
        stored("MIT WITH New-exception").map(|found| found.node),
        Some(node(Some("MIT"), false))
    );
    assert_eq!(
        stored("NOASSERTION").map(|found| found.node),
        Some(node(None, false))
    );
    for text in ["AND", "Apache 2.0", "GPL-2+ and MIT", "a_b", ""] {
        assert_eq!(stored(text), None, "{text}");
    }
    assert_eq!(stored(&"(MIT OR ".repeat(300)), None, "too long");
}

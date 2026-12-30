//! Unit tests of the caveats that only a blast-radius answer has.

use super::*;

#[test]
fn the_caveat_of_an_advisory_names_its_cves_and_counts_the_rest() {
    let of = |count: usize| {
        let cves: Vec<String> = (1..=count).map(|n| format!("CVE-2021-{n:04}")).collect();
        advisory("ELSA-1", &cves)
    };
    assert_eq!(of(0), None);
    assert_eq!(
        of(1).as_deref(),
        Some(
            "The records about ELSA-1 name a vulnerability that this answer does not cover: CVE-2021-0001. Other software can have it, so ask about it too."
        )
    );
    assert_eq!(
        of(2).as_deref(),
        Some(
            "The records about ELSA-1 name vulnerabilities that this answer does not cover: CVE-2021-0001, CVE-2021-0002. Other software can have them, so ask about each one too."
        )
    );
    let whole = of(20).unwrap_or_default();
    assert!(whole.contains("CVE-2021-0020. Other"), "{whole}");
    let many = of(23).unwrap_or_default();
    assert!(many.contains("CVE-2021-0020 and 3 more. "), "{many}");
}

#[test]
fn the_caveat_of_a_place_counts_every_container_that_matches_nothing() {
    let of = |names: &[(&str, i64)]| {
        let others: Vec<Unmatched> = (names.iter())
            .map(|(name, copies)| Unmatched {
                container: (*name).to_owned(),
                image: "x".to_owned(),
                copies: *copies,
            })
            .collect();
        unmatched_there(&others)
    };
    assert_eq!(of(&[]), None);
    assert_eq!(
        of(&[("proxy", 1)]).as_deref(),
        Some(
            "1 container there matches no software in scope, so what is in it is not known: proxy (x)."
        )
    );
    let seven: Vec<_> = ["a", "b", "c", "d", "e", "f", "g"]
        .map(|name| (name, 2))
        .into();
    assert_eq!(
        of(&seven).as_deref(),
        Some(
            "14 containers there match no software in scope, so what is in them is not known: a (x), b (x), c (x), d (x), e (x) and 2 more."
        )
    );
}

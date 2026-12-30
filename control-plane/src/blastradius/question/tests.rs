//! Unit tests of the question parser and of the name and version match.

use super::*;

fn asked(text: &str) -> Asked {
    match parse(text) {
        Some(Question::Package(asked)) => asked,
        other => panic!("{text}: {other:?}"),
    }
}

#[test]
fn a_vulnerability_id_of_any_database_is_read_in_its_usual_case() {
    for (text, id) in [
        ("CVE-2021-44228", "CVE-2021-44228"),
        (" cve-2021-44228\n", "CVE-2021-44228"),
        ("ghsa-JFH8-c2jp-5v3q", "GHSA-jfh8-c2jp-5v3q"),
        ("RHSA-2021:5206", "RHSA-2021:5206"),
        ("openSUSE-SU-2021:1577-1", "openSUSE-SU-2021:1577-1"),
        ("GO-2021-0001", "GO-2021-0001"),
        ("ALASKERNEL-5.4-2022-007", "ALASKERNEL-5.4-2022-007"),
        ("DEBIAN-CVE-2021-44228", "DEBIAN-CVE-2021-44228"),
        ("elsa-2021-5206", "elsa-2021-5206"),
        ("CGA-xxxx-cfgh-qrvw", "CGA-xxxx-cfgh-qrvw"),
        ("BIT-log4j-2021-44228", "BIT-log4j-2021-44228"),
    ] {
        assert_eq!(
            parse(text),
            Some(Question::Vulnerability(id.to_owned())),
            "{text}"
        );
    }
}

#[derive(serde::Deserialize)]
struct Samples {
    accepted: Vec<String>,
    refused: Vec<String>,
}

/// The samples have each form of the Grype DB of 2026-12-30, then forms of other sources and typed ones.
/// `question.test.ts` of the web app reads the same file.
#[test]
fn each_form_of_the_grype_db_is_a_question() {
    let samples: Samples = serde_json::from_str(include_str!("vulnerability-ids.json")).unwrap();
    assert!(!samples.accepted.is_empty() && !samples.refused.is_empty());
    for id in &samples.accepted {
        let read = parse(id);
        assert!(
            matches!(&read, Some(Question::Vulnerability(asked)) if asked.eq_ignore_ascii_case(id)),
            "{id}: {read:?}"
        );
    }
    for text in &samples.refused {
        assert_eq!(parse(text), None, "{text}");
    }
    let of = |length: usize| format!("ELSA-{}", "1".repeat(length - 5));
    assert!(parse(&of(LONGEST)).is_some());
    assert_eq!(parse(&of(LONGEST + 1)), None);
}

#[test]
fn a_digest_is_read_alone_or_after_a_name() {
    let digest = format!("sha256:{}", "0a".repeat(32));
    let expected = Some(Question::Digest(Fingerprint {
        digest: digest.clone(),
        name: None,
    }));
    for text in [
        digest.clone(),
        digest.to_uppercase(),
        format!("ghcr.io/team/app:1@{digest}"),
    ] {
        assert_eq!(parse(&text), expected, "{text}");
    }
}

#[test]
fn everything_else_is_refused() {
    let long = format!("a@{}", "1".repeat(LONGEST));
    for text in [
        "",
        "  ",
        "CVE-2021",
        "CVE-2021-1",
        "CVE-21-44228",
        "GHSA-jfh8-c2jp",
        "GHSA-1",
        "log4j",
        "log4j-core",
        "commons-lang3",
        "log4j-2.17.0",
        "log4j-core-2.17.0",
        "openssl-3.0.7",
        "cve 2021 44228",
        "a\0@1",
        "CVE-2021-44228\0b",
        "sha256:12",
        "app@sha256:12",
        "sha512:00",
        "@1.0",
        "a@",
        "@angular/core",
        "a@1@2",
        "pkg:npm/a@1",
        "org.apache.logging.log4j:log4j-core@2.17.0",
        "a@>=2",
        "a@<2",
        "a@<v2",
        "a@≥2",
        "a@^2",
        "a@~2",
        "a@!2",
        "a@=2",
        "a@2 - 3",
        "a@[1,2)",
        "a@1||2",
        "a@x",
        "a@*",
        "a@.x",
        "a@2.x.x",
        "a@2.x.1",
        "a@2.*.1",
        "a@2*",
        "a@2.+",
        "a@2.",
        "a@latest.x",
        &long,
    ] {
        assert_eq!(parse(text), None, "{text:?}");
    }
}

#[test]
fn a_form_of_a_node_is_read_exactly() {
    let sha512 = format!("sha512:{}", "ab".repeat(64));
    let sha1 = format!("sha1:{}", "ab".repeat(20));
    for (name, digest) in [
        ("acme/payments-api", &format!("sha256:{}", "0a".repeat(32))),
        ("@acme/left-pad", &sha512),
        ("left-pad", &sha1),
    ] {
        let expected = Fingerprint {
            digest: digest.clone(),
            name: Some(name.to_owned()),
        };
        let text = format!("software:{name}@{digest}");
        assert_eq!(parse(&text), Some(Question::Digest(expected)), "{text}");
    }
    // A typed question has only the digest of an image.
    assert_eq!(parse(&sha512), None);
    let typed = parse(&format!("left-pad@{sha512}"));
    assert!(!matches!(typed, Some(Question::Digest(_))), "{typed:?}");

    for (text, id) in [
        ("vulnerability:cve-2021-44228", "CVE-2021-44228"),
        ("vulnerability:RHSA-2021:5206", "RHSA-2021:5206"),
        ("vulnerability:ECHO-abcd-efgh", "ECHO-abcd-efgh"),
    ] {
        let expected = Question::Vulnerability(id.to_owned());
        assert_eq!(parse(text), Some(expected), "{text}");
    }
    let part = |text: &str| text.to_owned();
    let place = Workload {
        cluster: part("eu/prod"),
        namespace: part("shop"),
        kind: part("Deployment"),
        name: part("web"),
    };
    assert_eq!(
        parse("place:eu/prod/shop/Deployment/web"),
        Some(Question::Place(place))
    );
}

#[test]
fn the_form_of_a_package_has_no_other_type_case_or_version() {
    for (text, (name, version, package_type), expected) in [
        ("package:npm/@acme/x@1.0", ("@acme/x", "1.0", "npm"), true),
        ("package:npm/@acme/x@1.0", ("@acme/x", "1.0", "deb"), false),
        ("package:npm/@acme/x@1.0", ("@Acme/x", "1.0", "npm"), false),
        ("package:npm/@acme/x@1.0", ("@acme/x", "v1.0", "npm"), false),
        ("package:npm/x@2.x", ("x", "2.1", "npm"), false),
        ("package:deb/x@", ("x", "", "deb"), true),
        ("package:deb/x@", ("x", "1", "deb"), false),
        ("package:npm/x@file:a@b", ("x", "file:a@b", "npm"), true),
        ("package:go/a/b@v1", ("a/b", "v1", "go"), true),
    ] {
        let Some(Question::Exact(exact)) = parse(text) else {
            panic!("{text}: {:?}", parse(text));
        };
        let same = exact.is(name, version, package_type);
        assert_eq!(same, expected, "{text}: {name} {version} {package_type}");
    }
}

#[test]
fn a_form_that_is_not_valid_is_refused() {
    for text in [
        "software:app",
        "software:app@1.0",
        "software:app@sha256:12",
        "package:npm",
        "package:npm/x",
        "package:npm/@acme",
        "vulnerability:",
        "vulnerability:log4j",
        "vulnerability:CVE-2021",
        "vulnerability:a b-c",
        "place:prod",
        "place:prod/shop/web",
        "place:prod/shop//web",
        &format!("software:@sha256:{}", "0a".repeat(32)),
        &format!("package:npm/x@{}", "1".repeat(LONGEST_FORM)),
        // Each `@` would be a read of the graph.
        &format!("package:npm/x{}", "@".repeat(9)),
    ] {
        assert_eq!(parse(text), None, "{text:?}");
    }
    assert!(parse(&format!("package:npm/x@{}", "1".repeat(LONGEST))).is_some());
}

#[test]
fn a_version_matches_with_or_without_its_epoch_and_v() {
    for (question, version, expected) in [
        ("openssl@3.0.7-24.el9", "1:3.0.7-24.el9", true),
        ("openssl@1:3.0.7-24.el9", "1:3.0.7-24.el9", true),
        ("openssl@2:3.0.7-24.el9", "1:3.0.7-24.el9", false),
        ("openssl@3.0.7", "1:3.0.7-24.el9", false),
        ("golang.org/x/net@v0.1.0", "v0.1.0", true),
        ("golang.org/x/net@0.1.0", "v0.1.0", true),
        ("lib@v1.0", "1.0", true),
        ("lib@vendored", "endored", false),
        ("openssl@3.x", "1:3.0.7-24.el9", true),
        ("openssl@1.x", "1:3.0.7-24.el9", false),
        ("lib@2.x", "2", true),
        ("lib@2.x", "2.17.1", true),
        ("lib@2.x", "v2.17.1", true),
        ("lib@2.x", "20.1", false),
        ("lib@2.17.x", "2.17.1", true),
        ("lib@2.17.x", "2.17-rc1", true),
        ("lib@2.17.x", "2.171", false),
        ("openssl@1.0.2.x", "1.0.2k", true),
        ("lib@2.*", "2.0", true),
        ("lib@2.X", "3.2.0", false),
    ] {
        assert_eq!(
            asked(question).covers(version),
            expected,
            "{question} {version}"
        );
    }
}

#[test]
fn a_name_matches_in_any_case_and_a_python_name_in_its_normal_form() {
    assert_eq!(asked("@angular/core@17.0.0").name, "@angular/core");
    for (question, name, package_type, expected) in [
        ("Django@4.x", "django", "python", true),
        ("django@4.x", "Django", "python", true),
        ("Typing_Extensions@4.x", "typing-extensions", "python", true),
        ("typing_extensions@4.x", "typing-extensions", "npm", false),
        ("log4j-core@2.x", "log4j-api", "java-archive", false),
        ("Foo::Bar@1.0", "Foo::Bar", "perl", true),
    ] {
        assert_eq!(
            asked(question).names(name, package_type),
            expected,
            "{question} {name}"
        );
    }
}

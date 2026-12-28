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

#[test]
fn a_digest_is_read_alone_or_after_a_name() {
    let digest = format!("sha256:{}", "0a".repeat(32));
    let expected = Some(Question::Digest(digest.clone()));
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

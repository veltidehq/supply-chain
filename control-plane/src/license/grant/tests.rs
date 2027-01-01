//! Tests of Grant's answer: the pinned Grant on an SBOM with each case that Story 7.1 names, what it does not
//! read, and the parts of its output and stderr that Supply Chain uses.

use std::time::Duration;

use super::*;
use crate::license::{declared::rows, tests::unknown};

const SBOM: &str = include_str!("../../../tests/fixtures/grant/sbom.json");

/// The pinned Grant on `sbom`, called as the job calls it.
async fn grant(sbom: &str) -> Result<Vec<u8>, tools::Error> {
    let program = tools::locate("grant", std::env::var_os("PATH"));
    assert!(program.is_file(), "no grant on PATH; run `mise install`");
    let folder =
        tools::RunFolder::create(&std::env::temp_dir(), "supply-chain-grant-test-").unwrap();
    std::fs::write(folder.path().join(SBOM_FILE), sbom).unwrap();
    std::fs::write(folder.path().join(CONFIG_FILE), CONFIG).unwrap();
    let (args, env) = grant_call(SBOM_FILE, folder.path());
    let output = tools::run(tools::Invocation {
        program: &program,
        args,
        env,
        timeout: Duration::from_secs(60),
        workdir: folder.path(),
    })
    .await
    .map_err(|error| redact(error, &[], folder.path()))?;
    Ok(output.stdout)
}

#[tokio::test]
async fn the_real_grant_gives_each_package_its_licences() {
    let evaluated = parse(&grant(SBOM).await.unwrap()).unwrap();
    let pinned = format!("\"github:anchore/grant\" = \"{}\"", evaluated.grant_version);
    assert!(include_str!("../../../../mise.toml").contains(&pinned));

    let rows = rows(SBOM.as_bytes(), &evaluated.findings).unwrap();
    let shown: Vec<(String, Vec<(&str, bool)>)> = rows
        .iter()
        .map(|row| {
            let licenses = row.licenses.iter();
            (
                format!("{} {}", row.name, row.purl),
                licenses.map(|one| (one.value.as_str(), one.spdx)).collect(),
            )
        })
        .collect();
    let expected: [(&str, &[(&str, bool)]); 14] = [
        (
            "alone pkg:npm/alone@1.0",
            &[("MIT", true), ("MIT OR ISC", true)],
        ),
        ("both pkg:apk/alpine/both@1.0", &[("MPL-2.0 AND MIT", true)]),
        ("expat pkg:deb/debian/expat@1.0", &[("Expat", false)]),
        ("hash pkg:deb/debian/hash@1.0", &[]),
        // Two Java groups: one by its metadata, one by its purl.
        (
            "jar pkg:maven/org.b/jar@1.0",
            &[("GPL-2.0-only WITH Classpath-exception-2.0 OR MIT", true)],
        ),
        ("jar pkg:maven/other/jar@1.0", &[("Apache-2.0", true)]),
        (
            "nested pkg:npm/nested@1.0",
            &[("GPL-2.0-or-later AND (MIT OR LGPL-2.1-only)", true)],
        ),
        ("none pkg:npm/none@1.0", &[]),
        // The package index has no NUL byte either.
        ("nulx ", &[("MIT", true)]),
        ("one pkg:npm/one@1.0", &[("MIT", true)]),
        ("part pkg:npm/part@1.0", &[("MIT AND LicenseRef-x", false)]),
        (
            "plus pkg:npm/plus@1.0",
            &[("GPL-2.0+ OR Apache-1.0+", true)],
        ),
        ("twice pkg:npm/twice@1.0", &[("ISC", true), ("MIT", true)]),
        (
            "words pkg:deb/debian/words@1.0",
            &[("GPL-2+ and MIT or something", false)],
        ),
    ];
    let expected: Vec<(String, Vec<(&str, bool)>)> = expected
        .iter()
        .map(|(name, licenses)| ((*name).to_owned(), licenses.to_vec()))
        .collect();
    assert_eq!(shown, expected);
    let unknown: Vec<&str> = rows
        .iter()
        .filter(|row| unknown(row))
        .map(|row| row.name.as_str())
        .collect();
    assert_eq!(unknown, ["expat", "hash", "none", "part", "words"]);
}

#[tokio::test]
async fn an_sbom_without_packages_is_read_and_no_sbom_is_a_failure() {
    let mut empty: serde_json::Value = serde_json::from_str(SBOM).unwrap();
    empty["artifacts"] = serde_json::json!([]);
    let evaluated = parse(&grant(&empty.to_string()).await.unwrap()).unwrap();
    assert_eq!(evaluated.findings, []);

    let refused = grant(r#"{"artifacts": []}"#).await.unwrap_err();
    let tools::Error::Exit { code, stderr } = refused else {
        panic!("{refused}")
    };
    assert_eq!(code, Some(1));
    assert_eq!(
        stderr,
        "unable to determine SBOM or licenses for sbom.json: sbom format not recognized"
    );
}

/// A Grant output with `evaluation` as its only target.
fn output(evaluation: &str) -> String {
    format!(r#"{{"version": "0.8.1", "run": {{"targets": [{{"evaluation": {evaluation}}}]}}}}"#)
}

#[test]
fn an_error_no_target_or_no_version_is_no_answer() {
    let error = output(r#"{"status": "error", "findings": {"packages": []}}"#);
    assert!(matches!(parse(error.as_bytes()), Err(Error::Unread)));
    let none = br#"{"version": "0.8.1", "run": {"targets": []}}"#;
    assert!(matches!(parse(none), Err(Error::Unread)));
    let unnamed = br#"{"run": {"targets": []}}"#;
    assert!(matches!(parse(unnamed), Err(Error::Json(_))));
    assert!(matches!(parse(b"NAME LICENSE"), Err(Error::Json(_))));
    let null = output(r#"{"status": "compliant", "findings": {"packages": null}}"#);
    assert_eq!(parse(null.as_bytes()).unwrap().findings, []);
}

#[test]
fn the_reason_has_no_debug_noise_and_is_cut() {
    let folder = Path::new("/tmp/supply-chain-grant-run");
    let words = |stderr: &str| {
        let error = tools::Error::Exit {
            code: Some(2),
            stderr: stderr.to_owned(),
        };
        match redact(error, &[], folder) {
            tools::Error::Exit { stderr, .. } => stderr,
            other => panic!("{other}"),
        }
    };
    assert_eq!(
        words(
            "[0000] DEBUG config file: grant.yaml\n\
             [0001] DEBUG unable to get license by ID: X; no matching spdx id found\n\
             [0003] ERROR /tmp/supply-chain-grant-run/sbom.json\0 is broken\n"
        ),
        "ERROR <run folder>/sbom.json is broken"
    );
    assert_eq!(words("[0000] DEBUG config file: grant.yaml\n"), "");
    let long = words(&format!("{}é", "é".repeat(400)));
    assert!(long.len() <= 500 && long.ends_with('é'));
}

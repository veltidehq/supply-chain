//! Unit tests of the parser of the GitHub records and of the folder of a read.

use serde_json::{Value, json};

use super::*;

fn record(id: &str, aliases: &[&str], packages: Value) -> Value {
    json!({ "vulnerability": { "id": id, "aliases": aliases, "provider": "github" }, "packages": packages })
}

#[test]
fn a_record_with_packages_joins_the_one_cve_that_it_names() {
    let some = json!([{ "package": { "name": "left-pad", "ecosystem": "npm" } }]);
    let bare = json!({ "vulnerability": { "id": "GHSA-5" }, "packages": some });
    let output = json!([
        record("GHSA-1", &["CVE-2026-1", "PYSEC-1"], some.clone()),
        // The same record for another ecosystem.
        record("GHSA-1", &["CVE-2026-1"], some.clone()),
        record("GHSA-2", &["CVE-2026-2", "CVE-2026-3"], some.clone()),
        record("GHSA-3", &["CVE-2026-4"], some.clone()),
        record("GHSA-3", &["CVE-2026-5"], some.clone()),
        record("GHSA-3", &["CVE-2026-4"], some.clone()),
        record("GHSA-4", &["CVE-2026-6"], json!([])),
        bare,
        record("CVE-2026-7", &["CVE-2026-8"], some),
    ]);
    let expected = Named {
        ids: vec!["GHSA-1".to_owned()],
        cves: vec!["CVE-2026-1".to_owned()],
    };
    assert_eq!(parse(output.to_string().as_bytes()).unwrap(), expected);
}

#[test]
fn an_output_that_is_broken_or_has_no_record_is_an_error() {
    let some = record("GHSA-1", &["CVE-2026-1"], json!([{}])).to_string();
    assert!(parse(format!("[{some}]").as_bytes()).is_ok());
    let without = format!("[{}]", record("GHSA-1", &["CVE-2026-1"], json!([])));
    let (cut, twice) = (format!("[{some},"), format!("[{some}][]"));
    for refused in ["", "null", "{}", "[]", "[{}]", &without, &cut, &twice] {
        assert!(parse(refused.as_bytes()).is_err(), "{refused:?}");
    }
}

#[test]
fn a_start_removes_the_folder_of_a_killed_read() {
    let parent = std::env::temp_dir().join(format!("supply-chain-sweep-{}", uuid::Uuid::now_v7()));
    std::fs::create_dir_all(&parent).unwrap();
    // Forgotten, as a killed process leaves it.
    std::mem::forget(tools::RunFolder::create(&parent, RUN_FOLDER).unwrap());
    // The sweep of `main.rs`.
    tools::sweep(&parent, crate::scan::RUN_FOLDER);
    assert_eq!(std::fs::read_dir(&parent).unwrap().count(), 0);
    std::fs::remove_dir_all(parent).unwrap();
}

//! Story 4.1 feeds settings (no database): a zero DB update interval refuses the start; Story 4.3:
//! so does a zero enrichment interval; Story 4.12: an OSV exclusion entry that is no purl prefix;
//! Story 4.7: a zero or unitless stale threshold; Story 6.1: such a graph check interval.

use std::time::Duration;

use crate::blackbox::{Settings, TestResult, s3_stub::S3Stub};

#[test]
fn a_bad_setting_refuses_to_start() -> TestResult {
    let object_store = S3Stub::start(true)?;
    for (variable, value) in [
        ("SUPPLY_CHAIN_FEEDS_UPDATE_INTERVAL", "0s"),
        ("SUPPLY_CHAIN_ENRICHMENT_UPDATE_INTERVAL", "0s"),
        // Story 4.4: only `fleet` or `full`; Story 4.12: or `ids`.
        ("SUPPLY_CHAIN_OSV_MODE", "mirror"),
        // Story 4.12: a JSON list of purl prefixes only; the refusal names the bad entry.
        (
            "SUPPLY_CHAIN_OSV_EXCLUDE",
            r#"["pkg:npm/ok/", "npm/@acme/"]"#,
        ),
        ("SUPPLY_CHAIN_OSV_EXCLUDE", r#"["pkg:/x"]"#),
        ("SUPPLY_CHAIN_OSV_EXCLUDE", r#"["pkg:npm"]"#),
        ("SUPPLY_CHAIN_OSV_EXCLUDE", "pkg:npm/@acme/"),
        // Story 4.7: like the other interval settings.
        ("SUPPLY_CHAIN_STALE_AFTER_KEV", "0h"),
        ("SUPPLY_CHAIN_BUNDLE_STALE_AFTER", "7"),
        // Story 6.1: so is the interval of the graph check.
        ("SUPPLY_CHAIN_GRAPH_CHECK_INTERVAL", "0h"),
        ("SUPPLY_CHAIN_GRAPH_CHECK_INTERVAL", "24"),
    ] {
        let mut settings = Settings::without_database(&object_store.endpoint())?;
        settings.serve_env.push((variable, Some(value.to_owned())));
        let run = settings.serve_to_exit(Duration::from_secs(20))?;
        assert_ne!(run.code, Some(0), "{}", run.output);
        assert!(
            run.output.contains(variable),
            "the message names the variable:\n{}",
            run.output
        );
        if let Some(entry) = ["npm/@acme/", "pkg:/x", "pkg:npm"]
            .into_iter()
            .find(|entry| value.contains(&format!("\"{entry}\"")))
        {
            let named = run.output.contains(&format!("{entry:?}"));
            assert!(named, "the message names {entry}:\n{}", run.output);
        }
    }
    Ok(())
}

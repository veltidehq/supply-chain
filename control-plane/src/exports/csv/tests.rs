//! The CSV: what a cell looks like, and which value stands under which header.

use serde_json::{Value, json};
use supply_chain_httpapi::models::{ExportFormat, ExportView};

use super::*;
use crate::exports::view::Asked;

const ID: &str = "01990000-0000-7000-8000-000000000001";
const AT: &str = "2026-11-06T09:00:00Z";

#[test]
fn a_cell_never_runs_and_always_reads_back() {
    for (cell, written) in [
        ("plain", "plain"),
        ("=1+1", "'=1+1"),
        ("+1", "'+1"),
        ("-1", "'-1"),
        ("@angular/core", "'@angular/core"),
        ("\t=1", "'\t=1"),
        ("\r=1", "\"'\r=1\""),
        ("a,b", "\"a,b\""),
        ("say \"hi\"", "\"say \"\"hi\"\"\""),
        ("=HYPERLINK(\"x\",1)", "\"'=HYPERLINK(\"\"x\"\",1)\""),
        ("two\nlines", "\"two\nlines\""),
        ("", ""),
    ] {
        let mut out = String::new();
        line(&mut out, &[cell.to_owned(), "end".to_owned()]);
        assert_eq!(out, format!("{written},end\r\n"), "{cell:?}");
    }
}

/// The lines of a file of one row whose cells have no comma; `kev` is whether the exploited list is there.
fn lines(rows: Rows, kev: bool) -> Vec<String> {
    let mut sources = vec![json!({ "name": "grype_db", "version": "v6", "count": 1, "at": AT })];
    if kev {
        sources.push(json!({ "name": "kev", "version": "2026.11.05", "count": 1 }));
    }
    let provenance = json!({ "sources": sources, "freshness": [], "caveats": [],
        "coverage": { "in_scope": 1, "sbomd": 1, "scanned": 1, "failed": 0, "unsupported": 0,
            "no_database": 0, "waiting": 0 } });
    let view = View {
        title: "Software: all".to_owned(),
        asked: Asked::default(),
        facts: Vec::new(),
        provenance: serde_json::from_value(provenance).unwrap(),
        checked_at: Some(AT.parse().unwrap()),
        rows,
        answer: None,
    };
    let record = Record {
        id: ID.parse().unwrap(),
        view: ExportView::Software,
        format: ExportFormat::Csv,
        title: view.title.clone(),
        asked: Asked::default(),
        rows: 1,
        caveats: Vec::new(),
        created_at: AT.parse().unwrap(),
        created_by: "priya".to_owned(),
    };
    let text = String::from_utf8(file(&view, &record)).unwrap();
    let text = text.strip_prefix('\u{feff}').unwrap();
    text.lines().map(str::to_owned).collect()
}

/// The one row as the values that stand under each header, without the empty ones.
fn row(rows: Rows, kev: bool) -> Vec<(String, String)> {
    let lines = lines(rows, kev);
    let [.., header, row] = &lines[..] else {
        panic!("{lines:?}")
    };
    assert_eq!(header.split(',').count(), row.split(',').count());
    header
        .split(',')
        .zip(row.split(','))
        .filter(|(_, value)| !value.is_empty())
        .map(|(name, value)| (name.to_owned(), value.to_owned()))
        .collect()
}

fn pairs(expected: &[(&str, &str)]) -> Vec<(String, String)> {
    expected
        .iter()
        .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
        .collect()
}

fn without(mut row: Vec<(String, String)>, names: &[&str]) -> Vec<(String, String)> {
    row.retain(|(name, _)| !names.contains(&name.as_str()));
    row
}

fn finding(kev: bool) -> Rows {
    let cvss = json!({ "record": "CVE-1", "version": "3.1", "vector": "x", "base_score": 9.8,
        "retrieved_at": AT });
    let group = if kev { "exploited" } else { "critical" };
    let one = json!({ "id": "i1", "vulnerability_id": "CVE-1", "group": group, "severity": "critical", "kev": kev,
        "package": { "name": "log4j-core", "version": "2.14.1", "type": "java-archive",
            "purl": "pkg:maven/x/log4j-core@2.14.1" },
        "places": 7, "mixed": 2, "own_decisions": 3, "needs_attention": true,
        "first_place": { "name": "app", "version": "1.0" }, "triage_status": "mitigated",
        "fix": { "state": "fixed", "versions": ["2.17.1", "2.12.4"] },
        "sources": ["grype_db", "osv"],
        "details": { "aliases": ["CVE-1", "GHSA-1"], "cvss": [cvss] } });
    Rows::Findings(vec![serde_json::from_value(one).unwrap()])
}

#[test]
fn a_finding_has_each_value_under_its_header() {
    let expected = pairs(&[
        ("vulnerability", "CVE-1"),
        ("aliases", "CVE-1; GHSA-1"),
        ("package", "log4j-core"),
        ("version", "2.14.1"),
        ("package_type", "java-archive"),
        ("purl", "pkg:maven/x/log4j-core@2.14.1"),
        ("group", "exploited"),
        ("severity", "critical"),
        ("kev", "true"),
        ("cvss", "9.8"),
        ("cvss_version", "3.1"),
        ("fix_state", "fixed"),
        ("fix_versions", "2.17.1; 2.12.4"),
        ("triage_status", "mitigated"),
        ("places", "7"),
        ("places_with_other_status", "2"),
        ("first_place", "app 1.0"),
        ("sources", "grype_db; osv"),
    ]);
    assert_eq!(row(finding(true), true), expected);
    let listed = |rows, kev| {
        let row = row(rows, kev).into_iter();
        row.filter(|(name, _)| name == "kev")
            .map(|(_, value)| value)
            .next()
    };
    assert_eq!(listed(finding(false), true).as_deref(), Some("false"));
    assert_eq!(listed(finding(false), false), None, "no list, no answer");

    let Rows::Findings(mut licence) = finding(false) else {
        unreachable!()
    };
    licence[0].group = models::SeverityGroup::Licence;
    licence[0].severity = None;
    let licence = row(Rows::Findings(licence), true);
    assert!(licence.contains(&("group".to_owned(), "licence".to_owned())));
    assert!(!licence.iter().any(|(name, _)| name == "severity"));
}

fn artifact(state: &str) -> Value {
    json!({ "id": ID, "name": "payments-api", "version": "3.4.1", "type": "image", "state": state,
        "source": { "kind": "registry", "connection_id": ID, "host": "ghcr.io" },
        "issues": 5, "package_count": 214,
        "deployment": { "copies": 4, "clusters": 2, "last_deployed_at": AT } })
}

#[test]
fn software_has_each_value_under_its_header_and_unknown_stays_empty() {
    let software = |reported| Rows::Software {
        items: vec![serde_json::from_value(artifact("checked")).unwrap()],
        reported,
    };
    let expected = pairs(&[
        ("software", "payments-api"),
        ("version", "3.4.1"),
        ("type", "image"),
        ("source", "ghcr.io"),
        ("state", "checked"),
        ("findings", "5"),
        ("packages", "214"),
        ("deployed", "true"),
        ("copies", "4"),
        ("clusters", "2"),
        ("last_deployed_at", AT),
    ]);
    assert_eq!(row(software(true), true), expected);
    assert_eq!(
        row(software(false), true),
        without(expected, &["deployed", "copies", "clusters"])
    );
}

fn affected(state: &str, findings: &Value, reported: bool) -> Rows {
    let one = json!({ "software": artifact(state), "digest": "sha256:9f",
        "places": [{ "cluster_id": ID, "cluster": "prod", "namespace": "shop",
            "workload_kind": "Deployment", "workload_name": "web", "copies": 4 }],
        "packages": [{ "package": { "name": "log4j-core", "version": "2.14.1", "type": "java-archive" },
            "findings": findings }] });
    Rows::Affected {
        items: vec![serde_json::from_value(one).unwrap()],
        reported,
    }
}

#[test]
fn affected_software_has_each_value_under_its_header_and_unknown_stays_empty() {
    let at = |id: &str, group: &str, severity: &str, status: &str| {
        json!({ "id": id, "vulnerability_id": id, "group": group, "severity": severity,
            "kev": group == "exploited", "position": if group == "exploited" { 1 } else { 2 },
            "status": status })
    };
    // The severity is the highest of all, also when only a lower one is exploited; the cells have the order
    // of the positions.
    let findings = json!([
        at("CVE-2", "high", "high", "accepted"),
        at("CVE-1", "exploited", "low", "untriaged")
    ]);
    let expected = pairs(&[
        ("software", "payments-api"),
        ("version", "3.4.1"),
        ("digest", "sha256:9f"),
        ("state", "checked"),
        ("deployed", "true"),
        ("copies", "4"),
        ("places", "prod/shop/Deployment/web (4)"),
        ("packages", "log4j-core@2.14.1"),
        ("vulnerabilities", "CVE-1; CVE-2"),
        ("severity", "high"),
        ("kev", "true"),
        ("triage_status", "untriaged; accepted"),
    ]);
    assert_eq!(row(affected("checked", &findings, true), true), expected);
    assert_eq!(
        row(affected("checked", &findings, false), true),
        without(expected, &["deployed", "copies"])
    );
    // Only checked software can have no exploited finding.
    for (state, listed, kev) in [
        ("checked", true, Some("false")),
        ("checked", false, None),
        ("failed", true, None),
    ] {
        let row = row(affected(state, &json!([]), true), listed);
        let found = row.iter().find(|(name, _)| name == "kev");
        assert_eq!(found.map(|(_, value)| value.as_str()), kev, "{state}");
        assert!(row.contains(&("state".to_owned(), state.to_owned())));
    }
}

#[test]
fn the_facts_name_the_last_check_and_each_source_with_its_time() {
    let lines = lines(finding(true), true);
    for fact in [
        format!("Last checked,{AT}"),
        format!("Source,grype_db v6 of {AT}"),
        "Source,kev 2026.11.05".to_owned(),
    ] {
        assert!(lines.contains(&fact), "{fact}: {lines:?}");
    }
}

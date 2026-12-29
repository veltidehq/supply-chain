//! `grype db search --vuln <ID>` (N5): the records of the Grype DB that name affected packages for an ID.
//! Grype does not resolve aliases; each record lists its own. Supply Chain never reads the DB itself.

use std::{path::Path, time::Duration};

use serde::{Deserialize, de::IgnoredAny};
use serde_json::Value;

use super::{Database, Error, Feeds, db_env, steady};
use crate::{
    scan::{Cvss, Score},
    tools,
};

/// NOTE: `scan::RUN_FOLDER` (`supply-chain-grype-`) covers it in the start's sweep.
const RUN_FOLDER: &str = "supply-chain-grype-search-";
/// A search takes about 1 s on a warm disk, and 10 to 13 s for the IDs with the most packages.
const TIMEOUT: Duration = Duration::from_secs(30);
/// The providers whose description is about the vulnerability, not about one distribution's update.
const DESCRIBED_BY: [&str; 2] = ["nvd", "github"];

/// What the Grype DB says about the searched IDs.
#[derive(Debug, Default, PartialEq)]
pub struct Found {
    /// The ID and the aliases of each record.
    pub records: Vec<Vec<String>>,
    pub description: Option<String>,
    pub cvss: Vec<Cvss>,
}

#[derive(Deserialize)]
struct Entry {
    vulnerability: Vulnerability,
    #[serde(default)]
    packages: Vec<IgnoredAny>,
}

#[derive(Deserialize)]
struct Vulnerability {
    id: String,
    #[serde(default)]
    aliases: Vec<String>,
    #[serde(default)]
    description: String,
    #[serde(default)]
    provider: String,
    #[serde(default)]
    severities: Vec<Severity>,
}

#[derive(Deserialize)]
struct Severity {
    source: Option<String>,
    /// A word, or an object for a CVSS entry.
    value: Value,
}

impl Severity {
    fn cvss(&self, record: &str) -> Option<Cvss> {
        let text = |field: &str| self.value.get(field).and_then(Value::as_str);
        let score = self.value.pointer("/metrics/baseScore")?.as_f64()?;
        Some(Cvss {
            record: record.to_owned(),
            source: self.source.clone().filter(|source| !source.is_empty()),
            version: text("version").unwrap_or_default().to_owned(),
            vector: text("vector")
                .filter(|vector| !vector.is_empty())?
                .to_owned(),
            base_score: Score(score),
        })
    }
}

/// The records with affected packages; None when there is none.
fn parse(bytes: &[u8]) -> Result<Option<Found>, serde_json::Error> {
    let mut entries: Vec<Entry> = serde_json::from_slice(bytes)?;
    entries.retain(|entry| !entry.packages.is_empty());
    if entries.is_empty() {
        return Ok(None);
    }
    entries.sort_by_key(|entry| {
        let provider = &entry.vulnerability.provider;
        (DESCRIBED_BY.iter().position(|name| name == provider)).unwrap_or(DESCRIBED_BY.len())
    });
    let mut found = Found::default();
    for Entry { vulnerability, .. } in entries {
        for severity in &vulnerability.severities {
            let entry = severity.cvss(&vulnerability.id);
            found
                .cvss
                .extend(entry.filter(|entry| !found.cvss.contains(entry)));
        }
        if found.description.is_none() && !vulnerability.description.trim().is_empty() {
            found.description = Some(vulnerability.description);
        }
        let mut ids = vulnerability.aliases;
        ids.push(vulnerability.id);
        ids.sort();
        ids.dedup();
        if !found.records.contains(&ids) {
            found.records.push(ids);
        }
    }
    Ok(Some(found))
}

/// `db_env` for a search. The import checked the DB; hashing it again would take 2 s more for each question.
pub(super) fn search_env(database: &Database, home: &Path) -> Vec<(String, String)> {
    let mut env = db_env(&database.folder, home);
    for name in ["GRYPE_DB_AUTO_UPDATE", "GRYPE_DB_VALIDATE_BY_HASH_ON_START"] {
        env.push((name.to_owned(), "false".to_owned()));
    }
    env
}

impl Feeds {
    /// What `database` says about `ids`; None when it has no affected package for any of them.
    pub async fn search(
        &self,
        database: &Database,
        ids: &[String],
    ) -> Result<Option<Found>, Error> {
        let folder = tools::RunFolder::create(&std::env::temp_dir(), RUN_FOLDER)?;
        // NOTE: above its default limit of 5,000 packages Grype fails, so such an ID would never have an answer.
        let mut args: Vec<String> = ["db", "search", "-o", "json", "--limit", "0"]
            .map(str::to_owned)
            .to_vec();
        args.extend(ids.iter().flat_map(|id| ["--vuln".to_owned(), id.clone()]));
        let env = search_env(database, folder.path());
        let output = tools::run(tools::Invocation {
            program: &self.grype,
            args,
            env,
            timeout: TIMEOUT,
            workdir: folder.path(),
        })
        .await
        .map_err(|error| steady(error, folder.path()))?;
        tracing::info!(
            run_ms = tools::millis(output.elapsed),
            bytes = output.stdout.len(),
            db = database.version,
            "Grype DB searched"
        );
        parse(&output.stdout).map_err(|error| Error::Search(error.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn a_search_gives_the_ids_the_best_description_and_each_cvss_once() {
        let cvss = json!({ "scheme": "CVSS", "source": "nvd@nist.gov", "rank": 1, "value": {
            "vector": "CVSS:3.1/AV:N", "version": "3.1", "metrics": { "baseScore": 10 } } });
        let word = json!({ "scheme": "CHMLN", "value": "critical", "rank": 1 });
        let entry = |provider: &str, id: &str, aliases: Value, packages: Value| {
            json!({ "packages": packages, "vulnerability": { "id": id, "provider": provider,
                "aliases": aliases, "description": format!("{provider} says."),
                "severities": [word, cvss, cvss] } })
        };
        let some = json!([{ "package": { "name": "log4j" } }]);
        let output = json!([
            entry("fedora", "CVE-2021-1", json!(["CVE-2021-1"]), some.clone()),
            entry("nvd", "CVE-2021-1", json!([]), some.clone()),
            entry("github", "GHSA-1", json!(["CVE-2021-1"]), some),
            entry("empty", "CVE-2021-2", json!([]), json!([])),
        ]);
        let found = parse(output.to_string().as_bytes()).unwrap().unwrap();
        assert_eq!(
            found.records,
            [vec!["CVE-2021-1"], vec!["CVE-2021-1", "GHSA-1"]]
        );
        assert_eq!(found.description.as_deref(), Some("nvd says."));
        let scored: Vec<(&str, f64)> = (found.cvss.iter())
            .map(|cvss| (cvss.record.as_str(), cvss.base_score.0))
            .collect();
        assert_eq!(scored, [("CVE-2021-1", 10.0), ("GHSA-1", 10.0)]);
    }

    #[test]
    fn only_an_affected_package_makes_an_id_known_and_a_broken_output_is_an_error() {
        let bare = json!([{ "vulnerability": { "id": "CVE-2021-1" }, "packages": [] }]);
        for known in ["[]".to_owned(), bare.to_string()] {
            assert_eq!(parse(known.as_bytes()).unwrap(), None);
        }
        for broken in ["", "null", "{}", "no JSON"] {
            assert!(parse(broken.as_bytes()).is_err(), "{broken:?}");
        }
    }
}

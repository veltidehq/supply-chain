//! The IDs of a question (N5 item 3): the asked one and those that share a record with it. A record that
//! names several CVEs joins none of them, so a question about one CVE never answers for another.

use std::collections::BTreeSet;

use sqlx::{AssertSqlSafe, PgConnection};

use crate::enrichment::records::IN_SCOPE;

/// More rounds than any chain of records needs; each adds the records of the IDs of the round before.
const ROUNDS: usize = 8;

/// The IDs that one record says are the same vulnerability; `key` for a finding.
#[derive(Clone, Debug, sqlx::FromRow)]
pub struct Record {
    pub key: Option<String>,
    pub ids: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct Aliases {
    /// The asked ID as typed and in the cases that databases use.
    asked: Vec<String>,
    ids: BTreeSet<String>,
    /// The CVEs of the records of the question that name several, which join none.
    several: BTreeSet<String>,
}

fn is_cve(id: &str) -> bool {
    id.starts_with("CVE-")
}

impl Aliases {
    pub fn new(asked: &str) -> Self {
        let mut cases = vec![asked.to_owned(), asked.to_ascii_uppercase()];
        if let Some((database, rest)) = asked.split_once('-') {
            let database = database.to_ascii_uppercase();
            cases.push(format!("{database}-{}", rest.to_ascii_lowercase()));
        }
        cases.dedup();
        Self {
            asked: cases,
            ids: BTreeSet::new(),
            several: BTreeSet::new(),
        }
    }

    /// The IDs, sorted; the asked one when no record has it.
    pub fn ids(&self) -> Vec<String> {
        if self.ids.is_empty() {
            return self.asked.iter().take(1).cloned().collect();
        }
        self.ids.iter().cloned().collect()
    }

    /// The key ID: the CVE when the IDs name one CVE, else the asked ID.
    pub fn id(&self) -> String {
        let ids = self.ids();
        let mut cves = ids.iter().filter(|id| is_cve(id));
        match (cves.next(), cves.next()) {
            (Some(cve), None) => cve.clone(),
            _ => (ids.iter().find(|id| self.is_asked(id)).or(ids.first()))
                .cloned()
                .unwrap_or_default(),
        }
    }

    fn is_asked(&self, id: &str) -> bool {
        self.asked
            .iter()
            .any(|asked| asked.eq_ignore_ascii_case(id))
    }

    /// The asked ID as its records write it, with the CVEs of an advisory that the question does not cover;
    /// none when a CVE is asked.
    pub fn not_covered(&self) -> (String, Vec<String>) {
        let asked = (self.ids.iter().find(|id| self.is_asked(id)))
            .or(self.asked.first())
            .cloned()
            .unwrap_or_default();
        if self.asked.iter().any(|id| is_cve(id)) {
            return (asked, Vec::new());
        }
        (asked, self.several.difference(&self.ids).cloned().collect())
    }

    /// Joins the IDs of `records`; true when that gave a new one.
    pub fn join(&mut self, records: &[Record]) -> bool {
        let known = self.ids.clone();
        let has_cve = known.iter().any(|id| is_cve(id)) || self.asked.iter().any(|id| is_cve(id));
        for Record { ids, .. } in records {
            let direct = ids.iter().any(|id| self.is_asked(id));
            self.ids.extend(
                ids.iter()
                    .filter(|id| self.is_asked(id))
                    .cloned()
                    .collect::<Vec<_>>(),
            );
            let cves: BTreeSet<&String> = ids.iter().filter(|id| is_cve(id)).collect();
            // Through another alias, only a record of a CVE that is already known, or of none.
            let through = ids.iter().any(|id| known.contains(id))
                && (!has_cve || cves.iter().all(|cve| known.contains(*cve)));
            if !direct && !through {
                continue;
            }
            if cves.len() <= 1 {
                self.ids.extend(ids.iter().cloned());
            } else {
                self.several.extend(cves.into_iter().cloned());
            }
        }
        self.ids.len() > known.len()
    }

    /// Whether a finding with these aliases is about the question: it names the asked ID, or one of the
    /// others while it names no other CVE instead.
    fn covers(&self, aliases: &[String]) -> bool {
        let mut cves = aliases.iter().filter(|id| is_cve(id)).peekable();
        aliases.iter().any(|id| self.is_asked(id))
            || (aliases.iter().any(|id| self.ids.contains(id))
                && (cves.peek().is_none() || cves.any(|cve| self.ids.contains(cve))))
    }

    /// Joins what the findings in scope, the OSV records and the GitHub records of the Grype DB say, and
    /// gives the key IDs of the findings that the question is about.
    pub async fn read(&mut self, sql: &mut PgConnection) -> sqlx::Result<Vec<String>> {
        let mut records = Vec::new();
        for _ in 0..ROUNDS {
            let ids: Vec<String> = self.ids.iter().chain(&self.asked).cloned().collect();
            records = sqlx::query_as(AssertSqlSafe(format!(
                "SELECT DISTINCT f.vulnerability_id AS key, f.aliases AS ids FROM scan.findings f \
                 JOIN inventory.artifacts a ON a.id = f.artifact_id \
                 WHERE {IN_SCOPE} AND f.aliases && $1 UNION ALL \
                 SELECT NULL, o.keys FROM enrichment.osv_records o \
                 WHERE o.keys && $1 AND o.withdrawn IS NULL UNION ALL \
                 SELECT NULL, ARRAY[g.id, g.cve] FROM feeds.github_ids g \
                 WHERE g.id = ANY ($1) OR g.cve = ANY ($1)"
            )))
            .bind(ids)
            .persistent(false)
            .fetch_all(&mut *sql)
            .await?;
            if !self.join(&records) {
                break;
            }
        }
        let keys: BTreeSet<String> = records
            .into_iter()
            .filter(|record| self.covers(&record.ids))
            .filter_map(|record| record.key)
            .collect();
        Ok(keys.into_iter().collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(ids: &[&str]) -> Record {
        Record {
            key: None,
            ids: ids.iter().map(|id| (*id).to_owned()).collect(),
        }
    }

    /// The IDs after as many rounds as `records` need.
    fn joined(asked: &str, records: &[Record]) -> Aliases {
        let mut aliases = Aliases::new(asked);
        while aliases.join(records) {}
        aliases
    }

    #[test]
    fn a_cve_and_its_other_ids_give_the_same_ids() {
        let records = [
            record(&["CVE-2021-0001", "GHSA-aaaa-aaaa-aaaa"]),
            record(&["CVE-2021-0001", "PYSEC-2021-1"]),
        ];
        let all = ["CVE-2021-0001", "GHSA-aaaa-aaaa-aaaa", "PYSEC-2021-1"];
        for asked in all.into_iter().chain(["pysec-2021-1"]) {
            let aliases = joined(asked, &records);
            assert_eq!(aliases.ids(), all, "{asked}");
            assert_eq!(aliases.id(), "CVE-2021-0001", "{asked}");
        }
    }

    #[test]
    fn a_question_about_one_cve_never_becomes_one_about_another() {
        let advisory = record(&["CVE-2021-0001", "CVE-2021-0002", "ELSA-2021-1"]);
        let shared = [
            advisory.clone(),
            record(&["CVE-2021-0001", "GHSA-aaaa-aaaa-aaaa"]),
            record(&["CVE-2021-0002", "GHSA-aaaa-aaaa-aaaa"]),
        ];
        let one = joined("CVE-2021-0001", &shared);
        assert_eq!(one.ids(), ["CVE-2021-0001", "GHSA-aaaa-aaaa-aaaa"]);
        assert!(
            one.covers(&advisory.ids),
            "the advisory names the asked CVE"
        );
        assert!(!one.covers(&shared[2].ids), "a finding of the other CVE");
        assert!(one.covers(&["GHSA-aaaa-aaaa-aaaa".to_owned()]));

        // The advisory itself is one question, and joins none of its CVEs.
        let whole = joined("elsa-2021-1", &shared);
        assert_eq!(whole.ids(), ["ELSA-2021-1"]);
        assert_eq!(whole.id(), "ELSA-2021-1");
        let cves = |of: &[&str]| of.iter().map(|id| (*id).to_owned()).collect::<Vec<_>>();
        let two = cves(&["CVE-2021-0001", "CVE-2021-0002"]);
        assert_eq!(whole.not_covered(), ("ELSA-2021-1".to_owned(), two.clone()));
        assert!(one.not_covered().1.is_empty(), "a CVE covers itself");
        // The ID that both CVEs share is a question about both.
        let both = joined("GHSA-aaaa-aaaa-aaaa", &shared);
        assert_eq!(both.ids().len(), 3);
        assert_eq!(both.id(), "GHSA-aaaa-aaaa-aaaa");
        assert!(both.not_covered().1.is_empty(), "it answers for both");

        // One record joins a CVE and another names two: the caveat is about the asked ID and the other CVE.
        let mixed = [advisory.clone(), record(&["CVE-2021-0001", "ELSA-2021-1"])];
        let mixed = joined("elsa-2021-1", &mixed);
        assert_eq!(mixed.id(), "CVE-2021-0001");
        let rest = cves(&["CVE-2021-0002"]);
        assert_eq!(mixed.not_covered(), ("ELSA-2021-1".to_owned(), rest));
        // The advisory can be another ID of the asked one.
        let chain = [record(&["ELSA-2021-1", "GHSA-bbbb-bbbb-bbbb"]), advisory];
        assert_eq!(joined("GHSA-bbbb-bbbb-bbbb", &chain).not_covered().1, two);
    }

    #[test]
    fn an_id_without_a_record_stands_alone() {
        let aliases = joined("CVE-2021-0001", &[]);
        assert_eq!(aliases.ids(), ["CVE-2021-0001"]);
        assert_eq!(aliases.id(), "CVE-2021-0001");
        assert!(!aliases.covers(&["CVE-2021-0002".to_owned()]));
    }
}

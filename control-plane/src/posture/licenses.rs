//! License coverage (Story 7.1): the software in scope with a stored SBOM by its license evaluation, its gap and
//! the Grant versions. Only the posture answer has it: it changes nothing that a vulnerability answer says.

use std::collections::BTreeMap;

use sqlx::{AssertSqlSafe, PgConnection};
use supply_chain_httpapi::models::{self, GapKind};

use super::{
    Error, gap_of,
    store::{GapPart, MICROS, SCOPE, Version},
    version_source,
};
use crate::license::policy;

/// The evaluation of each piece of software from the source that counts; one of an earlier SBOM does not.
const EVALUATED: &str = "FROM scope s \
     JOIN inventory.sboms b ON b.artifact_id = s.id AND b.status = 'done' \
     JOIN inventory.connections c ON c.id = s.connection_id \
     JOIN license.current_sources r ON r.artifact_id = s.id \
     LEFT JOIN license.evaluations e ON e.artifact_id = s.id AND e.source = r.source \
     AND e.sbom_digest = b.sbom_digest ";

#[derive(sqlx::FromRow)]
struct Read {
    #[sqlx(flatten)]
    part: GapPart,
    /// Only of a `done` evaluation.
    grant_version: Option<String>,
    at_us: Option<i64>,
    judging: i64,
}

#[derive(Debug, Default)]
pub struct Facts {
    /// By state (`done`, `failed`, `waiting`), connection and, of `done`, Grant version.
    pub parts: Vec<GapPart>,
    pub versions: Vec<Version>,
    /// The `done` ones that the current licence policy has not judged yet (Story 7.3).
    pub judging: i64,
}

pub async fn read(sql: &mut PgConnection) -> Result<Facts, Error> {
    let rows: Vec<Read> = sqlx::query_as(AssertSqlSafe(format!(
        "{SCOPE}SELECT coalesce(e.status, 'waiting') AS state, c.id AS connection_id, c.url, \
         e.grant_version, count(*) AS count, \
         floor(extract(epoch FROM max(e.evaluated_at)) {MICROS} AS at_us, \
         count(*) FILTER (WHERE e.status = 'done' AND e.policy_version IS DISTINCT FROM {}) AS judging \
         {EVALUATED} GROUP BY 1, c.id, c.url, e.grant_version",
        policy::CURRENT
    )))
    .fetch_all(sql)
    .await?;
    let mut versions: BTreeMap<String, Version> = BTreeMap::new();
    for row in &rows {
        let Some(version) = &row.grant_version else {
            continue;
        };
        let of = versions.entry(version.clone()).or_insert_with(|| Version {
            name: "grant".to_owned(),
            version: version.clone(),
            count: 0,
            at_us: None,
        });
        of.count += row.part.count;
        of.at_us = of.at_us.max(row.at_us);
    }
    Ok(Facts {
        judging: rows.iter().map(|row| row.judging).sum(),
        parts: rows.into_iter().map(|row| row.part).collect(),
        versions: versions.into_values().collect(),
    })
}

impl Facts {
    fn count(&self, state: &str) -> i64 {
        let of_state = self.parts.iter().filter(|part| part.state == state);
        of_state.map(|part| part.count).sum()
    }

    pub fn waiting(&self) -> i64 {
        self.count("waiting")
    }

    pub fn coverage(&self) -> models::LicenseCoverage {
        models::LicenseCoverage::new(self.count("done"), self.count("failed"), self.waiting())
    }

    pub fn gap(&self) -> Option<models::PostureGap> {
        let failed = self.parts.iter().filter(|part| part.state == "failed");
        gap_of(GapKind::LicenseFailed, &failed.cloned().collect::<Vec<_>>())
    }

    pub fn sources(&self) -> Result<Vec<models::ProvenanceSource>, Error> {
        self.versions.iter().map(version_source).collect()
    }
}

#[cfg(test)]
mod tests;

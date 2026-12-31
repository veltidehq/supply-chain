//! Licences on Software detail (Story 7.1): whether Grant read the stored SBOM, its version as a source, and the
//! licences of each package of a page. An evaluation counts only for the SBOM that is stored now.

use std::collections::HashMap;

use sqlx::PgConnection;
use supply_chain_httpapi::models;
use uuid::Uuid;

use super::{at, packages::Package, store::LICENSE_JOB};
use crate::{inventory::Error, license::PackageLicense};

#[derive(sqlx::FromRow)]
struct Read {
    sbom_status: Option<String>,
    status: Option<String>,
    unknown_count: Option<i32>,
    grant_version: Option<String>,
    evaluated_us: Option<i64>,
    failure_reason: Option<String>,
    failed_us: Option<i64>,
    attempt: Option<i64>,
    scheduled_us: Option<i64>,
}

/// The artifact's `licenses`; a failure has the attempts and the next run of its retryable job.
pub async fn read(
    connection: &mut PgConnection,
    id: Uuid,
) -> Result<models::ArtifactLicenses, Error> {
    let found: Option<Read> = sqlx::query_as(
        "SELECT s.status AS sbom_status, e.status, e.unknown_count, e.grant_version, \
         floor(extract(epoch FROM e.evaluated_at) * 1000000)::bigint AS evaluated_us, e.failure_reason, \
         floor(extract(epoch FROM e.failed_at) * 1000000)::bigint AS failed_us, \
         j.attempt::int8 AS attempt, \
         floor(extract(epoch FROM j.scheduled_at) * 1000000)::bigint AS scheduled_us \
         FROM inventory.sboms s \
         LEFT JOIN license.evaluations e ON e.artifact_id = s.artifact_id \
         AND e.sbom_digest = s.sbom_digest \
         LEFT JOIN LATERAL (SELECT attempt, scheduled_at FROM river.river_job \
         WHERE e.status = 'failed' AND kind = $2 AND state = 'retryable' \
         AND args->>'artifact_id' = $3 ORDER BY id DESC LIMIT 1) j ON true \
         WHERE s.artifact_id = $1",
    )
    .bind(id)
    .bind(LICENSE_JOB)
    .bind(id.to_string())
    .fetch_optional(connection)
    .await?;
    let only = |state: &str| Ok(models::ArtifactLicenses::new(state.to_owned()));
    let Some(found) = found.filter(|found| found.sbom_status.as_deref() == Some("done")) else {
        return only("not_checked");
    };
    match found.status.as_deref() {
        Some("done") => {
            let mut licenses = models::ArtifactLicenses::new("checked".to_owned());
            licenses.unknown = found.unknown_count.map(i64::from);
            licenses.grant_version = found.grant_version;
            licenses.evaluated_at = at(found.evaluated_us)?;
            Ok(licenses)
        }
        Some(_) => {
            let mut licenses = models::ArtifactLicenses::new("failed".to_owned());
            licenses.reason = found.failure_reason;
            licenses.failed_at = at(found.failed_us)?;
            licenses.attempt = found.attempt;
            licenses.next_attempt_at = at(found.scheduled_us)?;
            Ok(licenses)
        }
        None => only("waiting"),
    }
}

/// Grant as a source of the answer, once it has read this software's SBOM.
pub fn source(licenses: &models::ArtifactLicenses) -> Option<models::ProvenanceSource> {
    let version = licenses.grant_version.clone()?;
    let mut source = models::ProvenanceSource::new("grant".to_owned(), version, 1);
    source.at = licenses.evaluated_at;
    Some(source)
}

type Key = (String, String, String, String);

/// The licences of the packages of one page; None before Grant has read the stored SBOM.
pub struct Joined(Option<HashMap<Key, Vec<models::PackageLicense>>>);

pub async fn join(
    connection: &mut PgConnection,
    id: Uuid,
    rows: &[Package],
) -> Result<Joined, Error> {
    let evaluated: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM license.evaluations e JOIN inventory.sboms s \
         ON s.artifact_id = e.artifact_id AND s.sbom_digest = e.sbom_digest \
         WHERE e.artifact_id = $1 AND e.status = 'done')",
    )
    .bind(id)
    .fetch_one(&mut *connection)
    .await?;
    if !evaluated {
        return Ok(Joined(None));
    }
    let names: Vec<&str> = rows.iter().map(|row| row.name.as_str()).collect();
    let found: Vec<(String, String, String, String, String)> = sqlx::query_as(
        "SELECT name, version, package_type, purl, licenses::text FROM license.package_licenses \
         WHERE artifact_id = $1 AND name = ANY ($2)",
    )
    .bind(id)
    .bind(names)
    .fetch_all(connection)
    .await?;
    let mut licenses = HashMap::new();
    for (name, version, package_type, purl, stored) in found {
        let stored: Vec<PackageLicense> = serde_json::from_str(&stored).map_err(Error::Json)?;
        let shown = stored
            .into_iter()
            .map(|license| models::PackageLicense::new(license.value, license.spdx))
            .collect();
        licenses.insert((name, version, package_type, purl), shown);
    }
    Ok(Joined(Some(licenses)))
}

impl Joined {
    pub fn of(&self, row: &Package) -> Option<Vec<models::PackageLicense>> {
        let key = (
            row.name.clone(),
            row.version.clone(),
            row.package_type.clone(),
            row.purl.clone(),
        );
        // NOTE: a package that the evaluation does not hold stays absent: never "no licence".
        self.0.as_ref()?.get(&key).cloned()
    }
}

//! Licences on Software detail (Story 7.1): whether Grant read them, its version as a source, and the licences of
//! each package of a page; the results of the other sources stay beside the one that counts (Story 7.2). An
//! evaluation counts only for the SBOM that is stored now.

use std::collections::HashMap;

use sqlx::{AssertSqlSafe, PgConnection};
use supply_chain_httpapi::models::{self, LicenseResultSource};
use uuid::Uuid;

use super::{at, packages::Package, store::LICENSE_JOB};
use crate::{
    inventory::Error,
    license::{PackageLicense, policy},
};

/// The finished results for the stored SBOM of the artifact `$1`; `counts` for the one of the current source.
const RESULTS: &str = "WITH results AS (SELECT e.*, e.source = c.source AS counts FROM license.evaluations e \
     JOIN inventory.sboms s ON s.artifact_id = e.artifact_id AND s.sbom_digest = e.sbom_digest \
     JOIN license.current_sources c ON c.artifact_id = e.artifact_id \
     WHERE e.artifact_id = $1 AND e.status = 'done') ";
/// The most packages of `not_in_sbom` in an answer.
const MOST_EXTRA: i64 = 100;

#[derive(sqlx::FromRow)]
struct Read {
    sbom_status: Option<String>,
    source: String,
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
        "SELECT s.status AS sbom_status, c.source, e.status, e.unknown_count, e.grant_version, \
         floor(extract(epoch FROM e.evaluated_at) * 1000000)::bigint AS evaluated_us, e.failure_reason, \
         floor(extract(epoch FROM e.failed_at) * 1000000)::bigint AS failed_us, \
         j.attempt::int8 AS attempt, \
         floor(extract(epoch FROM j.scheduled_at) * 1000000)::bigint AS scheduled_us \
         FROM inventory.sboms s JOIN license.current_sources c ON c.artifact_id = s.artifact_id \
         LEFT JOIN license.evaluations e ON e.artifact_id = s.artifact_id \
         AND e.source = c.source AND e.sbom_digest = s.sbom_digest \
         LEFT JOIN LATERAL (SELECT attempt, scheduled_at FROM river.river_job \
         WHERE e.status = 'failed' AND kind = $2 AND state = 'retryable' \
         AND args->>'artifact_id' = $3 ORDER BY id DESC LIMIT 1) j ON true \
         WHERE s.artifact_id = $1",
    )
    .bind(id)
    .bind(LICENSE_JOB)
    .bind(id.to_string())
    .fetch_optional(&mut *connection)
    .await?;
    let Some(found) = found.filter(|found| found.sbom_status.as_deref() == Some("done")) else {
        return Ok(models::ArtifactLicenses::new("not_checked".to_owned()));
    };
    let state = match found.status.as_deref() {
        Some("done") => "checked",
        Some(_) => "failed",
        None => "waiting",
    };
    let mut licenses = models::ArtifactLicenses::new(state.to_owned());
    licenses.source = Some(source_of(&found.source)?);
    licenses.unknown = found.unknown_count.map(i64::from);
    licenses.grant_version = found.grant_version;
    licenses.evaluated_at = at(found.evaluated_us)?;
    licenses.reason = found.failure_reason;
    licenses.failed_at = at(found.failed_us)?;
    licenses.attempt = found.attempt;
    licenses.next_attempt_at = at(found.scheduled_us)?;
    let mut extra = not_in_sbom(&mut *connection, id).await?;
    licenses.not_in_sbom = extra.remove(&found.source);
    let mut judged = judgements(&mut *connection, id).await?;
    licenses.policy = judged.remove(&found.source);
    let others = others(connection, id, extra, judged).await?;
    licenses.others = (!others.is_empty()).then_some(others);
    Ok(licenses)
}

fn source_of(stored: &str) -> Result<LicenseResultSource, Error> {
    stored.parse().map_err(|_| Error::UnknownValue {
        field: "evaluations.source",
        value: stored.to_owned(),
    })
}

fn shown(stored: &str) -> Result<Vec<models::PackageLicense>, Error> {
    let stored: Vec<PackageLicense> = serde_json::from_str(stored).map_err(Error::Json)?;
    Ok(stored
        .into_iter()
        .map(|license| models::PackageLicense::new(license.value, license.spdx))
        .collect())
}

/// By source, what the current licence policy says of each result that it has judged (Story 7.3).
async fn judgements(
    connection: &mut PgConnection,
    id: Uuid,
) -> Result<HashMap<String, models::LicenseJudgement>, Error> {
    let rows: Vec<(String, i64, i64, i64)> = sqlx::query_as(AssertSqlSafe(format!(
        "{RESULTS}SELECT r.source, r.policy_version, count(*) FILTER (WHERE p.violates), \
         count(*) FILTER (WHERE NOT p.violates AND p.warns) FROM results r LEFT JOIN LATERAL \
         (SELECT bool_or(f.kind = 'license_violation') AS violates, bool_or(f.rule <> 'unknown') AS warns \
         FROM license.findings f WHERE f.artifact_id = r.artifact_id AND f.source = r.source \
         GROUP BY f.name, f.version, f.package_type, f.purl) p ON true \
         WHERE r.policy_version = {} GROUP BY r.source, r.policy_version",
        policy::CURRENT
    )))
    .bind(id)
    .fetch_all(connection)
    .await?;
    let judgement = |(source, version, violations, warnings)| {
        (
            source,
            models::LicenseJudgement::new(version, violations, warnings),
        )
    };
    Ok(rows.into_iter().map(judgement).collect())
}

/// By source, the packages that only its result found.
async fn not_in_sbom(
    connection: &mut PgConnection,
    id: Uuid,
) -> Result<HashMap<String, models::PackagesNotInSbom>, Error> {
    let rows: Vec<(String, String, String, String, String, i64)> =
        sqlx::query_as(AssertSqlSafe(format!(
            "{RESULTS}SELECT source, name, version, package_type, licenses, total FROM \
             (SELECT p.source, p.name, p.version, p.package_type, p.licenses::text AS licenses, \
             count(*) OVER (PARTITION BY p.source) AS total, row_number() OVER \
             (PARTITION BY p.source ORDER BY p.name, p.version, p.package_type) AS at \
             FROM license.package_licenses p JOIN results r ON r.source = p.source \
             WHERE p.artifact_id = $1 AND NOT p.in_sbom) extra WHERE at <= $2 ORDER BY source, at"
        )))
        .bind(id)
        .bind(MOST_EXTRA)
        .fetch_all(connection)
        .await?;
    let mut found: HashMap<String, models::PackagesNotInSbom> = HashMap::new();
    for (source, name, version, package_type, licenses, total) in rows {
        let package = models::LicensedPackage::new(name, version, package_type, shown(&licenses)?);
        found
            .entry(source)
            .or_insert_with(|| models::PackagesNotInSbom::new(total, Vec::new()))
            .items
            .push(package);
    }
    Ok(found)
}

#[derive(sqlx::FromRow)]
struct Other {
    source: String,
    unknown_count: i32,
    grant_version: String,
    evaluated_us: i64,
    differing: Option<i64>,
}

/// The finished results that do not count, with the packages of the SBOM that they and the one that counts say
/// different things about.
async fn others(
    connection: &mut PgConnection,
    id: Uuid,
    mut extra: HashMap<String, models::PackagesNotInSbom>,
    mut judged: HashMap<String, models::LicenseJudgement>,
) -> Result<Vec<models::OtherLicenses>, Error> {
    let rows: Vec<Other> = sqlx::query_as(AssertSqlSafe(format!(
        "{RESULTS}SELECT r.source, r.unknown_count, r.grant_version, \
         floor(extract(epoch FROM r.evaluated_at) * 1000000)::bigint AS evaluated_us, \
         CASE WHEN now.source IS NOT NULL THEN (SELECT count(*) FROM license.package_licenses o \
         JOIN license.package_licenses n ON n.artifact_id = o.artifact_id AND n.source = now.source \
         AND (n.name, n.version, n.package_type, n.purl) = (o.name, o.version, o.package_type, o.purl) \
         WHERE o.artifact_id = $1 AND o.source = r.source AND o.in_sbom AND n.in_sbom \
         AND (o.listed, o.licenses) IS DISTINCT FROM (n.listed, n.licenses)) END AS differing \
         FROM results r LEFT JOIN results now ON now.counts WHERE NOT r.counts ORDER BY r.source"
    )))
    .bind(id)
    .fetch_all(connection)
    .await?;
    rows.into_iter()
        .map(|row| {
            let evaluated = at(Some(row.evaluated_us))?.unwrap_or_default();
            let mut other = models::OtherLicenses::new(
                source_of(&row.source)?,
                i64::from(row.unknown_count),
                row.grant_version,
                evaluated,
            );
            other.policy = judged.remove(&row.source);
            other.not_in_sbom = extra.remove(&row.source);
            other.differing = row.differing;
            Ok(other)
        })
        .collect()
}

/// Grant as a source of the answer, once it has read this software from the source that counts.
pub fn source(licenses: &models::ArtifactLicenses) -> Option<models::ProvenanceSource> {
    let version = licenses.grant_version.clone()?;
    let mut source = models::ProvenanceSource::new("grant".to_owned(), version, 1);
    source.at = licenses.evaluated_at;
    Some(source)
}

type Key = (String, String, String, String);

/// What one finished result says about the packages of one page: whether it lists each, and its licences.
struct OneResult {
    source: LicenseResultSource,
    counts: bool,
    packages: HashMap<Key, (bool, Vec<models::PackageLicense>)>,
}

/// The finished results for the packages of one page, the one that counts first.
pub struct Joined(Vec<OneResult>);

pub async fn join(
    connection: &mut PgConnection,
    id: Uuid,
    rows: &[Package],
) -> Result<Joined, Error> {
    let sources: Vec<(String, bool)> = sqlx::query_as(AssertSqlSafe(format!(
        "{RESULTS}SELECT source, counts FROM results ORDER BY counts DESC, source"
    )))
    .bind(id)
    .fetch_all(&mut *connection)
    .await?;
    let names: Vec<&str> = rows.iter().map(|row| row.name.as_str()).collect();
    let mut results = Vec::with_capacity(sources.len());
    for (source, counts) in sources {
        let found: Vec<(String, String, String, String, bool, String)> = sqlx::query_as(
            "SELECT name, version, package_type, purl, listed, licenses::text \
             FROM license.package_licenses \
             WHERE artifact_id = $1 AND source = $3 AND in_sbom AND name = ANY ($2)",
        )
        .bind(id)
        .bind(&names)
        .bind(&source)
        .fetch_all(&mut *connection)
        .await?;
        let mut packages = HashMap::new();
        for (name, version, package_type, purl, listed, licenses) in found {
            packages.insert(
                (name, version, package_type, purl),
                (listed, shown(&licenses)?),
            );
        }
        results.push(OneResult {
            source: source_of(&source)?,
            counts,
            packages,
        });
    }
    Ok(Joined(results))
}

impl Joined {
    /// Sets the licences of `package`, the item of `row`.
    /// NOTE: a package that a result does not hold or list has no licences here: never "no licence".
    pub fn set(&self, row: &Package, package: &mut models::ArtifactPackage) {
        let key = (
            row.name.clone(),
            row.version.clone(),
            row.package_type.clone(),
            row.purl.clone(),
        );
        let of = |result: &OneResult| result.packages.get(&key).cloned();
        package.licenses = (self.0.iter().find(|result| result.counts))
            .and_then(of)
            .and_then(|(listed, licenses)| listed.then_some(licenses));
        let plain =
            |result: &OneResult| result.counts && result.source == LicenseResultSource::Sbom;
        if self.0.iter().all(plain) {
            return;
        }
        let results = self.0.iter().filter_map(|result| {
            let (listed, licenses) = of(result)?;
            Some(models::PackageLicenseResult::new(
                result.source,
                listed,
                licenses,
            ))
        });
        package.license_results = Some(results.collect());
    }
}

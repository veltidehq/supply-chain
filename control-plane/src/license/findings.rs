//! The licence findings of one result (Story 7.3): the judgement of its packages, and the rows, which are replaced
//! only where they differ, so each keeps the version that first gave it.

use sqlx::PgConnection;
use supply_chain_httpapi::models::LicenseTreatment;
use uuid::Uuid;

use super::{
    declared::Row,
    judge::{Found, Judge, Rule},
    policy::Policy,
};

/// What a policy says of the packages of one result.
pub struct Findings<'a> {
    found: Vec<(&'a Row, Found)>,
    policy_version: i64,
    /// Packages with a licence that is not known.
    pub unknown: usize,
    pub violations: usize,
    /// Packages without a violation that have a warning on a licence that is known.
    pub warnings: usize,
}

impl<'a> Findings<'a> {
    pub fn of(rows: &'a [Row], policy: &Policy) -> Self {
        let judge = Judge::new(&policy.rules);
        let mut findings = Self {
            found: Vec::new(),
            policy_version: policy.version,
            unknown: 0,
            violations: 0,
            warnings: 0,
        };
        for row in rows {
            let judged = judge.package(&row.licenses);
            let violates = |found: &Found| found.treatment == LicenseTreatment::Violation;
            findings.unknown += usize::from(judged.unknown);
            if judged.found.iter().any(violates) {
                findings.violations += 1;
            } else if judged.found.iter().any(|found| found.rule != Rule::Unknown) {
                findings.warnings += 1;
            }
            let of_row = judged.found.into_iter().map(|found| (row, found));
            findings.found.extend(of_row);
        }
        findings
    }

    /// Makes them the findings of the result; the caller holds its evaluation row.
    pub async fn replace(
        &self,
        sql: &mut PgConnection,
        id: Uuid,
        source: &str,
    ) -> sqlx::Result<()> {
        let of_row = |field: fn(&Row) -> &str| -> Vec<&str> {
            self.found.iter().map(|(row, _)| field(row)).collect()
        };
        let of_found = |field: fn(&Found) -> &str| -> Vec<&str> {
            self.found.iter().map(|(_, found)| field(found)).collect()
        };
        // '' stands for no `rule_license`, which is never empty.
        sqlx::query(
            "WITH new AS (SELECT * FROM unnest($3::text[], $4::text[], $5::text[], $6::text[], $7::text[], \
             $8::text[], $9::text[], $10::text[]) \
             AS n (name, version, package_type, purl, kind, license, rule, rule_license)), \
             gone AS (DELETE FROM license.findings f WHERE f.artifact_id = $1 AND f.source = $2 \
             AND NOT EXISTS (SELECT 1 FROM new n WHERE (n.name, n.version, n.package_type, n.purl, n.kind, \
             n.license, n.rule, n.rule_license) = (f.name, f.version, f.package_type, f.purl, f.kind, \
             f.license, f.rule, coalesce(f.rule_license, '')))) \
             INSERT INTO license.findings (artifact_id, source, name, version, package_type, purl, kind, license, \
             rule, rule_license, policy_version) \
             SELECT $1, $2, n.name, n.version, n.package_type, n.purl, n.kind, n.license, n.rule, \
             nullif(n.rule_license, ''), $11 FROM new n \
             WHERE NOT EXISTS (SELECT 1 FROM license.findings f WHERE f.artifact_id = $1 AND f.source = $2 \
             AND (n.name, n.version, n.package_type, n.purl, n.kind, n.license, n.rule, n.rule_license) \
             = (f.name, f.version, f.package_type, f.purl, f.kind, f.license, f.rule, coalesce(f.rule_license, '')))",
        )
        .bind(id)
        .bind(source)
        .bind(of_row(|row| &row.name))
        .bind(of_row(|row| &row.version))
        .bind(of_row(|row| &row.package_type))
        .bind(of_row(|row| &row.purl))
        .bind(of_found(|found| kind(found.treatment)))
        .bind(of_found(|found| &found.license))
        .bind(of_found(|found| found.rule.name()))
        .bind(of_found(|found| found.rule_license.as_deref().unwrap_or_default()))
        .bind(self.policy_version)
        .execute(sql)
        .await?;
        Ok(())
    }
}

fn kind(treatment: LicenseTreatment) -> &'static str {
    match treatment {
        LicenseTreatment::Violation => "license_violation",
        LicenseTreatment::Warning | LicenseTreatment::Ignore => "license_warning",
    }
}

/// The stored packages of one result with their licences.
pub async fn packages(sql: &mut PgConnection, id: Uuid, source: &str) -> sqlx::Result<Vec<Row>> {
    type Stored = (String, String, String, String, String, bool, bool);
    let stored: Vec<Stored> = sqlx::query_as(
        "SELECT name, version, package_type, purl, licenses::text, listed, in_sbom \
         FROM license.package_licenses WHERE artifact_id = $1 AND source = $2",
    )
    .bind(id)
    .bind(source)
    .fetch_all(sql)
    .await?;
    stored
        .into_iter()
        .map(
            |(name, version, package_type, purl, licenses, listed, in_sbom)| {
                Ok(Row {
                    name,
                    version,
                    package_type,
                    purl,
                    licenses: serde_json::from_str(&licenses)
                        .map_err(|error| sqlx::Error::Decode(error.into()))?,
                    listed,
                    in_sbom,
                })
            },
        )
        .collect()
}

/// Removes the findings of a result that failed.
pub async fn forget(sql: &mut PgConnection, id: Uuid, source: &str) -> sqlx::Result<()> {
    sqlx::query("DELETE FROM license.findings WHERE artifact_id = $1 AND source = $2")
        .bind(id)
        .bind(source)
        .execute(sql)
        .await?;
    Ok(())
}

//! The finding groups of given keys in the order of the list, and what the sources say about a
//! vulnerability with or without a finding: the reads of a blast-radius answer (Story 6.2), each in the
//! caller's snapshot.

use sqlx::{AssertSqlSafe, PgConnection, postgres::PgArguments, query::QueryAs};
use supply_chain_httpapi::models;

use super::{
    details::{self, Described},
    group, item,
    row::{RECORDS, Records, Row, SNAPSHOT_IDS, records, select_many},
    severity,
    store::listed,
};
use crate::{
    enrichment::records::IN_SCOPE,
    posture::Error,
    ranking::order::{SEVERITY_RANK, order_by},
    triage,
};

/// The key of a finding group: a key ID in one package version.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, sqlx::FromRow)]
pub struct Key {
    pub vulnerability_id: String,
    pub package_type: String,
    pub package_name: String,
    pub package_version: String,
}

/// A finding group in the order of the list, with what the order put first.
#[derive(Clone, Debug)]
pub struct Ranked {
    pub key: Key,
    pub group: models::SeverityGroup,
    pub severity: Option<models::Severity>,
    pub kev: bool,
    /// The group as `listed` ranked it, for `groups`.
    pub listed: Listed,
}

/// A row of `listed` as JSON text, so that a later read does not rank the group again.
#[derive(Clone, Debug, sqlx::Type)]
#[sqlx(transparent)]
pub struct Listed(String);

/// The findings `f` of the keys that `bind` binds.
/// NOTE: the package is one array: with three columns Postgres expects one row and picks a very slow plan.
const GIVEN: &str = "AND f.vulnerability_id = ANY ($1) AND (f.vulnerability_id, \
     ARRAY[f.package_type, f.package_name, f.package_version]) IN (SELECT id, ARRAY[type, name, version] \
     FROM unnest($1::text[], $2::text[], $3::text[], $4::text[]) AS k (id, type, name, version))";

/// NOTE: not a kept statement, so that the plan always fits the number of the keys.
fn bind<T>(statement: String, keys: &[Key]) -> QueryAs<'static, sqlx::Postgres, T, PgArguments>
where
    T: for<'row> sqlx::FromRow<'row, sqlx::postgres::PgRow>,
{
    let column = |of: fn(&Key) -> &String| keys.iter().map(of).cloned().collect::<Vec<_>>();
    sqlx::query_as(AssertSqlSafe(statement))
        .bind(column(|key| &key.vulnerability_id))
        .bind(column(|key| &key.package_type))
        .bind(column(|key| &key.package_name))
        .bind(column(|key| &key.package_version))
        .persistent(false)
}

#[derive(sqlx::FromRow)]
struct Placed {
    #[sqlx(flatten)]
    key: Key,
    rank: i32,
    severity_rank: Option<i32>,
    kev: bool,
    listed: Listed,
}

/// `keys` in the order of the findings list, without those that no software in scope has.
pub async fn ordered(sql: &mut PgConnection, keys: &[Key]) -> Result<Vec<Ranked>, Error> {
    let statement = format!(
        "{}SELECT vulnerability_id, package_type, package_name, package_version, rank, severity_rank, kev, \
         to_jsonb(l)::text AS listed FROM listed l \
         ORDER BY {}",
        listed("NULL", "NULL", GIVEN),
        order_by("l")
    );
    let rows: Vec<Placed> = bind(statement, keys).fetch_all(sql).await?;
    let ranked = rows.into_iter().map(|placed| {
        Ok(Ranked {
            key: placed.key,
            group: group(placed.rank)?,
            severity: severity(placed.severity_rank)?,
            kev: placed.kev,
            listed: placed.listed,
        })
    });
    ranked.collect()
}

/// The most places of the findings whose claims are matched at one time: each one is in memory for that.
const CLAIMED_PLACES: i64 = 100_000;

/// How many of the next findings have at most `most` places together; at least one.
fn at_once(places: impl Iterator<Item = i64>, most: i64) -> usize {
    let mut all = 0;
    let fit = places.take_while(|places| {
        all += places;
        all <= most
    });
    fit.count().max(1)
}

/// The columns of `listed` that `Row` and the order read.
const LISTED: &str = "vulnerability_id text, package_type text, package_name text, package_version text, \
     rank int4, severity_rank int4, within_rank int4, epss_rank numeric, kev bool, places int8, \
     triage_status text, mixed int8, own_decisions int8, artifact_status text, needs_attention bool";

/// The finding groups that `ordered` ranked in this snapshot, in the order of the list, each with the current
/// claims of vendors.
pub async fn groups(
    sql: &mut PgConnection,
    ranked: &[Listed],
) -> Result<Vec<(models::FindingGroup, Vec<models::VendorClaim>)>, Error> {
    let statement = format!(
        "WITH {SNAPSHOT_IDS}, page AS MATERIALIZED (SELECT l.*, row_number() OVER () AS n \
         FROM jsonb_to_recordset($1::text::jsonb) AS l({LISTED})), {}",
        select_many()
    );
    let ranked: Vec<&str> = ranked.iter().map(|one| one.0.as_str()).collect();
    let rows: Vec<Row> = sqlx::query_as(AssertSqlSafe(statement))
        .bind(format!("[{}]", ranked.join(",")))
        .persistent(false)
        .fetch_all(&mut *sql)
        .await?;
    let about: Vec<triage::About> = rows.iter().map(Row::about).collect();
    let mut claims = Vec::with_capacity(about.len());
    let mut waiting = about.as_slice();
    while !waiting.is_empty() {
        let places = rows.iter().skip(claims.len()).map(|row| row.places);
        let (some, rest) = waiting.split_at(at_once(places, CLAIMED_PLACES).min(waiting.len()));
        claims.extend(triage::vendor_claims(&mut *sql, some).await?);
        waiting = rest;
    }
    let groups = rows.into_iter().zip(claims);
    groups
        .map(|(row, claims)| Ok((item(row)?, claims)))
        .collect()
}

/// The Grype record of a finding, owned.
#[derive(Debug, Default, sqlx::FromRow)]
pub struct Stored {
    pub description: Option<String>,
    pub cvss: Option<String>,
    pub retrieved_us: Option<i64>,
}

impl Stored {
    pub fn described(&self) -> Described<'_> {
        Described {
            description: self.description.as_deref(),
            cvss: self.cvss.as_deref(),
            retrieved_us: self.retrieved_us,
        }
    }
}

/// When the Grype DB `version` was retrieved, in microseconds.
pub async fn retrieved(sql: &mut PgConnection, version: &str) -> Result<Option<i64>, Error> {
    Ok(sqlx::query_scalar(
        "SELECT floor(extract(epoch FROM activated_at) * 1000000)::bigint \
         FROM feeds.grype_databases WHERE version = $1",
    )
    .bind(version)
    .fetch_optional(sql)
    .await?)
}

/// The record of the findings of `keys`: that of `id` first, then as the list takes its place.
pub async fn described_by(
    sql: &mut PgConnection,
    keys: &[String],
    id: &str,
) -> Result<Stored, Error> {
    let found = sqlx::query_as(AssertSqlSafe(format!(
        "SELECT f.description, f.cvss::text AS cvss, \
         floor(extract(epoch FROM d.activated_at) * 1000000)::bigint AS retrieved_us \
         FROM scan.findings f JOIN inventory.artifacts a ON a.id = f.artifact_id \
         JOIN scan.evaluations ev ON ev.artifact_id = f.artifact_id \
         LEFT JOIN feeds.grype_databases d ON d.version = ev.db_version \
         WHERE {IN_SCOPE} AND f.vulnerability_id = ANY ($1) ORDER BY f.vulnerability_id <> $2, \
         {SEVERITY_RANK}, (f.cvss IS NULL), ev.evaluated_at DESC, f.artifact_id, f.package_id LIMIT 1"
    )))
    .bind(keys)
    .bind(id)
    .fetch_optional(sql)
    .await?;
    Ok(found.unwrap_or_default())
}

/// What the sources say about the vulnerability `id` with `aliases`, whether software has it or not.
pub async fn vulnerability(
    sql: &mut PgConnection,
    id: &str,
    aliases: &[String],
    described: Described<'_>,
) -> Result<models::BlastRadiusVulnerability, Error> {
    let found: Records = sqlx::query_as(AssertSqlSafe(format!(
        "WITH {SNAPSHOT_IDS} SELECT {RECORDS} FROM (SELECT $1::text[] AS aliases, $2::text AS key) x {}",
        records("x.aliases", "x.key")
    )))
    .bind(aliases)
    .bind(id)
    .fetch_one(sql)
    .await?;
    let mut vulnerability = models::BlastRadiusVulnerability::new(
        id.to_owned(),
        aliases.to_vec(),
        found.kev_id.is_some(),
        details::details(aliases, described, &found)?,
    );
    vulnerability.sentence = details::sentence(described, &found)?;
    Ok(vulnerability)
}

#[cfg(test)]
mod tests {
    use super::at_once;

    #[test]
    fn the_claims_at_one_time_stay_below_the_limit_of_places() {
        let of = |places: &[i64]| at_once(places.iter().copied(), 100);
        assert_eq!(of(&[40, 60, 1]), 2);
        assert_eq!(of(&[40, 61, 1]), 1);
        assert_eq!(of(&[101, 1]), 1, "a finding with more is read alone");
        assert_eq!(of(&[1, 1]), 2);
    }
}

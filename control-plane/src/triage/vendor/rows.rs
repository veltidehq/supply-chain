//! Reads of vendors' documents in SQL: a document, a statement and its products as stored, and the software
//! and packages of the fleet that products can be.

use std::collections::{BTreeSet, HashMap};

use sqlx::{AssertSqlSafe, FromRow, PgConnection};
use supply_chain_httpapi::models;
use uuid::Uuid;

use super::{
    super::vex::product::Artifact,
    About, Error, Identity, Product,
    matching::{Fleet, Place},
    purl::Purl,
};
use crate::enrichment::records::IN_SCOPE;

/// A document `d` as `Stored` reads it.
pub const DOCUMENT: &str = "d.id AS stored_id, d.entry_seq, d.vendor, d.format, d.document_id, \
     d.version, floor(extract(epoch FROM d.issued_at) * 1000000)::bigint AS issued_us, d.digest, \
     d.statement_count, d.user_name, \
     floor(extract(epoch FROM d.imported_at) * 1000000)::bigint AS imported_us, \
     (SELECT n.id FROM triage.vex_documents n WHERE n.supersedes = d.id) AS replaced_by";

#[derive(Clone, Debug, FromRow)]
pub struct Stored {
    pub stored_id: Uuid,
    pub entry_seq: i64,
    pub vendor: String,
    format: String,
    document_id: Option<String>,
    version: i64,
    issued_us: Option<i64>,
    digest: String,
    statement_count: i32,
    user_name: String,
    imported_us: i64,
    replaced_by: Option<Uuid>,
}

impl Stored {
    pub fn model(self) -> Result<models::VexDocument, Error> {
        let mut document = models::VexDocument::new(
            self.stored_id,
            self.vendor,
            self.format.parse().map_err(Error::Value)?,
            self.version,
            self.digest,
            i64::from(self.statement_count),
            time(self.imported_us)?,
            self.user_name,
        );
        document.document_id = self.document_id;
        document.issued_at = self.issued_us.map(time).transpose()?;
        document.replaced_by = self.replaced_by;
        Ok(document)
    }
}

pub fn time(microseconds: i64) -> Result<jiff::Timestamp, Error> {
    jiff::Timestamp::from_microsecond(microseconds).map_err(|_| Error::Time(microseconds))
}

/// A statement `s` as `Said` reads it.
pub const STATEMENT: &str = "s.document_id AS statement_document, s.position, s.ids, s.status, \
     s.stated_status, s.justification, s.said, \
     floor(extract(epoch FROM s.stated_at) * 1000000)::bigint AS stated_us";

#[derive(Clone, Debug, FromRow)]
pub struct Said {
    pub statement_document: Uuid,
    pub position: i32,
    pub ids: Vec<String>,
    pub status: String,
    pub stated_status: String,
    pub justification: Option<String>,
    pub said: Option<String>,
    pub stated_us: i64,
}

#[derive(FromRow)]
struct ProductRow {
    document_id: Uuid,
    statement: i32,
    name: String,
    digests: Vec<String>,
    purls: Vec<String>,
    hashed: bool,
    part_name: Option<String>,
    part_purls: Option<Vec<String>>,
    part_hashed: Option<bool>,
}

/// The products of each of these statements, in the order given and then that of the document.
pub async fn products(sql: &mut PgConnection, said: &[&Said]) -> sqlx::Result<Vec<Vec<Product>>> {
    let documents: Vec<Uuid> = said.iter().map(|one| one.statement_document).collect();
    let positions: Vec<i32> = said.iter().map(|one| one.position).collect();
    let rows: Vec<ProductRow> = sqlx::query_as(
        "SELECT p.document_id, p.statement, p.name, p.digests, p.purls, p.hashed, p.part_name, \
         p.part_purls, p.part_hashed FROM unnest($1::uuid[], $2::integer[]) AS s (document, position) \
         JOIN triage.vex_products p ON p.document_id = s.document AND p.statement = s.position \
         ORDER BY p.document_id, p.statement, p.position",
    )
    .bind(documents)
    .bind(positions)
    .fetch_all(sql)
    .await?;
    let mut grouped: HashMap<(Uuid, i32), Vec<Product>> = HashMap::new();
    for row in rows {
        let key = (row.document_id, row.statement);
        grouped.entry(key).or_default().push(row.product());
    }
    Ok(said
        .iter()
        .map(|one| {
            let key = (one.statement_document, one.position);
            grouped.remove(&key).unwrap_or_default()
        })
        .collect())
}

impl ProductRow {
    fn product(self) -> Product {
        let purls = |texts: Vec<String>| -> Vec<Purl> {
            texts.iter().filter_map(|text| Purl::parse(text)).collect()
        };
        let part = self.part_name.map(|name| {
            let identity = Identity {
                digests: Vec::new(),
                purls: purls(self.part_purls.unwrap_or_default()),
                hashed: self.part_hashed.unwrap_or_default(),
            };
            (name, identity)
        });
        Product {
            name: self.name,
            identity: Identity {
                digests: self.digests,
                purls: purls(self.purls),
                hashed: self.hashed,
            },
            part,
        }
    }
}

/// The software in scope, and its packages with the purl base of one of `products`.
/// ponytail: one read of all the software and of each package with such a base, for each answer; a match
/// table that the SBOM job keeps is the upgrade.
pub async fn fleet<'a>(
    sql: &mut PgConnection,
    products: impl Iterator<Item = &'a Product>,
) -> Result<Fleet, Error> {
    let mut bases = BTreeSet::new();
    let mut named = false;
    for product in products {
        named = named || product.identity.is_exact();
        if product.part.is_none() {
            bases.extend(product.identity.purls.iter().map(Purl::base));
        }
    }
    if !named {
        return Ok(Fleet::default());
    }
    let artifacts: Vec<Artifact> = sqlx::query_as(AssertSqlSafe(format!(
        "SELECT a.id AS artifact_id, a.artifact_type, a.repository, a.digest, a.ecosystem, \
         a.version, c.url FROM inventory.artifacts a \
         JOIN inventory.connections c ON c.id = a.connection_id WHERE {IN_SCOPE}"
    )))
    .fetch_all(&mut *sql)
    .await?;
    let packages: Vec<(String, Vec<Uuid>)> = sqlx::query_as(AssertSqlSafe(format!(
        "SELECT p.purl, array_agg(DISTINCT p.artifact_id) FROM inventory.sbom_packages p \
         JOIN inventory.artifacts a ON a.id = p.artifact_id \
         WHERE {IN_SCOPE} AND inventory.purl_base(p.purl) = ANY ($1) GROUP BY p.purl"
    )))
    .bind(bases.into_iter().collect::<Vec<_>>())
    .fetch_all(sql)
    .await?;
    let software = artifacts
        .into_iter()
        .map(TryInto::try_into)
        .collect::<Result<_, _>>()?;
    Ok(Fleet::new(software, packages))
}

/// By the index of each finding that a statement names: the pieces of software in scope that have it, each
/// with the purls of its copies.
/// NOTE: the package is one array: with three columns Postgres expects one row and picks a very slow plan.
pub async fn places(
    sql: &mut PgConnection,
    findings: &[About],
    naming: &[BTreeSet<usize>],
) -> Result<HashMap<usize, Vec<Place>>, Error> {
    #[derive(FromRow)]
    struct Row {
        finding: i64,
        #[sqlx(flatten)]
        artifact: Artifact,
        purls: Vec<String>,
    }
    let asked = (0_i64..).zip(findings).zip(naming);
    let asked: Vec<(i64, &About)> = asked
        .filter(|(_, naming)| !naming.is_empty())
        .map(|(one, _)| one)
        .collect();
    let column =
        |of: fn(&About) -> &String| asked.iter().map(|(_, one)| of(one)).collect::<Vec<_>>();
    let rows: Vec<Row> = sqlx::query_as(AssertSqlSafe(format!(
        "SELECT x.finding, a.id AS artifact_id, a.artifact_type, a.repository, a.digest, a.ecosystem, \
         a.version, c.url, array_remove(array_agg(DISTINCT f.purl), NULL) AS purls \
         FROM unnest($1::int8[], $2::text[], $3::text[], $4::text[], $5::text[]) \
         AS x (finding, vulnerability_id, package_type, package_name, package_version) \
         JOIN scan.findings f ON f.vulnerability_id = x.vulnerability_id \
         AND ARRAY[f.package_type, f.package_name, f.package_version] \
         = ARRAY[x.package_type, x.package_name, x.package_version] \
         JOIN inventory.artifacts a ON a.id = f.artifact_id \
         JOIN inventory.connections c ON c.id = a.connection_id WHERE {IN_SCOPE} \
         GROUP BY x.finding, a.id, c.url"
    )))
    .bind(asked.iter().map(|(finding, _)| *finding).collect::<Vec<_>>())
    .bind(column(|one| &one.vulnerability_id))
    .bind(column(|one| &one.package.package_type))
    .bind(column(|one| &one.package.package_name))
    .bind(column(|one| &one.package.package_version))
    .persistent(false)
    .fetch_all(sql)
    .await?;
    let mut places: HashMap<usize, Vec<Place>> = HashMap::new();
    for row in rows {
        let purls = row.purls.iter();
        let place = Place {
            software: row.artifact.try_into()?,
            packages: purls.filter_map(|text| Purl::parse(text)).collect(),
        };
        let finding = usize::try_from(row.finding).unwrap_or(usize::MAX);
        places.entry(finding).or_default().push(place);
    }
    Ok(places)
}

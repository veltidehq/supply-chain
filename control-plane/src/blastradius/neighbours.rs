//! `GET /api/v1/graph/neighbours` (FR18, Story 6.6): what no answer holds: the packages of a piece of software
//! without a finding, and the running containers by name. From the relational tables, so never behind them.

use serde::{Serialize, de::DeserializeOwned};
use sqlx::{AssertSqlSafe, PgConnection};
use supply_chain_httpapi::models::{self, GraphTier};
use uuid::Uuid;

use super::{
    BlastRadius, Error,
    answer::Unmatched,
    question::{self, Fingerprint, Question, Workload},
};
use crate::{
    httpapi::cursor,
    inventory::{COPY, links, running_match},
};

/// What a reader gets.
#[derive(Debug)]
pub enum Neighbours {
    Page(Box<models::GraphNeighbours>),
    /// No software in scope has the digest under the asked name.
    NoSoftware,
    /// The text is no such node, or it has no such tier.
    NoNode,
    BadCursor,
}

/// The sort key of a package: its name, version and type.
type PackageKey = (String, String, String);

/// One running container; the fields are its sort key, in this order.
#[derive(Debug, serde::Serialize, serde::Deserialize, sqlx::FromRow)]
struct Copy {
    cluster: String,
    namespace: String,
    workload_name: String,
    workload_kind: String,
    pod: String,
    container: String,
    id: i64,
    cluster_id: Uuid,
}

impl Copy {
    fn names(&self) -> Vec<&String> {
        vec![
            &self.cluster,
            &self.namespace,
            &self.workload_name,
            &self.workload_kind,
            &self.pod,
            &self.container,
        ]
    }

    fn model(self) -> models::GraphCopy {
        models::GraphCopy::new(
            self.cluster_id,
            self.cluster,
            self.namespace,
            self.workload_kind,
            self.workload_name,
            self.pod,
            self.container,
        )
    }
}

/// The packages of the artifact `$1` without a finding, each name, version and type one time.
const WITHOUT_FINDING: &str = "WITH clean AS (SELECT DISTINCT p.name, p.version, p.package_type \
     FROM inventory.sbom_packages p WHERE p.artifact_id = $1 AND NOT EXISTS (SELECT 1 FROM scan.findings f \
     WHERE f.artifact_id = p.artifact_id AND f.package_name = p.name AND f.package_version = p.version \
     AND f.package_type = p.package_type)) ";

/// The copies at the place `$1` to `$4`, or every one when they are NULL.
const AT: &str = "($1::text IS NULL OR (cl.name = $1 AND k.namespace = $2 AND k.workload_kind = $3 \
     AND k.workload_name = $4))";

impl BlastRadius {
    pub(super) async fn neighbours(
        &self,
        node: &str,
        tier: GraphTier,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<Neighbours, Error> {
        let Some(question) = question::parse(node) else {
            return Ok(Neighbours::NoNode);
        };
        let mut snapshot = self.snapshot().await?;
        let sql = &mut *snapshot;
        // NOTE: a typed digest has no name, and it is no form of a node.
        match (&question, tier) {
            (
                Question::Digest(Fingerprint {
                    digest,
                    name: name @ Some(_),
                }),
                tier,
            ) => {
                let ids = self.software.with_digest(sql, digest).await?;
                let named = self.software.named(sql, &ids).await?;
                let first = self.software.called(sql, &ids, name.as_deref()).await?;
                let Some(one) = named.iter().find(|one| first.contains(&one.id)) else {
                    return Ok(Neighbours::NoSoftware);
                };
                match tier {
                    GraphTier::Packages => {
                        self.packages(sql, (node, &question), one.id, cursor, limit)
                            .await
                    }
                    GraphTier::Copies => {
                        self.copies(sql, (node, &question), None, Some(digest), cursor, limit)
                            .await
                    }
                }
            }
            (Question::Place(place), GraphTier::Copies) => {
                self.copies(sql, (node, &question), Some(place), None, cursor, limit)
                    .await
            }
            _ => Ok(Neighbours::NoNode),
        }
    }

    async fn packages(
        &self,
        sql: &mut PgConnection,
        (node, question): (&str, &Question),
        artifact: Uuid,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<Neighbours, Error> {
        let Some(after) = after::<PackageKey>(node, cursor, |(name, version, kind)| {
            vec![name, version, kind]
        }) else {
            return Ok(Neighbours::BadCursor);
        };
        let mut answer = self.scope(&mut *sql, question).await?;
        answer.software = self.software.items(&mut *sql, &[artifact]).await?;
        answer.unchecked();
        let total = sqlx::query_scalar(AssertSqlSafe(format!(
            "{WITHOUT_FINDING}SELECT count(*) FROM clean"
        )))
        .bind(artifact)
        .fetch_one(&mut *sql)
        .await?;
        let rows: Vec<PackageKey> = sqlx::query_as(AssertSqlSafe(format!(
            "{WITHOUT_FINDING}SELECT name, version, package_type FROM clean WHERE $2::text IS NULL \
             OR (name, version, package_type) > ($2, $3, $4) ORDER BY name, version, package_type LIMIT $5"
        )))
        .bind(artifact)
        .bind(after.as_ref().map(|after| &after.0))
        .bind(after.as_ref().map(|after| &after.1))
        .bind(after.as_ref().map(|after| &after.2))
        .bind(more_than(limit))
        .fetch_all(sql)
        .await?;
        let (rows, page) = page(node, rows, total, limit);
        let packages = (rows.into_iter())
            .map(|(name, version, kind)| models::FindingPackage::new(name, version, kind));
        Ok(Neighbours::Page(Box::new(models::GraphNeighbours::new(
            packages.collect(),
            Vec::new(),
            page,
            answer.provenance,
        ))))
    }

    /// The copies of `digest`, or those at `place` of any software in scope, each container one time.
    async fn copies(
        &self,
        sql: &mut PgConnection,
        (node, question): (&str, &Question),
        place: Option<&Workload>,
        digest: Option<&str>,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<Neighbours, Error> {
        let Some(after) = after(node, cursor, Copy::names) else {
            return Ok(Neighbours::BadCursor);
        };
        let mut answer = self.scope(&mut *sql, question).await?;
        let copies = format!(
            "FROM agentgw.containers k JOIN agentgw.clusters cl ON cl.id = k.cluster_id WHERE {COPY} \
             AND {AT} AND ($5::text IS NULL OR k.digest = $5) \
             AND EXISTS (SELECT 1 FROM inventory.artifacts a WHERE {})",
            links("a", "k.digest")
        );
        let total: i64 = sqlx::query_scalar(AssertSqlSafe(format!("SELECT count(*) {copies}")))
            .bind(place.map(|place| &place.cluster))
            .bind(place.map(|place| &place.namespace))
            .bind(place.map(|place| &place.kind))
            .bind(place.map(|place| &place.name))
            .bind(digest)
            .fetch_one(&mut *sql)
            .await?;
        if let Some(place) = place {
            let others = self.unmatched_at(&mut *sql, place).await?;
            answer.at_place(total == 0, &others);
        }
        let key =
            "cl.name, k.namespace, k.workload_name, k.workload_kind, k.pod, k.container, k.id";
        let rows: Vec<Copy> = sqlx::query_as(AssertSqlSafe(format!(
            "SELECT cl.name AS cluster, k.namespace, k.workload_name, k.workload_kind, k.pod, k.container, \
             k.id, k.cluster_id {copies} AND ($6::text IS NULL OR ({key}) > ($6, $7, $8, $9, $10, $11, $12)) \
             ORDER BY {key} LIMIT $13"
        )))
        .bind(place.map(|place| &place.cluster))
        .bind(place.map(|place| &place.namespace))
        .bind(place.map(|place| &place.kind))
        .bind(place.map(|place| &place.name))
        .bind(digest)
        .bind(after.as_ref().map(|after| &after.cluster))
        .bind(after.as_ref().map(|after| &after.namespace))
        .bind(after.as_ref().map(|after| &after.workload_name))
        .bind(after.as_ref().map(|after| &after.workload_kind))
        .bind(after.as_ref().map(|after| &after.pod))
        .bind(after.as_ref().map(|after| &after.container))
        .bind(after.as_ref().map(|after| after.id))
        .bind(more_than(limit))
        .fetch_all(sql)
        .await?;
        let (rows, page) = page(node, rows, total, limit);
        Ok(Neighbours::Page(Box::new(models::GraphNeighbours::new(
            Vec::new(),
            rows.into_iter().map(Copy::model).collect(),
            page,
            answer.provenance,
        ))))
    }

    /// The running containers at `place` that match no software in scope.
    pub(super) async fn unmatched_at(
        &self,
        sql: &mut PgConnection,
        place: &Workload,
    ) -> Result<Vec<Unmatched>, Error> {
        Ok(sqlx::query_as(AssertSqlSafe(format!(
            "SELECT k.container, k.image, count(*) AS copies FROM agentgw.containers k \
             JOIN agentgw.clusters cl ON cl.id = k.cluster_id WHERE {COPY} AND {AT} \
             AND {} <> 'matched' GROUP BY k.container, k.image ORDER BY k.container, k.image",
            running_match("k.digest")
        )))
        .bind(&place.cluster)
        .bind(&place.namespace)
        .bind(&place.kind)
        .bind(&place.name)
        .fetch_all(sql)
        .await?)
    }
}

/// One row more than a page has says whether a next page exists.
fn more_than(limit: usize) -> i64 {
    i64::try_from(limit).unwrap_or(i64::MAX).saturating_add(1)
}

/// The row that `cursor` ends at; None for a cursor that the list of `node` did not give.
fn after<T: DeserializeOwned>(
    node: &str,
    cursor: Option<&str>,
    names: impl Fn(&T) -> Vec<&String>,
) -> Option<Option<T>> {
    let Some(cursor) = cursor else {
        return Some(None);
    };
    let (of, row): (String, T) = cursor::decode(cursor)?;
    // Postgres has no text with a NUL.
    let readable = !names(&row).iter().any(|name| name.contains('\0'));
    (of == node && readable).then_some(Some(row))
}

fn page<T: Serialize>(
    node: &str,
    mut rows: Vec<T>,
    total: i64,
    limit: usize,
) -> (Vec<T>, models::Page) {
    let more = rows.len() > limit;
    rows.truncate(limit);
    let mut page = models::Page::new(total);
    page.next_cursor = (rows.last().filter(|_| more)).and_then(|row| cursor::encode(&(node, row)));
    (rows, page)
}

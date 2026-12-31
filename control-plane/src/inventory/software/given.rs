//! Given software in scope: its names in the order of the list, its list items, the software of a digest
//! and the places that run a digest. The reads of a blast-radius answer (Story 6.2), in its snapshot.

use std::collections::HashMap;

use sqlx::{AssertSqlSafe, PgConnection};
use supply_chain_httpapi::models;
use uuid::Uuid;

use super::{
    Software,
    deployment::{self, COLUMNS, Runs},
    row::{item, jobs_of},
    store::{self, ISSUES_OF_MANY, Row, VERSION},
};
use crate::{enrichment::records::IN_SCOPE, inventory::Error};

/// One piece of software and its digest.
#[derive(Clone, Debug, sqlx::FromRow)]
pub struct Named {
    pub id: Uuid,
    pub digest: String,
}

impl Software {
    /// All software in scope, as the list gives it (Story 6.5).
    pub async fn whole(&self, sql: &mut PgConnection) -> Result<models::ArtifactList, Error> {
        self.rows(sql, None, None, None).await
    }

    /// `ids` in scope by name and version: the order of the list without its deployed-first part.
    pub async fn named(&self, sql: &mut PgConnection, ids: &[Uuid]) -> Result<Vec<Named>, Error> {
        Ok(sqlx::query_as(AssertSqlSafe(format!(
            "SELECT a.id, a.digest FROM inventory.artifacts a WHERE {IN_SCOPE} AND a.id = ANY ($1) \
             ORDER BY a.repository, {VERSION}, a.id"
        )))
        .bind(ids)
        .fetch_all(sql)
        .await?)
    }

    /// The software in scope with `digest`: one for each connection that has it.
    pub async fn with_digest(
        &self,
        sql: &mut PgConnection,
        digest: &str,
    ) -> Result<Vec<Uuid>, Error> {
        Ok(sqlx::query_scalar(AssertSqlSafe(format!(
            "SELECT a.id FROM inventory.artifacts a WHERE {IN_SCOPE} AND a.digest = $1"
        )))
        .bind(digest)
        .fetch_all(sql)
        .await?)
    }

    /// Those of `ids` that have the name `name`; all of them without one.
    pub async fn called(
        &self,
        sql: &mut PgConnection,
        ids: &[Uuid],
        name: Option<&str>,
    ) -> Result<Vec<Uuid>, Error> {
        Ok(sqlx::query_scalar(
            "SELECT id FROM inventory.artifacts WHERE id = ANY ($1) \
             AND ($2::text IS NULL OR repository = $2)",
        )
        .bind(ids)
        .bind(name)
        .fetch_all(sql)
        .await?)
    }

    /// The list items of `ids` in scope, in no order.
    pub async fn items(
        &self,
        sql: &mut PgConnection,
        ids: &[Uuid],
    ) -> Result<Vec<models::Artifact>, Error> {
        let db_present = self.db_present()?;
        let reported = deployment::reported(&mut *sql).await?;
        let rows: Vec<Row> = sqlx::query_as(AssertSqlSafe(format!(
            "{}SELECT l.*, coalesce(i.issues, 0) AS issues FROM listed l \
             LEFT JOIN ({ISSUES_OF_MANY}) i ON i.artifact_id = l.id WHERE l.id = ANY ($1)",
            store::listed(self.stale_after)
        )))
        .bind(ids)
        .persistent(false)
        .fetch_all(&mut *sql)
        .await?;
        let jobs = store::jobs(sql, ids).await?;
        rows.into_iter()
            .map(|row| {
                let open = jobs_of(&jobs, row.id);
                let mut listed = item(row, &open, db_present, reported)?;
                // An answer about vulnerabilities says nothing of licences (Story 7.1).
                listed.license_failed = None;
                Ok(listed)
            })
            .collect()
    }

    /// Where each of `ids` in scope runs; without an entry for software that cannot run, and empty before any
    /// cluster agent has reported.
    pub async fn deployments(
        &self,
        ids: &[Uuid],
    ) -> Result<HashMap<Uuid, models::ArtifactDeployment>, Error> {
        #[derive(sqlx::FromRow)]
        struct One {
            id: Uuid,
            artifact_type: String,
            #[sqlx(flatten)]
            runs: Runs,
        }
        let mut transaction = self.snapshot().await?;
        let reported = deployment::reported(&mut transaction).await?;
        let rows: Vec<One> = sqlx::query_as(AssertSqlSafe(format!(
            "WITH {}SELECT a.id, a.artifact_type, {COLUMNS} FROM inventory.artifacts a {} \
             WHERE {IN_SCOPE} AND a.id = ANY ($1)",
            deployment::runtime(self.stale_after),
            deployment::joined(),
        )))
        .bind(ids)
        .fetch_all(&mut *transaction)
        .await?;
        transaction.commit().await?;
        let known = rows.into_iter().filter_map(|one| {
            let runs = deployment::deployment(&one.runs, &one.artifact_type, reported);
            runs.transpose().map(|runs| Ok((one.id, runs?)))
        });
        known.collect()
    }

    /// The places that run `digest` now, whether it is of known software or not; 100 at most.
    pub async fn places_of(
        &self,
        sql: &mut PgConnection,
        digest: &str,
    ) -> Result<Vec<models::BlastRadiusPlace>, Error> {
        let locations = deployment::locations(sql, digest, self.stale_after).await?;
        let running = locations.into_iter().filter(|place| place.copies > 0);
        Ok(running
            .map(|place| {
                models::BlastRadiusPlace::new(
                    place.cluster_id,
                    place.cluster,
                    place.namespace,
                    place.workload_kind,
                    place.workload_name,
                    place.copies,
                )
            })
            .collect())
    }

    /// True once any cluster agent has reported.
    pub async fn reported(&self, sql: &mut PgConnection) -> Result<bool, Error> {
        deployment::reported(sql).await
    }
}

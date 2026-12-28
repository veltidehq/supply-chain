//! The findings of the software of an answer with the review status that applies at each, from the tables.

use sqlx::{AssertSqlSafe, PgConnection};
use uuid::Uuid;

use super::Error;
use crate::{enrichment::records::IN_SCOPE, posture, posture::issues::Key, triage};

/// One finding group at one piece of software.
#[derive(Debug, sqlx::FromRow)]
pub struct Status {
    pub artifact_id: Uuid,
    /// The ID of the finding group.
    pub id: String,
    #[sqlx(flatten)]
    pub key: Key,
    pub status: String,
}

/// The findings in scope: of `artifacts`, with one of the key IDs `keys`, and on a package with one of
/// the names `packages`; None does not limit them.
pub async fn statuses(
    sql: &mut PgConnection,
    artifacts: Option<&[Uuid]>,
    keys: Option<&[String]>,
    packages: Option<&[String]>,
) -> Result<Vec<Status>, Error> {
    Ok(sqlx::query_as(AssertSqlSafe(format!(
        "WITH places AS (SELECT DISTINCT f.artifact_id, f.vulnerability_id, f.package_type, \
         f.package_name, f.package_version FROM scan.findings f \
         JOIN inventory.artifacts a ON a.id = f.artifact_id WHERE {IN_SCOPE} \
         AND ($1::uuid[] IS NULL OR f.artifact_id = ANY ($1)) AND ($2::text[] IS NULL OR f.vulnerability_id = ANY ($2)) \
         AND ($3::text[] IS NULL OR f.package_name = ANY ($3))), {} \
         SELECT p.*, {} AS id, coalesce(own.status, wide.status, 'untriaged') AS status \
         FROM places p {}",
        triage::decided(),
        posture::issue_id("p"),
        triage::applied("p"),
    )))
    .bind(artifacts)
    .bind(keys)
    .bind(packages)
    .persistent(false)
    .fetch_all(sql)
    .await?)
}

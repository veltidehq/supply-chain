//! The record of an export: its insert with the ledger entry in one transaction, one page of the list and one record.

use serde::Serialize;
use serde_json::json;
use sqlx::{AssertSqlSafe, FromRow, PgConnection, PgPool};
use supply_chain_httpapi::models::{self, ExportFormat, ExportView};
use uuid::Uuid;

use super::{Error, view::Asked};
use crate::{
    evidence::{self, Person},
    httpapi::cursor,
};

/// What is known of an export before its file is made; a JSON file holds it as `export`.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Record {
    pub id: Uuid,
    pub view: ExportView,
    pub format: ExportFormat,
    pub title: String,
    #[serde(flatten)]
    pub asked: Asked,
    pub rows: i64,
    pub caveats: Vec<String>,
    pub created_at: jiff::Timestamp,
    pub created_by: String,
}

const COLUMNS: &str = "e.id, e.entry_id, e.entry_seq, e.view, e.format, e.title, \
     e.asked::text AS asked, e.row_count, e.caveats, e.digest, e.size_bytes, e.user_name, \
     floor(extract(epoch FROM e.made_at) * 1000000)::bigint AS made_us";

#[derive(Debug, FromRow)]
pub struct Stored {
    id: Uuid,
    entry_id: Uuid,
    entry_seq: i64,
    view: String,
    format: String,
    title: String,
    asked: String,
    row_count: i64,
    caveats: Vec<String>,
    digest: String,
    size_bytes: i64,
    user_name: String,
    made_us: i64,
}

impl Stored {
    pub fn model(self) -> Result<models::Export, Error> {
        let asked: Asked = serde_json::from_str(&self.asked)?;
        let made_at = jiff::Timestamp::from_microsecond(self.made_us)
            .map_err(|_| Error::Time(self.made_us))?;
        let mut export = models::Export::new(
            self.id,
            self.view.parse().map_err(Error::Value)?,
            self.format.parse().map_err(Error::Value)?,
            self.title,
            self.row_count,
            self.caveats,
            made_at,
            self.user_name,
            self.size_bytes,
            self.digest,
            self.entry_id,
        );
        export.paper = asked.paper;
        export.query = asked.query;
        export.answered_at = asked.answered_at;
        export.software_sort = asked.software_sort;
        export.software_descending = asked.software_descending;
        export.filters = asked.filters;
        Ok(export)
    }
}

/// Inserts `record` of the stored file with its entry `export.created`.
pub async fn insert(
    pool: &PgPool,
    record: &Record,
    digest: &str,
    size: i64,
    person: &Person,
) -> Result<models::Export, Error> {
    let mut transaction = pool.begin().await?;
    let mut payload = json!(record.asked);
    if let Some(fields) = payload.as_object_mut() {
        for (name, value) in [
            ("view", json!(record.view)),
            ("format", json!(record.format)),
            ("name", json!(record.title)),
            ("rows", json!(record.rows)),
            ("caveats", json!(record.caveats)),
            ("size", json!(size)),
            ("user_name", json!(person.name)),
        ] {
            fields.insert(name.to_owned(), value);
        }
    }
    let fact = evidence::Fact {
        entry_type: "export.created",
        subject: format!("export:{}", record.id),
        payload,
        payload_digest: Some(digest.to_owned()),
        tool_versions: json!({}),
        actor: &person.actor,
    };
    let entry = evidence::append(&mut transaction, &fact).await?;
    let stored: Stored = sqlx::query_as(AssertSqlSafe(format!(
        "INSERT INTO exports.exports AS e (id, entry_id, entry_seq, view, format, title, asked, \
         row_count, caveats, digest, size_bytes, made_by, user_name, made_at) \
         SELECT $1, l.id, l.seq, $3, $4, $5, $6::jsonb, $7, $8, $9, $10, $11, $12, \
         'epoch'::timestamptz + $13 * interval '1 microsecond' FROM evidence.ledger l WHERE l.id = $2 \
         RETURNING {COLUMNS}"
    )))
    .bind(record.id)
    .bind(entry)
    .bind(record.view.to_string())
    .bind(record.format.to_string())
    .bind(&record.title)
    .bind(json!(record.asked).to_string())
    .bind(record.rows)
    .bind(&record.caveats)
    .bind(digest)
    .bind(size)
    .bind(&person.actor)
    .bind(&person.name)
    .bind(record.created_at.as_microsecond())
    .fetch_one(&mut *transaction)
    .await?;
    transaction.commit().await?;
    stored.model()
}

pub async fn one(sql: &mut PgConnection, id: Uuid) -> Result<Option<models::Export>, Error> {
    let stored: Option<Stored> = sqlx::query_as(AssertSqlSafe(format!(
        "SELECT {COLUMNS} FROM exports.exports e WHERE e.id = $1"
    )))
    .bind(id)
    .fetch_optional(sql)
    .await?;
    stored.map(Stored::model).transpose()
}

/// One page, the newest first; None for a cursor that this list did not give.
pub async fn page(
    pool: &PgPool,
    cursor: Option<&str>,
    limit: u32,
) -> Result<Option<models::ExportList>, Error> {
    let after = match cursor.map(cursor::decode::<i64>) {
        Some(None) => return Ok(None),
        after => after.flatten(),
    };
    let mut transaction = pool
        .begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
        .await?;
    let total = sqlx::query_scalar("SELECT count(*) FROM exports.exports")
        .fetch_one(&mut *transaction)
        .await?;
    let rows: Vec<Stored> = sqlx::query_as(AssertSqlSafe(format!(
        "SELECT {COLUMNS} FROM exports.exports e WHERE $1::bigint IS NULL OR e.entry_seq < $1 \
         ORDER BY e.entry_seq DESC LIMIT $2"
    )))
    .bind(after)
    .bind(i64::from(limit))
    .fetch_all(&mut *transaction)
    .await?;
    transaction.commit().await?;
    let mut page = models::Page::new(total);
    if rows.len() == limit as usize {
        page.next_cursor = rows.last().and_then(|row| cursor::encode(&row.entry_seq));
    }
    let items = rows
        .into_iter()
        .map(Stored::model)
        .collect::<Result<_, _>>()?;
    Ok(Some(models::ExportList::new(items, page)))
}

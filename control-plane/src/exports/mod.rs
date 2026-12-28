//! Stored exports (FR19, Story 6.5): makes a CSV, JSON or PDF of a view from the reads of its screen, keeps the file
//! in the object store and records it with its digest and its ledger entry. Nothing changes or deletes an export.

mod api;
mod csv;
mod json;
mod report;
mod store;
mod view;
mod words;

pub use api::take_over;

use std::sync::Arc;

use sqlx::PgPool;
use supply_chain_httpapi::models::{self, ExportFormat, ExportPaper, ExportView};
use tokio::sync::Semaphore;
use uuid::Uuid;

use crate::{
    auth::Claims,
    blastradius::BlastRadius,
    blob,
    evidence::Person,
    inventory::{self, Software},
    posture::{self, Issues, Posture},
    print::{self, Printer},
};
use store::Record;
use view::{Found, New, Of, View};

/// The exports that are made at one time; each one holds its whole view in memory.
/// ponytail: a file is built in memory (12,000 findings are some 10s of MB); upgrade path: stream it (Story 9.5).
const AT_ONCE: usize = 2;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("the export store: {0}")]
    Sql(#[from] sqlx::Error),
    #[error("{0}")]
    Posture(#[from] posture::Error),
    #[error("the software: {0}")]
    Software(#[from] inventory::Error),
    #[error("the file: {0}")]
    Blob(#[from] blob::Error),
    #[error("the report: {0}")]
    Print(#[from] print::Error),
    #[error("the content: {0}")]
    Json(#[from] serde_json::Error),
    #[error("a stored value: {0}")]
    Value(String),
    #[error("a stored time {0} is out of range")]
    Time(i64),
    #[error("the export queue is closed")]
    Closed(#[from] tokio::sync::AcquireError),
}

#[derive(Clone, Debug)]
pub struct Exports {
    pool: PgPool,
    blob: blob::Store,
    blast_radius: BlastRadius,
    posture: Posture,
    issues: Issues,
    software: Software,
    printer: Printer,
    turns: Arc<Semaphore>,
}

/// What became of a request that can be made.
enum Made {
    Stored(Box<models::Export>),
    /// No answer has the `query_id` now.
    Gone,
    NotComplete,
}

impl Exports {
    pub fn new(
        pool: PgPool,
        blob: blob::Store,
        blast_radius: BlastRadius,
        posture: Posture,
        software: Software,
        printer: Printer,
    ) -> Self {
        Self {
            issues: Issues::new(pool.clone()),
            pool,
            blob,
            blast_radius,
            posture,
            software,
            printer,
            turns: Arc::new(Semaphore::new(AT_ONCE)),
        }
    }

    /// Makes the file and stores it, then its record with the ledger entry.
    /// NOTE: a transaction that fails leaves an object that nothing names, as with vendor VEX.
    async fn make(&self, new: New, author: &Claims) -> Result<Made, Error> {
        let _turn = self.turns.acquire().await?;
        // Before the read, so that nothing which is recorded before this time is missing in the file.
        let now = jiff::Timestamp::now().as_second();
        let view = match self.view(&new).await? {
            Found::View(view) => view,
            Found::Gone => return Ok(Made::Gone),
            Found::NotComplete => return Ok(Made::NotComplete),
        };
        let person = Person::of(author);
        let record = Record {
            id: Uuid::now_v7(),
            view: match &new.of {
                Of::Exposure { .. } => ExportView::Exposure,
                Of::Findings(_) => ExportView::Findings,
                Of::Software => ExportView::Software,
            },
            format: new.format,
            title: view.title.clone(),
            asked: view.asked.clone(),
            rows: i64::try_from(view.rows.len()).unwrap_or(i64::MAX),
            caveats: view.provenance.caveats.clone(),
            created_at: jiff::Timestamp::from_second(now).map_err(|_| Error::Time(now))?,
            created_by: person.name.clone(),
        };
        let bytes = self.file(*view, &record).await?;
        let size = i64::try_from(bytes.len()).unwrap_or(i64::MAX);
        let digest = self.blob.put_content(bytes).await?.replace('/', ":");
        let stored = store::insert(&self.pool, &record, &digest, size, &person).await?;
        Ok(Made::Stored(Box::new(stored)))
    }

    async fn file(&self, view: View, record: &Record) -> Result<Vec<u8>, Error> {
        match (record.format, &view.answer) {
            (ExportFormat::Pdf, Some(answer)) => {
                let report = report::report(answer, &view, record);
                let paper = record.asked.paper.unwrap_or(ExportPaper::A4);
                Ok(self
                    .printer
                    .pdf(report::TEMPLATE, &report, paper, record.created_at)
                    .await?)
            }
            (ExportFormat::Json, _) => json::file(&view, record),
            _ => Ok(csv::file(&view, record)),
        }
    }

    async fn one(&self, id: Uuid) -> Result<Option<models::Export>, Error> {
        store::one(&mut *self.pool.acquire().await?, id).await
    }
}

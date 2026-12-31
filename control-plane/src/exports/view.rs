//! What an export is of: the checked request, and the view as the screen's own read gives it, with all its rows
//! and its provenance from one snapshot.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use supply_chain_httpapi::models::{
    self, BlastRadiusSoftwareSort, ExportFilters, ExportFormat, ExportInput, ExportPaper,
    ExportView,
};
use uuid::Uuid;

use super::{Error, Exports, words};
use crate::{
    blastradius::{Order, Whole},
    posture,
};

/// The options of an export as its record keeps them; each one belongs to one view or format.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Asked {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub paper: Option<ExportPaper>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub query: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub answered_at: Option<jiff::Timestamp>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub software_sort: Option<BlastRadiusSoftwareSort>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub software_descending: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub filters: Option<ExportFilters>,
}

/// The rows of the screen, all of them.
#[derive(Debug)]
pub enum Rows {
    /// The software of an answer.
    Affected {
        items: Vec<models::BlastRadiusSoftware>,
        /// Any cluster agent has reported, so it is known where software runs.
        reported: bool,
    },
    /// The findings of a fingerprint, each with its status at the software.
    Inside(Vec<models::BlastRadiusFinding>),
    Findings(Vec<models::FindingGroup>),
    Software {
        items: Vec<models::Artifact>,
        reported: bool,
    },
}

impl Rows {
    pub fn len(&self) -> usize {
        match self {
            Self::Affected { items, .. } => items.len(),
            Self::Inside(items) => items.len(),
            Self::Findings(items) => items.len(),
            Self::Software { items, .. } => items.len(),
        }
    }
}

#[derive(Debug)]
pub struct View {
    pub title: String,
    pub asked: Asked,
    /// The first facts of a CSV: what it is of and what it says.
    pub facts: Vec<(&'static str, String)>,
    pub provenance: models::Provenance,
    /// The last finished check of any software.
    pub checked_at: Option<jiff::Timestamp>,
    pub rows: Rows,
    /// `exposure` only, without the rows.
    pub answer: Option<Box<models::BlastRadiusQuery>>,
}

/// A request that can be made.
#[derive(Debug, PartialEq)]
pub struct New {
    pub format: ExportFormat,
    pub of: Of,
}

#[derive(Debug, PartialEq)]
pub enum Of {
    Exposure {
        query_id: Uuid,
        sort: Option<(BlastRadiusSoftwareSort, bool)>,
        paper: ExportPaper,
    },
    Findings(ExportFilters),
    Software,
}

/// The fields of `ExportInput` and of its `filters`, which have no other ones.
const FIELDS: [&str; 7] = [
    "view",
    "format",
    "paper",
    "query_id",
    "software_sort",
    "software_descending",
    "filters",
];
const FILTERS: [&str; 5] = ["needs_attention", "kind", "status", "group", "q"];

impl New {
    /// Checks `body`; the error says what is wrong. An export is permanent, so nothing is ignored.
    pub fn checked(body: Value) -> Result<Self, &'static str> {
        const FORM: &str = "An export has a view (exposure, findings or software), a format (csv, json or pdf) and the options of its view.";
        let only = |fields: &Map<String, Value>, known: &[&str]| {
            fields.keys().all(|name| known.contains(&name.as_str()))
        };
        let fields = body.as_object().ok_or(FORM)?;
        let filters = fields.get("filters").and_then(Value::as_object);
        if !only(fields, &FIELDS) || !filters.is_none_or(|filters| only(filters, &FILTERS)) {
            return Err("The export has a field that is not known.");
        }
        let input: ExportInput = serde_json::from_value(body).map_err(|_| FORM)?;
        let format = input.format.unwrap_or(ExportFormat::Csv);
        if input.paper.is_some() && format != ExportFormat::Pdf {
            return Err("Only a pdf has a paper.");
        }
        let of_answer = input.query_id.is_some()
            || input.software_sort.is_some()
            || input.software_descending.is_some();
        let of = match input.view {
            ExportView::Exposure => Of::Exposure {
                query_id: input
                    .query_id
                    .ok_or("An export of exposure needs the query_id of its answer.")?,
                sort: match (input.software_sort, input.software_descending) {
                    (None, Some(_)) => return Err("software_descending needs software_sort."),
                    (sort, descending) => sort.map(|by| (by, descending.unwrap_or(false))),
                },
                paper: input.paper.unwrap_or(ExportPaper::A4),
            },
            _ if of_answer => {
                return Err("Only an export of exposure has a query_id and an order.");
            }
            _ if format == ExportFormat::Pdf => return Err("Only exposure has a pdf."),
            ExportView::Findings => Of::Findings(searchable(input.filters.clone())?),
            ExportView::Software => Of::Software,
        };
        if input.filters.is_some() && input.view != ExportView::Findings {
            return Err("Only an export of findings has filters.");
        }
        Ok(Self { format, of })
    }
}

/// The filters as the findings list takes them; a blank search is none.
fn searchable(filters: Option<ExportFilters>) -> Result<ExportFilters, &'static str> {
    let mut filters = filters.unwrap_or_else(ExportFilters::new);
    filters.q = filters.q.filter(|text| !text.trim().is_empty());
    match &filters.q {
        Some(text) if text.contains('\0') || text.chars().count() > 200 => {
            Err("The search must be text of at most 200 characters.")
        }
        _ => Ok(filters),
    }
}

/// The view, or why the answer of an Exposure export cannot be used.
pub enum Found {
    View(Box<View>),
    Gone,
    NotComplete,
}

impl Exports {
    pub(super) async fn view(&self, new: &New) -> Result<Found, Error> {
        let view = match &new.of {
            Of::Exposure {
                query_id,
                sort,
                paper,
            } => {
                let order = sort.map(|(by, descending)| Order { by, descending });
                let answer = match self.blast_radius.whole(*query_id, order) {
                    Whole::Answer(answer) => answer,
                    Whole::NotComplete => return Ok(Found::NotComplete),
                    Whole::Gone => return Ok(Found::Gone),
                };
                let asked = Asked {
                    paper: (new.format == ExportFormat::Pdf).then_some(*paper),
                    software_sort: sort.map(|(by, _)| by),
                    software_descending: sort.map(|(_, descending)| descending),
                    ..Asked::default()
                };
                exposure(answer, asked)
            }
            Of::Findings(filters) => self.findings(filters).await?,
            Of::Software => self.software().await?,
        };
        Ok(Found::View(Box::new(view)))
    }

    /// The one snapshot of a list and its provenance.
    async fn snapshot(&self) -> Result<sqlx::Transaction<'static, sqlx::Postgres>, Error> {
        let mut transaction = self
            .pool
            .begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
            .await?;
        // NOTE: as for a blast-radius question: each statement runs once, so compiling it is no gain.
        sqlx::raw_sql("SET LOCAL statement_timeout = '120s'; SET LOCAL jit = off")
            .execute(&mut *transaction)
            .await?;
        Ok(transaction)
    }

    async fn findings(&self, filters: &ExportFilters) -> Result<View, Error> {
        let mut snapshot = self.snapshot().await?;
        let (provenance, checked_at) = self.posture.provenance(&mut snapshot).await?;
        let list = posture::issues::Filters {
            needs_attention: filters.needs_attention.unwrap_or(false),
            artifact: None,
            kind: filters.kind,
            status: filters.status,
            group: filters.group,
            search: filters.q.clone(),
        };
        // `New::checked` refused such a search already; an empty file would be a false zero.
        let unread = || Error::Value("a search that the list refuses".to_owned());
        let items = self.issues.whole(&mut snapshot, list).await?;
        let items = items.ok_or_else(unread)?;
        snapshot.commit().await?;
        let what = words::filters(filters);
        Ok(View {
            title: format!("Findings: {what}"),
            asked: Asked {
                filters: Some(filters.clone()),
                ..Asked::default()
            },
            facts: vec![("Findings", what)],
            provenance,
            checked_at,
            rows: Rows::Findings(items),
            answer: None,
        })
    }

    async fn software(&self) -> Result<View, Error> {
        let mut snapshot = self.snapshot().await?;
        let (provenance, checked_at) = self.posture.provenance(&mut snapshot).await?;
        let list = self.software.whole(&mut snapshot).await?;
        snapshot.commit().await?;
        Ok(View {
            title: "Software: all".to_owned(),
            asked: Asked::default(),
            facts: vec![("Software", "all".to_owned())],
            provenance,
            checked_at,
            rows: Rows::Software {
                items: list.items,
                reported: list.deployment.is_some(),
            },
            answer: None,
        })
    }
}

/// The view of a completed `answer`, whose rows move out of it.
pub(super) fn exposure(mut answer: Box<models::BlastRadiusQuery>, mut asked: Asked) -> View {
    asked.query = Some(answer.query.text.clone());
    asked.answered_at = answer.completed_at;
    let mut facts = vec![
        ("Exposure", answer.query.text.clone()),
        ("Answer", words::answer(&answer)),
    ];
    if let Some(at) = answer.completed_at {
        facts.push(("Answered", at.to_string()));
    }
    let title = format!("Exposure: {}", words::subject(&answer));
    let rows = if words::is_digest(&answer) {
        let mut items = std::mem::take(&mut answer.findings.items);
        // The rows are findings, which the order of the software does not touch.
        (asked.software_sort, asked.software_descending) = (None, None);
        for one in &answer.software.items {
            let source = words::source(&one.software.source);
            facts.push((
                "Software",
                format!("{} ({source})", words::software(&one.software)),
            ));
        }
        if let Some(centre) = answer.software.items.first() {
            facts.push(("Digest", centre.digest.clone()));
            let runs = centre.places.iter().map(words::place);
            facts.extend(runs.map(|place| ("Runs in", place)));
            let at_centre: Vec<_> = (centre.packages.iter())
                .flat_map(|package| &package.findings)
                .collect();
            for item in &mut items {
                let here = at_centre.iter().find(|one| one.id == item.issue.id);
                item.issue.artifact_status = here.map(|one| one.status);
            }
        }
        let runs = answer.unmatched_places.iter().map(words::place);
        facts.extend(runs.map(|place| ("Runs in", place)));
        Rows::Inside(items)
    } else {
        Rows::Affected {
            items: std::mem::take(&mut answer.software.items),
            reported: answer.counts.deployed.is_some(),
        }
    };
    View {
        title,
        asked,
        facts,
        provenance: answer.provenance.clone(),
        checked_at: answer.checked_at,
        rows,
        answer: Some(answer),
    }
}

#[cfg(test)]
mod tests;

//! Printed reports (ARCH35): the pinned Typst run, the fonts, the shared look `report.typ` and the typed content
//! that it lays out. Each report's template lives with its owner; evidence packs (Epic 9) reuse this module.

use std::{path::PathBuf, sync::Arc, time::Duration};

use jiff::Timestamp;
use serde::Serialize;
use supply_chain_httpapi::models::{ExportPaper, SeverityGroup};
use tokio::sync::Semaphore;

use crate::tools::{self, Invocation, RunFolder};

/// The prefix of the run folders, which `main.rs` sweeps at the start.
pub const RUN_FOLDER: &str = "supply-chain-print-";
const TIMEOUT: Duration = Duration::from_secs(60);
const LOOK: &str = include_str!("report.typ");
/// NOTE: TrueType, because Typst does not read the WOFF2 files of the web app; the licence is `fonts/OFL.txt`.
const FONTS: [(&str, &[u8]); 3] = [
    (
        "IBMPlexSans-Regular.ttf",
        include_bytes!("fonts/IBMPlexSans-Regular.ttf"),
    ),
    (
        "IBMPlexSans-SemiBold.ttf",
        include_bytes!("fonts/IBMPlexSans-SemiBold.ttf"),
    ),
    (
        "IBMPlexMono-Regular.ttf",
        include_bytes!("fonts/IBMPlexMono-Regular.ttf"),
    ),
];

/// One line of a cell. The text is data for the template, so nothing in it runs as Typst markup.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Line {
    Text(String),
    /// Secondary text, for example a technical term.
    Quiet(String),
    /// An ID, a fingerprint or a command.
    Mono(String),
    Severity {
        level: SeverityGroup,
        word: String,
    },
}

pub type Cell = Vec<Line>;

/// A plain label with the technical term beside it.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Label {
    pub label: String,
    pub term: Option<String>,
}

impl Label {
    pub fn new(label: &str, term: &str) -> Self {
        Self {
            label: label.to_owned(),
            term: (!term.is_empty()).then(|| term.to_owned()),
        }
    }
}

/// A table whose header repeats on each page; `widths` are shares of the page width.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Table {
    pub widths: Vec<u8>,
    pub head: Vec<Label>,
    pub rows: Vec<Vec<Cell>>,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Block {
    Paragraph(String),
    List(Vec<String>),
    Facts(Vec<(Label, Cell)>),
    Table(Table),
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Section {
    pub heading: Label,
    pub blocks: Vec<Block>,
}

/// What stands at the foot of each page, before its number.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Footer {
    pub report_id: String,
    /// The time window that the report covers, in words.
    pub window: String,
    /// When it was made, in words.
    pub made: String,
}

#[derive(Clone, Debug)]
pub struct Printer {
    typst: PathBuf,
    /// One run at a time: Typst took 1.3 GB for 3,000 pieces of software in 9,000 places.
    turn: Arc<Semaphore>,
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("the run folder: {0}")]
    Folder(#[from] std::io::Error),
    #[error("the report content: {0}")]
    Content(#[from] serde_json::Error),
    #[error("typst: {0}")]
    Typst(#[from] tools::Error),
    #[error("the print queue is closed")]
    Closed(#[from] tokio::sync::AcquireError),
}

impl Printer {
    pub fn new(typst: PathBuf) -> Self {
        Self {
            typst,
            turn: Arc::new(Semaphore::new(1)),
        }
    }

    /// The PDF of `template` with `content` as its `data.json`, dated `made`.
    pub async fn pdf(
        &self,
        template: &str,
        content: &impl Serialize,
        paper: ExportPaper,
        made: Timestamp,
    ) -> Result<Vec<u8>, Error> {
        let _turn = self.turn.acquire().await?;
        let folder = RunFolder::create(&std::env::temp_dir(), RUN_FOLDER)?;
        let path = folder.path();
        for empty in ["fonts", "packages"] {
            std::fs::create_dir(path.join(empty))?;
        }
        for (name, bytes) in FONTS {
            std::fs::write(path.join("fonts").join(name), bytes)?;
        }
        std::fs::write(path.join("report.typ"), LOOK)?;
        std::fs::write(path.join("main.typ"), template)?;
        std::fs::write(path.join("data.json"), serde_json::to_vec(content)?)?;
        let paper = match paper {
            ExportPaper::A4 => "a4",
            ExportPaper::UsLetter => "us-letter",
        };
        let made = made.as_second().to_string();
        let input = format!("paper={paper}");
        // No system font, and an empty package folder: the templates import no package.
        let args = [
            "compile",
            "--root",
            ".",
            "--font-path",
            "fonts",
            "--ignore-system-fonts",
            "--ignore-embedded-fonts",
            "--package-path",
            "packages",
            "--package-cache-path",
            "packages",
            "--creation-timestamp",
            &made,
            "--input",
            &input,
            "main.typ",
            "report.pdf",
        ];
        let home = path.display().to_string();
        let output = tools::run(Invocation {
            program: &self.typst,
            args: args.map(str::to_owned).to_vec(),
            env: vec![
                ("HOME".to_owned(), home.clone()),
                ("TMPDIR".to_owned(), home),
            ],
            timeout: TIMEOUT,
            workdir: path,
        })
        .await?;
        tracing::info!(
            elapsed_ms = tools::millis(output.elapsed),
            "a report was printed"
        );
        Ok(std::fs::read(path.join("report.pdf"))?)
    }
}

#[cfg(test)]
pub mod read_back;
#[cfg(test)]
pub mod tests;

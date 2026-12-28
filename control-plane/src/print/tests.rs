//! The printed look with the real Typst (`mise.toml`): the page, the fonts, the footer, the tables, and content that
//! stays text.

use std::os::unix::fs::PermissionsExt;

use serde_json::{Value, json};

use super::{
    read_back::{pages, squeezed},
    *,
};

/// A report of one section, as an owner's template would import the look.
const TEMPLATE: &str = r#"
#import "report.typ": report, section
#let data = json("data.json")
#show: report.with(title: "Test report", footer: data.footer)
#data.sections.map(section).join()
"#;

pub fn typst() -> Printer {
    Printer::new(tools::locate("typst", std::env::var_os("PATH")))
}

fn content(blocks: &[Block]) -> Value {
    let footer = Footer {
        report_id: "01990000-0000-7000-8000-000000000001".to_owned(),
        window: "Answer of 6 Nov 2026, 09:00 UTC".to_owned(),
        made: "6 Nov 2026, 09:05 UTC".to_owned(),
    };
    let heading = Label::new("Where it runs", "workloads");
    json!({ "footer": footer, "sections": [{ "heading": heading, "blocks": blocks }] })
}

fn table(rows: Vec<Vec<Cell>>) -> Block {
    Block::Table(Table {
        widths: vec![70, 30],
        head: vec![Label::new("Name", "artifact"), Label::new("Severity", "")],
        rows,
    })
}

fn severity(level: SeverityGroup, word: &str) -> Cell {
    vec![Line::Severity {
        level,
        word: word.to_owned(),
    }]
}

async fn printed(blocks: &[Block], paper: ExportPaper) -> Vec<read_back::Page> {
    let made = "2026-11-06T09:05:00Z".parse().unwrap();
    let pdf = typst()
        .pdf(TEMPLATE, &content(blocks), paper, made)
        .await
        .unwrap();
    pages(&pdf)
}

#[tokio::test]
async fn a_long_table_has_its_header_and_the_footer_on_each_page() {
    let rows = (0..200).map(|n| {
        let name = vec![
            Line::Text(format!("app-{n:03}")),
            Line::Mono(format!("sha256:{}", "9f2c41ab".repeat(8))),
        ];
        vec![name, severity(SeverityGroup::High, "High")]
    });
    let blocks = [table(rows.collect())];
    for (paper, size) in [
        (ExportPaper::A4, (595.0, 842.0)),
        (ExportPaper::UsLetter, (612.0, 792.0)),
    ] {
        let pages = printed(&blocks, paper).await;
        assert!(pages.len() > 5, "{} pages", pages.len());
        for (number, page) in (1..).zip(&pages) {
            assert_eq!((page.size.0.round(), page.size.1.round()), size);
            assert!(page.text.contains("NameartifactSeverity"), "{}", page.text);
            for foot in [
                "Report 01990000-0000-7000-8000-000000000001".to_owned(),
                "Answer of 6 Nov 2026, 09:00 UTC · Made 6 Nov 2026, 09:05 UTC".to_owned(),
                format!("Page {number} of {}", pages.len()),
            ] {
                assert!(
                    page.text.contains(&squeezed(&foot)),
                    "{foot}: {}",
                    page.text
                );
            }
        }
        let all: String = pages.iter().map(|page| page.text.as_str()).collect();
        for n in 0..200 {
            assert!(all.contains(&format!("app-{n:03}sha256:9f2c41ab")), "{n}");
        }
        // Only the bundled faces, so no other font stood in for one of them.
        let mut fonts: Vec<_> = pages.into_iter().flat_map(|page| page.fonts).collect();
        fonts.sort();
        fonts.dedup();
        assert_eq!(fonts, ["IBMPlexMono", "IBMPlexSans", "IBMPlexSans-SmBld"]);
    }
}

#[tokio::test]
async fn a_name_never_runs_as_typst_markup() {
    let hostile = [
        "#sys.version",
        "*bold* _it_ $x^2$ `raw`",
        "#read(\"/etc/passwd\")",
        "#import \"@preview/x:1.0.0\"",
        "\\u{41} <label> @ref // comment /* more */",
        "]} #panic() = heading",
        "https://example.com/~a--b...c",
    ];
    let mut blocks = vec![Block::List(hostile.map(str::to_owned).to_vec())];
    for text in hostile {
        let lines = vec![
            Line::Text(text.to_owned()),
            Line::Quiet(text.to_owned()),
            Line::Mono(text.to_owned()),
        ];
        blocks.push(Block::Paragraph(text.to_owned()));
        blocks.push(Block::Facts(vec![(Label::new(text, text), lines.clone())]));
        blocks.push(table(vec![vec![lines, severity(SeverityGroup::Low, text)]]));
    }
    let pages = printed(&blocks, ExportPaper::A4).await;
    let all: String = pages.iter().map(|page| page.text.as_str()).collect();
    for text in hostile {
        // The list, the paragraph, the label and its term, and the lines and word of a fact and a table.
        let times = all.matches(&squeezed(text)).count();
        assert_eq!(times, 11, "{text}: {all}");
    }
}

/// The palette and the sizes are those of DESIGN.md "Printed report", as the page has them.
#[tokio::test]
async fn a_severity_has_its_word_its_bars_and_its_colour() {
    const QUIET: &str = "#555555";
    let levels = [
        (SeverityGroup::Critical, "Critical", 4, "#9A4A2E"),
        (SeverityGroup::High, "High", 3, "#855A14"),
        (SeverityGroup::Medium, "Medium", 2, "#4A5E6B"),
        (SeverityGroup::Low, "Low", 1, "#1F3B33"),
        (SeverityGroup::Negligible, "Negligible", 0, QUIET),
        (SeverityGroup::Unrated, "Unrated", 0, QUIET),
        (SeverityGroup::Licence, "Licences", 0, QUIET),
    ];
    let rows =
        levels.map(|(level, word, ..)| vec![vec![Line::Mono("ID".into())], severity(level, word)]);
    let pages = printed(&[table(rows.to_vec())], ExportPaper::A4).await;
    let drawn = &pages[0].drawn;
    for (level, word, lit, ink) in levels {
        let at = drawn.iter().position(|one| one.text == word);
        let at = at.unwrap_or_else(|| panic!("{word}: {drawn:?}"));
        assert_eq!(
            (drawn[at].ink.as_str(), drawn[at].size),
            (ink, 8.5),
            "{word}"
        );
        let bars: Vec<_> = drawn[..at]
            .iter()
            .rev()
            .take_while(|one| one.font.is_empty())
            .collect();
        // The bars of a level that is not known have only an edge, and a licence has no level.
        let filled = match level {
            SeverityGroup::Unrated | SeverityGroup::Licence => 0,
            _ => 4,
        };
        assert_eq!(bars.len(), filled, "{word}");
        assert_eq!(
            bars.iter().filter(|bar| bar.ink == ink).count(),
            lit,
            "{word}"
        );
    }
}

#[tokio::test]
async fn an_id_is_mono_and_the_body_is_larger_than_a_table() {
    let blocks = [
        Block::Paragraph("Body".to_owned()),
        table(vec![vec![
            vec![
                Line::Text("Name1".into()),
                Line::Quiet("term".into()),
                Line::Mono("ID-1".into()),
            ],
            Cell::new(),
        ]]),
    ];
    let drawn = printed(&blocks, ExportPaper::A4).await.remove(0).drawn;
    for (text, font, size, ink) in [
        ("Body", "IBMPlexSans", 9.5, "#1A1A1A"),
        ("Name1", "IBMPlexSans", 8.5, "#1A1A1A"),
        ("term", "IBMPlexSans", 8.5, "#555555"),
        ("ID-1", "IBMPlexMono", 7.82, "#1A1A1A"),
        ("Severity", "IBMPlexSans-SmBld", 8.5, "#1A1A1A"),
    ] {
        let one = drawn.iter().find(|one| one.text == text);
        let one = one.unwrap_or_else(|| panic!("{text}: {drawn:?}"));
        assert_eq!(
            (one.font.as_str(), one.size, one.ink.as_str()),
            (font, size, ink),
            "{text}"
        );
    }
}

#[tokio::test]
async fn a_run_that_fails_leaves_no_folder_and_names_the_cause() {
    let folder = RunFolder::create(&std::env::temp_dir(), "supply-chain-print-test-").unwrap();
    let program = folder.path().join("typst");
    let script = "#!/bin/sh\necho \"error: $(pwd) $PATH_OF_CALLER\" >&2\nexit 1\n";
    std::fs::write(&program, script).unwrap();
    std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o700)).unwrap();
    let made = jiff::Timestamp::UNIX_EPOCH;
    let printer = Printer::new(program);
    let error = printer
        .pdf(TEMPLATE, &json!({}), ExportPaper::A4, made)
        .await
        .unwrap_err();
    let Error::Typst(tools::Error::Exit { stderr, .. }) = &error else {
        panic!("{error}");
    };
    let run = stderr.trim().strip_prefix("error: ").unwrap().trim();
    assert!(run.contains(RUN_FOLDER), "{run}");
    assert!(!std::path::Path::new(run).exists(), "{run} is still there");
}

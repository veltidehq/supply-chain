//! Story 6.5 helpers: an export and its stored file, a CSV read back as facts and rows, and what is stored.

use std::{collections::HashMap, io::Read, io::Write, path::PathBuf};

use serde_json::{Value, json};
use sqlx::{PgConnection, query_scalar};

use super::{Response, Server, TestResult, auth::COOKIE, evidence::entries};

pub const EXPORTS: &str = "/api/v1/exports";
pub const TYPST: &str = "SUPPLY_CHAIN_TEST_TYPST";

/// The Typst on the PATH of the tests (`mise.toml`), as the served binary has none.
pub fn typst() -> Option<(&'static str, PathBuf)> {
    let path = std::env::var_os("PATH")?;
    let program = std::env::split_paths(&path)
        .map(|folder| folder.join("typst"))
        .find(|program| program.is_file())?;
    Some((TYPST, program))
}

/// The head and the bytes of a downloaded file.
pub struct File {
    pub head: String,
    pub bytes: Vec<u8>,
}

impl Server {
    pub fn export(&self, session: &str, body: &Value) -> TestResult<Response> {
        self.json_call(session, "POST", EXPORTS, body)
    }

    /// The record of an export that was made.
    pub fn exported(&self, session: &str, body: &Value) -> TestResult<Value> {
        let response = self.export(session, body)?;
        assert_eq!(
            response.status,
            201,
            "{body}: {}\n{}",
            response.body,
            self.log()
        );
        response.json()
    }

    /// The file of `export`, which need not be text.
    pub fn file_of(&self, session: &str, export: &Value) -> TestResult<File> {
        let id = export["id"].as_str().unwrap_or_default();
        let cookie = format!("{COOKIE}={session}");
        let path = format!("{EXPORTS}/{id}/file");
        let mut stream = self.open("GET", &path, &[("Cookie", &cookie)], 0)?;
        stream.flush()?;
        let mut answer = Vec::new();
        stream.read_to_end(&mut answer)?;
        let blank = answer.windows(4).position(|part| part == b"\r\n\r\n");
        let end = blank.ok_or("no end of the head")?;
        let head = String::from_utf8_lossy(&answer[..end]).to_lowercase();
        assert!(head.starts_with("http/1.1 200"), "{head}");
        Ok(File {
            head,
            bytes: answer[end + 4..].to_vec(),
        })
    }
}

/// A CSV file read back: its facts in order and its rows by the names of the header.
#[derive(Debug)]
pub struct Table {
    pub facts: Vec<(String, String)>,
    pub header: Vec<String>,
    pub rows: Vec<HashMap<String, String>>,
}

impl Table {
    pub fn of(bytes: &[u8]) -> TestResult<Self> {
        let text = std::str::from_utf8(bytes)?;
        let text = text.strip_prefix('\u{feff}').ok_or("no byte order mark")?;
        let mut lines = records(text).into_iter();
        let mut facts = Vec::new();
        for line in lines.by_ref() {
            match &line[..] {
                [name, value] => facts.push((name.clone(), value.clone())),
                [empty] if empty.is_empty() => break,
                other => return Err(format!("not a fact: {other:?}").into()),
            }
        }
        let header = lines.next().ok_or("no header")?;
        let rows = lines.map(|line| {
            assert_eq!(line.len(), header.len(), "{line:?}");
            header.iter().cloned().zip(line).collect()
        });
        Ok(Self {
            facts,
            rows: rows.collect(),
            header,
        })
    }

    pub fn facts(&self, name: &str) -> Vec<&str> {
        let named = self.facts.iter().filter(|(fact, _)| fact == name);
        named.map(|(_, value)| value.as_str()).collect()
    }

    pub fn column(&self, name: &str) -> Vec<&str> {
        self.rows.iter().map(|row| row[name].as_str()).collect()
    }
}

/// The records of RFC 4180 text.
fn records(text: &str) -> Vec<Vec<String>> {
    let (mut all, mut line, mut cell, mut quoted) = (Vec::new(), Vec::new(), String::new(), false);
    let mut rest = text.chars().peekable();
    while let Some(one) = rest.next() {
        match one {
            '"' if quoted && rest.peek() == Some(&'"') => {
                rest.next();
                cell.push('"');
            }
            '"' => quoted = !quoted,
            ',' if !quoted => line.push(std::mem::take(&mut cell)),
            '\r' if !quoted && rest.peek() == Some(&'\n') => {
                rest.next();
                line.push(std::mem::take(&mut cell));
                all.push(std::mem::take(&mut line));
            }
            other => cell.push(other),
        }
    }
    assert!(
        !quoted && cell.is_empty() && line.is_empty(),
        "the last line is whole"
    );
    all
}

/// The rows and the ledger entries of exports.
pub async fn stored(sql: &mut PgConnection) -> TestResult<(i64, usize)> {
    let rows = query_scalar("SELECT count(*) FROM exports.exports")
        .fetch_one(&mut *sql)
        .await?;
    let ledger = entries(sql).await?;
    let made = ledger
        .iter()
        .filter(|entry| entry.entry_type == "export.created");
    Ok((rows, made.count()))
}

/// The body of an Exposure export of `answer`.
pub fn of_answer(answer: &Value, format: &str) -> Value {
    json!({ "view": "exposure", "format": format, "query_id": answer["id"] })
}

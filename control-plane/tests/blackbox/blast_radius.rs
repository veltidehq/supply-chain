//! Story 6.2 helpers: a served control plane with a Grype DB and no scan of its own, a question and its
//! whole answer, and the answer in short lines.

use std::time::{Duration, Instant};

use serde_json::{Value, json};
use sqlx::{PgPool, query, query_scalar};

use super::{
    Response, Server, TestResult,
    database::Store,
    findings::{Finding, get},
    graph::until,
    onboarding::reenumerated_at_start,
    scan::FakeGrype,
};

pub const QUERIES: &str = "/api/v1/blast-radius-queries";
/// NOTE: an answer is about 40 statements, and each can take 1 s through a port-forward.
const WITHIN: Duration = Duration::from_secs(120);

/// A served store with the DB of `grype`, after its first re-evaluation, so that no job touches the rows
/// that a test writes; with an auditor session.
pub async fn served(
    superuser: &PgPool,
    label: &str,
    grype: &FakeGrype,
) -> TestResult<(Store, Server, String)> {
    served_with(superuser, label, grype, []).await
}

/// `served` with more settings.
pub async fn served_with(
    superuser: &PgPool,
    label: &str,
    grype: &FakeGrype,
    more: impl IntoIterator<Item = (&'static str, Option<String>)>,
) -> TestResult<(Store, Server, String)> {
    let mut store = Store::create(superuser, label).await?;
    let env = &mut store.settings.serve_env;
    env.extend(grype.env());
    env.extend(more);
    env.push(("SUPPLY_CHAIN_REENUMERATE_INTERVAL", Some("20m".to_owned())));
    let server = store.settings.serve()?;
    let mut sql = store.sql().await?;
    assert!(reenumerated_at_start(&mut sql).await?, "{}", server.log());
    let evaluated = "SELECT count(*) > 0 AND bool_and(finished_at IS NOT NULL) FROM reeval.runs";
    until(&mut sql, evaluated).await?;
    let auditor = store.session_for("auditor").await?;
    Ok((store, server, auditor))
}

/// `finding` of log4j-core `version`.
pub fn log4j<'a>(id: &'a str, severity: &'a str, version: &'a str) -> Finding<'a> {
    Finding {
        name: "log4j-core",
        version,
        package_type: "java-archive",
        ..Finding::new(id, severity)
    }
}

impl Server {
    pub fn ask(&self, session: &str, text: &str) -> TestResult<Response> {
        self.json_call(session, "POST", QUERIES, &json!({ "query": text }))
    }

    /// The answer of the question `id` once it does not run any more.
    pub fn ended(&self, session: &str, id: &str) -> TestResult<Response> {
        let started = Instant::now();
        loop {
            let response = self.with_session("GET", &format!("{QUERIES}/{id}"), session)?;
            if response.status != 200 || response.json()?["status"] != "running" {
                return Ok(response);
            }
            if started.elapsed() > WITHIN {
                return Err(format!("{id} still runs: {}", response.body).into());
            }
            std::thread::sleep(Duration::from_millis(250));
        }
    }

    /// The end of the question `text`: that of the first response, else that of the operation.
    pub fn end_of(&self, session: &str, text: &str) -> TestResult<Response> {
        let first = self.ask(session, text)?;
        if first.status != 200 {
            return Ok(first);
        }
        let answer = first.json()?;
        assert!(answer["provenance"]["coverage"].is_object(), "{answer}");
        if answer["status"] != "running" {
            return Ok(first);
        }
        self.ended(session, answer["id"].as_str().unwrap_or_default())
    }

    /// The completed answer to `text`.
    pub fn answered(&self, session: &str, text: &str) -> TestResult<Value> {
        let response = self.end_of(session, text)?;
        assert_eq!(response.status, 200, "{text}: {}", response.body);
        let answer = response.json()?;
        assert_eq!(
            answer["status"],
            "completed",
            "{text}: {answer}\n{}",
            self.log()
        );
        assert_eq!(
            answer["progress"]["done"], answer["progress"]["total"],
            "{text}"
        );
        assert!(answer["completed_at"].is_string(), "{text}");
        assert!(answer.get("failure").is_none(), "{text}");
        Ok(answer)
    }

    /// A page of the answer `id`.
    pub fn page_of(&self, session: &str, id: &Value, parameters: &str) -> TestResult<Value> {
        let id = id.as_str().unwrap_or_default();
        get(self, &format!("{QUERIES}/{id}?{parameters}"), session)
    }
}

fn text<'a>(value: &'a Value, field: &str) -> &'a str {
    value[field].as_str().unwrap_or("<none>")
}

/// Each piece of software as `name: package@version [ID status, …]; …`.
pub fn software(answer: &Value) -> Vec<String> {
    let list = |value: &Value| value.as_array().cloned().unwrap_or_default();
    let findings = |package: &Value| {
        let all = list(&package["findings"]);
        let lines = all
            .iter()
            .map(|one| format!("{} {}", text(one, "vulnerability_id"), text(one, "status")));
        lines.collect::<Vec<_>>().join(", ")
    };
    let packages = |software: &Value| {
        let all = list(&software["packages"]);
        let lines = all.iter().map(|one| {
            let package = &one["package"];
            format!(
                "{}@{} [{}]",
                text(package, "name"),
                text(package, "version"),
                findings(one)
            )
        });
        lines.collect::<Vec<_>>().join("; ")
    };
    let items = list(&answer["software"]["items"]);
    let line = |one: &Value| format!("{}: {}", text(&one["software"], "name"), packages(one));
    items.iter().map(line).collect()
}

/// Each place as `cluster/namespace/kind/name copies`.
pub fn places(places: &Value) -> Vec<String> {
    let place = |place: &Value| {
        let path = ["cluster", "namespace", "workload_kind", "workload_name"];
        format!(
            "{} {}",
            path.map(|field| text(place, field)).join("/"),
            place["copies"]
        )
    };
    places.as_array().into_iter().flatten().map(place).collect()
}

/// Each finding group as `ID package@version`, in the order of the answer.
pub fn findings(answer: &Value) -> Vec<String> {
    let items = answer["findings"]["items"].as_array().into_iter().flatten();
    items
        .map(|one| {
            let (issue, package) = (&one["issue"], &one["issue"]["package"]);
            let id = text(issue, "vulnerability_id");
            format!(
                "{id} {}@{}",
                text(package, "name"),
                text(package, "version")
            )
        })
        .collect()
}

/// The counts by severity group with only the given ones above 0.
pub fn groups(counted: &[(&str, u32)]) -> Value {
    let mut all = json!({ "exploited": 0, "licence": 0, "critical": 0, "high": 0, "medium": 0, "low": 0,
        "negligible": 0, "unrated": 0 });
    for (group, count) in counted {
        all[*group] = json!(count);
    }
    all
}

pub fn caveats(answer: &Value) -> Vec<String> {
    let all = answer["provenance"]["caveats"]
        .as_array()
        .into_iter()
        .flatten();
    all.filter_map(|one| one.as_str().map(str::to_owned))
        .collect()
}

/// `value` without what each question has of its own: its ID, text and times.
pub fn same_for_all(mut value: Value) -> Value {
    for field in ["id", "query", "created_at", "completed_at"] {
        value[field] = Value::Null;
    }
    // The ages of the feeds are measured from the time of the question.
    value["provenance"]["caveats"] = Value::Null;
    value
}

/// The CVE List record of `id`, whose description is `text`; a new snapshot holds it.
pub async fn cna(sql: &mut sqlx::PgConnection, id: &str, text: &str) -> TestResult {
    let snapshot: i64 = query_scalar(
        "INSERT INTO enrichment.snapshots (source, version, published, retrieved_at, checksum, entries) \
         VALUES ('cve_list', '2026-12-11', now(), now(), 'sha256:' || repeat('a', 64), 1) \
         ON CONFLICT (source, version, checksum) DO UPDATE SET entries = 1 RETURNING id",
    )
    .fetch_one(&mut *sql)
    .await?;
    query(
        "INSERT INTO enrichment.cve_records (cve_id, snapshot_id, state, assigner, description, cvss) \
         VALUES ($1, $2, 'PUBLISHED', 'apache', $3, '[]')",
    )
    .bind(id)
    .bind(snapshot)
    .bind(text)
    .execute(sql)
    .await?;
    Ok(())
}

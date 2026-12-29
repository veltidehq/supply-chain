//! Story 6.8 helpers: what the fake Grype gives for its GitHub records, the wait for a read of them, the
//! health warning about it, and a container with little memory.

use std::path::PathBuf;

use serde_json::{Value, json};
use sqlx::{PgConnection, query_scalar};

use super::{Server, TestResult, findings::get, graph::until, nanos, scan::FakeGrype};

/// The argv of the one call that reads the GitHub records.
pub const GITHUB_READ: &str = "db search --provider github -o json --limit 0";

impl FakeGrype {
    /// The GitHub records of the DB: each an ID, its aliases and one affected package.
    pub fn github(&self, records: &[(&str, &[&str])]) -> TestResult {
        let record = |(id, aliases): &(&str, &[&str])| {
            json!({ "vulnerability": { "id": id, "aliases": aliases, "provider": "github" },
                "packages": [{ "package": { "name": "other", "ecosystem": "npm" } }] })
        };
        let all: Vec<Value> = records.iter().map(record).collect();
        self.github_output(&json!(all).to_string())
    }

    pub fn github_output(&self, output: &str) -> TestResult {
        Ok(std::fs::write(self.folder.join("github.json"), output)?)
    }

    /// How many reads of the GitHub records started.
    pub fn github_reads(&self) -> usize {
        let calls = self.calls();
        calls.iter().filter(|call| *call == GITHUB_READ).count()
    }

    /// The argv of the calls that import a DB and check it.
    pub fn imports(&self) -> Vec<String> {
        let calls = self.calls().into_iter();
        let of_an_import = |call: &String| {
            ["db import", "db status"]
                .iter()
                .any(|one| call.starts_with(one))
        };
        calls.filter(of_an_import).collect()
    }
}

/// Waits until the join is that of the DB `version`.
pub async fn read_of(sql: &mut PgConnection, version: &str) -> TestResult {
    let read =
        format!("SELECT db_version IS NOT DISTINCT FROM '{version}' FROM feeds.github_ids_read");
    until(sql, &read).await
}

/// Waits until the last read failed with a reason that holds `part`; gives the time of the first failure.
pub async fn failure_with(sql: &mut PgConnection, part: &str) -> TestResult<String> {
    let failed =
        format!("SELECT coalesce(failure LIKE '%{part}%', false) FROM feeds.github_ids_read");
    until(&mut *sql, &failed).await?;
    Ok(
        query_scalar("SELECT failed_at::text FROM feeds.github_ids_read")
            .fetch_one(sql)
            .await?,
    )
}

/// The messages of the health warning about the GitHub records.
pub fn warnings(server: &Server, session: &str) -> TestResult<Vec<String>> {
    let report = get(server, "/api/v1/health", session)?;
    let all = report["warnings"].as_array().cloned().unwrap_or_default();
    let ours = all.iter().filter(|one| one["code"] == "github_ids");
    Ok(ours
        .filter_map(|one| one["message"].as_str().map(str::to_owned))
        .collect())
}

/// The cgroup files of a container with a limit of 5 GiB.
pub struct FakeCgroup(PathBuf);

impl FakeCgroup {
    pub fn with_free(mib: u64) -> TestResult<Self> {
        let folder = std::env::temp_dir().join(format!("supply-chain-fake-cgroup-{}", nanos()));
        std::fs::create_dir_all(&folder)?;
        std::fs::write(folder.join("memory.max"), "5368709120\n")?;
        std::fs::write(folder.join("memory.stat"), "file 0\nshmem 0\n")?;
        let cgroup = Self(folder);
        cgroup.free(mib)?;
        Ok(cgroup)
    }

    /// Written beside and renamed over, so the server never reads half of it.
    pub fn free(&self, mib: u64) -> TestResult {
        let next = self.0.join("next");
        std::fs::write(&next, format!("{}\n", (5120 - mib) << 20))?;
        Ok(std::fs::rename(next, self.0.join("memory.current"))?)
    }

    pub fn env(&self) -> (&'static str, Option<String>) {
        let folder = self.0.display().to_string();
        ("SUPPLY_CHAIN_TEST_CGROUP", Some(folder))
    }
}

impl Drop for FakeCgroup {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

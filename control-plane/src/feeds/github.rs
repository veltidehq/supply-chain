//! Which CVE each GitHub record of the Grype DB names (Story 6.8): `grype db search --provider github`, read
//! one time for each DB beside the scans, so that a CVE and its GitHub ID ask the same question.

use std::{
    collections::HashMap,
    fmt,
    fs::File,
    io::{BufReader, Read},
    path::Path,
    time::Duration,
};

use serde::{
    Deserialize, Deserializer,
    de::{Error as _, IgnoredAny, SeqAccess, Visitor},
};
use sqlx::PgConnection;

use super::{Database, Error, Feeds, search::search_env, steady};
use crate::{
    inventory::backoff,
    tools::{self, memory::Cgroup},
};

/// NOTE: `scan::RUN_FOLDER` (`supply-chain-grype-`) covers it in the start's sweep.
const RUN_FOLDER: &str = "supply-chain-grype-github-";
/// How often the loop looks for a new DB.
const TICK: Duration = Duration::from_secs(10);
/// The read takes minutes on a free CPU, and far longer beside the first scans of the DB; a killed one starts again.
const TIMEOUT: Duration = Duration::from_secs(2 * 60 * 60);
/// The Go heap target: about 0.6 GB less memory for 10 % more time.
const GOGC: &str = "25";
const MIB: u64 = 1 << 20;
/// A read starts with this much free memory: more than its peak (1.6 GiB at most) and `STOP_MIB`.
const START_MIB: u64 = 2560;
/// A read stops below this, before the kernel stops the whole container.
const STOP_MIB: u64 = 512;
const WATCH: Duration = Duration::from_millis(250);

#[derive(Deserialize)]
struct Entry {
    vulnerability: Vulnerability,
    #[serde(default)]
    packages: Vec<IgnoredAny>,
}

#[derive(Deserialize)]
struct Vulnerability {
    id: String,
    #[serde(default)]
    aliases: Vec<String>,
}

/// The CVE of each record that names one.
#[derive(Debug, Default, PartialEq)]
struct Named {
    ids: Vec<String>,
    cves: Vec<String>,
}

/// Collects while the document streams, so that no more than one record is in memory.
#[derive(Default)]
struct Records {
    /// The records with affected packages.
    count: usize,
    /// None for an ID that names several CVEs.
    cves: HashMap<String, Option<String>>,
}

impl Records {
    fn add(
        &mut self,
        Entry {
            vulnerability,
            packages,
        }: Entry,
    ) {
        if packages.is_empty() {
            return;
        }
        self.count += 1;
        let Vulnerability { id, aliases } = vulnerability;
        if id.starts_with("CVE-") {
            return;
        }
        for cve in aliases {
            if !cve.starts_with("CVE-") {
                continue;
            }
            let known = self
                .cves
                .entry(id.clone())
                .or_insert_with(|| Some(cve.clone()));
            if known.as_ref() != Some(&cve) {
                *known = None;
            }
        }
    }
}

impl<'de> Visitor<'de> for Records {
    type Value = Self;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a list of vulnerability records")
    }

    fn visit_seq<A: SeqAccess<'de>>(mut self, mut entries: A) -> Result<Self, A::Error> {
        while let Some(entry) = entries.next_element()? {
            self.add(entry);
        }
        Ok(self)
    }
}

/// The IDs in the output of the read. An output without a record is an error, so that it never clears the join.
fn parse(output: impl Read) -> Result<Named, serde_json::Error> {
    let mut document = serde_json::Deserializer::from_reader(BufReader::new(output));
    let records = document.deserialize_seq(Records::default())?;
    document.end()?;
    if records.count == 0 {
        return Err(serde_json::Error::custom("it has no GitHub record"));
    }
    let named = records.cves.into_iter();
    let (ids, cves) = named.filter_map(|(id, cve)| Some((id, cve?))).unzip();
    Ok(Named { ids, cves })
}

/// Fails when the container has less than `needed_mib` of free memory; a host has no limit.
fn enough(cgroup: &Cgroup, needed_mib: u64) -> Result<(), Error> {
    match cgroup.free().map_err(Error::Memory)? {
        Some(free) if free < needed_mib * MIB => Err(Error::LowMemory {
            free_mib: free / MIB,
            needed_mib,
        }),
        _ => Ok(()),
    }
}

/// Ends only with the reason to stop a read that runs.
async fn runs_low(cgroup: &Cgroup) -> Error {
    loop {
        tokio::time::sleep(WATCH).await;
        if let Err(error) = enough(cgroup, STOP_MIB) {
            return error;
        }
    }
}

impl Feeds {
    /// The loop: one read for each new DB; after a failure, again after a growing backoff.
    pub async fn follow_github_ids(self, cgroup: Cgroup) {
        let mut failures = 0;
        loop {
            let wait = match self.read_new_github_ids(&cgroup).await {
                Ok(()) => {
                    failures = 0;
                    TICK
                }
                Err(error) => {
                    failures += 1;
                    let wait = backoff(failures);
                    tracing::warn!(%error, retry_in = ?wait, "reading the GitHub records of the Grype DB failed");
                    if let Err(error) = self.github_ids_failed(&error.to_string()).await {
                        tracing::warn!(%error, "recording the failed read of the GitHub records failed");
                    }
                    wait
                }
            };
            tokio::time::sleep(wait).await;
        }
    }

    async fn read_new_github_ids(&self, cgroup: &Cgroup) -> Result<(), Error> {
        let Some(database) = self.current()? else {
            return Ok(());
        };
        let (read, failed): (Option<String>, bool) =
            sqlx::query_as("SELECT db_version, failed_at IS NOT NULL FROM feeds.github_ids_read")
                .fetch_one(&self.pool)
                .await?;
        if read.as_ref() == Some(&database.version) {
            // A short outage of the database fails a check too, and no other read would end the warning.
            if failed {
                sqlx::query("UPDATE feeds.github_ids_read SET failed_at = NULL, failure = NULL")
                    .execute(&self.pool)
                    .await?;
            }
            return Ok(());
        }
        enough(cgroup, START_MIB)?;
        let folder = tools::RunFolder::create(&std::env::temp_dir(), RUN_FOLDER)?;
        let path = folder.path().join("github.json");
        let elapsed = tokio::select! {
            elapsed = self.search_github(&database, folder.path(), &path) => elapsed?,
            // The dropped run kills Grype.
            error = runs_low(cgroup) => return Err(error),
        };
        let unusable = |reason: String| Error::Search(reason);
        let file = File::open(&path).map_err(|error| unusable(error.to_string()))?;
        let bytes = file.metadata().map(|file| file.len()).unwrap_or_default();
        let named = tokio::task::spawn_blocking(move || parse(file))
            .await
            .map_err(|error| unusable(error.to_string()))?
            .map_err(|error| unusable(error.to_string()))?;
        self.store_github_ids(&database.version, &named).await?;
        tracing::info!(
            run_ms = tools::millis(elapsed),
            bytes,
            joined = named.ids.len(),
            db = database.version,
            "GitHub records of the Grype DB read"
        );
        Ok(())
    }

    /// Writes the records to `path` on the disk (about 240 MB) and gives the time that Grype took.
    async fn search_github(
        &self,
        database: &Database,
        folder: &Path,
        path: &Path,
    ) -> Result<Duration, Error> {
        let args = [
            "db",
            "search",
            "--provider",
            "github",
            "-o",
            "json",
            "--limit",
            "0",
        ];
        let mut env = search_env(database, folder);
        env.push(("GOGC".to_owned(), GOGC.to_owned()));
        let invocation = tools::Invocation {
            program: &self.grype,
            args: args.map(str::to_owned).to_vec(),
            env,
            timeout: TIMEOUT,
            workdir: folder,
        };
        let output = tools::run_into(invocation, path)
            .await
            .map_err(|error| steady(error, folder))?;
        Ok(output.elapsed)
    }

    /// Replaces every row in one transaction, so that a question sees the join of one DB.
    async fn store_github_ids(&self, version: &str, named: &Named) -> Result<(), Error> {
        let mut transaction = self.pool.begin().await?;
        sqlx::query("DELETE FROM feeds.github_ids")
            .execute(&mut *transaction)
            .await?;
        sqlx::query(
            "INSERT INTO feeds.github_ids (id, cve) SELECT * FROM unnest($1::text[], $2::text[])",
        )
        .bind(&named.ids)
        .bind(&named.cves)
        .execute(&mut *transaction)
        .await?;
        sqlx::query(
            "UPDATE feeds.github_ids_read SET db_version = $1, read_at = now(), failed_at = NULL, failure = NULL",
        )
        .bind(version)
        .execute(&mut *transaction)
        .await?;
        transaction.commit().await?;
        Ok(())
    }

    async fn github_ids_failed(&self, reason: &str) -> Result<(), Error> {
        sqlx::query(
            "UPDATE feeds.github_ids_read SET failed_at = coalesce(failed_at, now()), failure = $1",
        )
        .bind(reason.trim())
        .execute(&self.pool)
        .await?;
        Ok(())
    }
}

/// The message of the health warning `github_ids`; None after a success.
pub async fn warning(sql: &mut PgConnection) -> Result<Option<String>, sqlx::Error> {
    let failed: Option<(String, String)> = sqlx::query_as(
        "SELECT to_char(failed_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"'), failure \
         FROM feeds.github_ids_read WHERE failed_at IS NOT NULL",
    )
    .fetch_optional(sql)
    .await?;
    Ok(failed.map(|(since, reason)| {
        format!(
            "Reading the GitHub records of the vulnerability database has failed since {since}: {reason}. \
             Until a read succeeds, a CVE that only its GitHub record describes can have no answer while its \
             GitHub ID has one. The control plane tries again."
        )
    }))
}

#[cfg(test)]
mod tests;

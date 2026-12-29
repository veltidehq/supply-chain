//! Runtime coverage (Story 3.6): the enrolled clusters by connection, the running digests by match,
//! a cluster that is not reporting and the unmatched digests as gaps, and their caveats.

use std::collections::HashMap;

use sqlx::{AssertSqlSafe, PgConnection};
use supply_chain_httpapi::models::{self, GapKind};
use uuid::Uuid;

use super::{Error, optional_time};
use crate::{
    agentgw::{self, Cluster, Connection},
    inventory::{COPY, running_match},
};

const LIVE: &str = "live_inventory";

/// The running inventory in the posture's snapshot.
#[derive(Debug, Default)]
pub struct Facts {
    pub clusters: Vec<Cluster>,
    /// The running containers (copies) of each cluster that has any.
    pub copies: HashMap<Uuid, i64>,
    pub digests: Digests,
}

/// The distinct running digests by match, and the running containers without a digest.
#[derive(Debug, Default, sqlx::FromRow)]
pub struct Digests {
    pub matched: i64,
    pub unmatched: i64,
    pub unresolved: i64,
}

/// The runtime facts; `None` before any agent has reported, so the answer is as before Epic 3.
pub async fn read(sql: &mut PgConnection) -> Result<Option<Facts>, Error> {
    let reported: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM agentgw.heartbeats)")
        .fetch_one(&mut *sql)
        .await?;
    if !reported {
        return Ok(None);
    }
    let clusters = agentgw::clusters(&mut *sql).await?;
    let copies: Vec<(Uuid, i64)> = sqlx::query_as(AssertSqlSafe(format!(
        "SELECT k.cluster_id, count(*) FROM agentgw.containers k \
         JOIN agentgw.clusters cl ON cl.id = k.cluster_id WHERE {COPY} GROUP BY k.cluster_id"
    )))
    .fetch_all(&mut *sql)
    .await?;
    let digests = sqlx::query_as(AssertSqlSafe(format!(
        "SELECT count(*) FILTER (WHERE reconciled = 'matched') AS matched, \
         count(*) FILTER (WHERE reconciled = 'unmatched') AS unmatched, \
         coalesce(sum(copies) FILTER (WHERE reconciled = 'unresolved'), 0)::int8 AS unresolved \
         FROM (SELECT one.copies, {} AS reconciled FROM (SELECT k.digest, count(*) AS copies \
         FROM agentgw.containers k JOIN agentgw.clusters cl ON cl.id = k.cluster_id WHERE {COPY} \
         GROUP BY k.digest) one) running",
        running_match("one.digest")
    )))
    .fetch_one(sql)
    .await?;
    Ok(Some(Facts {
        clusters,
        copies: copies.into_iter().collect(),
        digests,
    }))
}

/// Each enrolled cluster with its connection; pending and revoked clusters have none.
fn enrolled<'a>(
    facts: &'a Facts,
    config: &'a agentgw::Config,
) -> impl Iterator<Item = (&'a Cluster, Connection)> {
    facts
        .clusters
        .iter()
        .filter_map(|cluster| cluster.connection(config).map(|state| (cluster, state)))
}

pub fn coverage(facts: &Facts, config: &agentgw::Config) -> models::RuntimeCoverage {
    let count = |wanted: Connection| {
        let clusters = enrolled(facts, config).filter(|(_, state)| *state == wanted);
        i64::try_from(clusters.count()).unwrap_or(i64::MAX)
    };
    let digests = &facts.digests;
    models::RuntimeCoverage::new(
        count(Connection::Reporting),
        count(Connection::Stale),
        count(Connection::Disconnected),
        digests.matched + digests.unmatched,
        digests.matched,
        digests.unmatched,
        digests.unresolved,
    )
}

/// The live inventory as a source and its freshness, for an answer that says where software runs (Story 6.2).
/// Agents report no version, so the source names the protocol of their reports.
pub fn live_inventory(
    facts: &Facts,
    config: &agentgw::Config,
) -> Result<Option<(models::ProvenanceSource, models::FreshnessFeed)>, Error> {
    let seen: Vec<i64> = enrolled(facts, config)
        .filter_map(|(cluster, _)| cluster.last_seen_us)
        .collect();
    let (Some(oldest), Some(newest)) = (seen.iter().min().copied(), seen.iter().max().copied())
    else {
        return Ok(None);
    };
    let clusters = i64::try_from(seen.len()).unwrap_or(i64::MAX);
    let mut source =
        models::ProvenanceSource::new(LIVE.to_owned(), "agent/v1".to_owned(), clusters);
    source.at = optional_time(Some(newest))?;
    let quiet = enrolled(facts, config).any(|(_, state)| state != Connection::Reporting);
    let mut feed = models::FreshnessFeed::new(LIVE.to_owned(), quiet);
    feed.as_of = optional_time(Some(oldest))?;
    Ok(Some((source, feed)))
}

/// One `not_reporting` gap per stale or disconnected cluster, then the unmatched digests.
pub fn gaps(facts: &Facts, config: &agentgw::Config) -> Result<Vec<models::PostureGap>, Error> {
    let mut gaps = Vec::new();
    for (cluster, _) in enrolled(facts, config).filter(|(_, state)| *state != Connection::Reporting)
    {
        let copies = facts.copies.get(&cluster.id).copied().unwrap_or(0);
        let mut gap = models::PostureGap::new(GapKind::NotReporting, copies);
        gap.cluster = Some(models::GapCluster::new(cluster.id, cluster.name.clone()));
        gap.since = optional_time(cluster.last_seen_us)?;
        gaps.push(gap);
    }
    if facts.digests.unmatched > 0 {
        gaps.push(models::PostureGap::new(
            GapKind::Unmatched,
            facts.digests.unmatched,
        ));
    }
    Ok(gaps)
}

/// "1 running container", "3 running containers": the caveats are plain sentences at any count.
fn running(count: i64, one: &str, many: &str) -> String {
    format!("{count} running {}", if count == 1 { one } else { many })
}

/// The caveat of a runtime gap: a cluster that is not reporting, else the unmatched digests.
pub fn caveat(gap: &models::PostureGap) -> String {
    match (&gap.cluster, gap.since) {
        (Some(cluster), Some(since)) => format!(
            "The cluster {} has not reported since {since}; its {} as of then.",
            cluster.name,
            running(gap.count, "container is", "containers are")
        ),
        (Some(cluster), None) => format!("The cluster {} has not reported yet.", cluster.name),
        (None, _) => format!(
            "{} no image from a connected source.",
            running(gap.count, "image digest matches", "image digests match")
        ),
    }
}

/// The caveat of running containers without a digest; they are no gap row, as they name no software.
pub fn unresolved(coverage: &models::Coverage) -> Option<String> {
    let runtime = coverage
        .runtime
        .as_ref()
        .filter(|runtime| runtime.unresolved > 0)?;
    Some(format!(
        "{} no image digest, so {} no software.",
        running(runtime.unresolved, "container has", "containers have"),
        if runtime.unresolved == 1 {
            "it matches"
        } else {
            "they match"
        }
    ))
}

//! Posture capability: the read-only Home summary — fleet counts, checking, coverage gaps, provenance and issues.

mod api;
pub(crate) mod caveats;
pub(crate) mod freshness;
pub(crate) mod issues;
mod licenses;
mod runtime;
mod sources;
mod store;
pub(crate) mod trend;

pub use issues::Issues;
pub(crate) use issues::{is_issue_id, issue_id};
pub(crate) use store::SCOPE;

use std::time::Duration;

use jiff::Timestamp;
use sqlx::{PgConnection, PgPool};
use supply_chain_httpapi::models::{self, GapKind};

use crate::{agentgw, enrichment, feeds, triage};

use store::{Facts, GapPart};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("posture store: {0}")]
    Sql(#[from] sqlx::Error),
    #[error("the feeds folder: {0}")]
    Feeds(#[from] feeds::Error),
    #[error("a stored time {0} is out of range")]
    Time(i64),
    #[error("an issue rank {0} has no group")]
    Rank(i32),
    #[error("a review status: {0}")]
    Status(String),
    #[error("a finding source: {0}")]
    Source(String),
    #[error("the clusters: {0}")]
    Agents(#[from] agentgw::Error),
    #[error("the decisions: {0}")]
    Triage(#[from] triage::Error),
    #[error("a stored CVSS list: {0}")]
    Cvss(serde_json::Error),
}

/// The gap kinds that come from artifact states, in answer order; `license_failed` and `unreachable` follow them.
const STATE_GAPS: [(&str, GapKind); 4] = [
    ("waiting", GapKind::Waiting),
    ("failed", GapKind::Failed),
    ("unsupported", GapKind::Unsupported),
    ("no_database", GapKind::NoDatabase),
];

#[derive(Clone, Debug)]
pub struct Posture {
    pool: PgPool,
    feeds: feeds::Feeds,
    /// The last check of each enrichment source; its snapshots are read with the facts.
    enrichment: enrichment::Enrichment,
    /// The re-enumeration interval; the package index is stale after 4 of them.
    reenumerate: Duration,
    /// The agent port settings: a cluster's connection follows their thresholds.
    agents: agentgw::Config,
    /// When each feed turns stale.
    thresholds: freshness::Thresholds,
    /// The instance's OSV mode, which Settings → Sources names.
    osv_mode: enrichment::OsvMode,
}

impl Posture {
    pub fn new(
        pool: PgPool,
        feeds: feeds::Feeds,
        enrichment: enrichment::Enrichment,
        reenumerate: Duration,
        agents: agentgw::Config,
        thresholds: freshness::Thresholds,
        osv_mode: enrichment::OsvMode,
    ) -> Self {
        Self {
            pool,
            feeds,
            enrichment,
            reenumerate,
            agents,
            thresholds,
            osv_mode,
        }
    }

    /// The answer of `GET /api/v1/posture`, as of the database's `now()`.
    pub async fn answer(&self) -> Result<models::Posture, Error> {
        let current = self.feeds.current()?;
        let version = current.as_ref().map(|database| database.version.as_str());
        let facts = store::read(&self.pool, version).await?;
        self.of(&facts, version)
    }

    /// How an answer in the snapshot of `sql` is made, and the last finished check in scope.
    pub async fn provenance(
        &self,
        sql: &mut PgConnection,
    ) -> Result<(models::Provenance, Option<Timestamp>), Error> {
        let current = self.feeds.current()?;
        let version = current.as_ref().map(|database| database.version.as_str());
        let facts = store::facts(sql, version).await?;
        let mut posture = self.of(&facts, version)?;
        if let Some(running) = &facts.runtime
            && let Some((source, feed)) = runtime::live_inventory(running, &self.agents)?
        {
            posture.provenance.sources.push(source);
            posture.provenance.freshness.push(feed);
        }
        Ok((posture.provenance, posture.last_checked_at))
    }

    fn of(&self, facts: &Facts, version: Option<&str>) -> Result<models::Posture, Error> {
        answer(
            facts,
            version,
            version.and_then(feeds::built),
            &Settings {
                feeds: &self.feeds,
                enrichment: &self.enrichment,
                reenumerate: self.reenumerate,
                agents: &self.agents,
                thresholds: &self.thresholds,
            },
        )
    }
}

pub(crate) fn time(microseconds: i64) -> Result<Timestamp, Error> {
    Timestamp::from_microsecond(microseconds).map_err(|_| Error::Time(microseconds))
}

pub(crate) fn optional_time(microseconds: Option<i64>) -> Result<Option<Timestamp>, Error> {
    microseconds.map(time).transpose()
}

/// What the answer reads besides the facts: the process state and the settings.
struct Settings<'a> {
    feeds: &'a feeds::Feeds,
    enrichment: &'a enrichment::Enrichment,
    reenumerate: Duration,
    agents: &'a agentgw::Config,
    thresholds: &'a freshness::Thresholds,
}

fn answer(
    facts: &Facts,
    current_db: Option<&str>,
    built: Option<Timestamp>,
    settings: &Settings<'_>,
) -> Result<models::Posture, Error> {
    let Settings {
        feeds,
        enrichment,
        reenumerate,
        agents,
        thresholds,
    } = *settings;
    let air_gapped = feeds.air_gapped();
    let counts = &facts.counts;
    let now = time(counts.now_us)?;
    // NOTE: a connected scan snoozes up to 1 h after the DB download, so with a DB it is waiting.
    let (no_database, waiting) = match current_db {
        Some(_) => (0, counts.waiting + counts.no_database),
        None => (counts.no_database, counts.waiting),
    };
    let mut coverage = models::Coverage::new(
        counts.in_scope,
        counts.sbomd,
        counts.scanned,
        counts.failed,
        counts.unsupported,
        no_database,
        waiting,
    );
    coverage.runtime = (facts.runtime.as_ref()).map(|running| runtime::coverage(running, agents));
    coverage.licenses = facts.licenses.as_ref().map(licenses::Facts::coverage);
    let failure = feeds.failure();
    let db_limit = thresholds.limit("vulnerability_db", air_gapped);
    let mut freshness = vec![
        freshness::vulnerability_db(built, now, db_limit, failure.as_ref()),
        freshness::sbom_index(optional_time(counts.oldest_success_us)?, now, reenumerate),
    ];
    let checks = ENRICHED.map(|feed| (feed, enrichment.check(feed)));
    for (feed, check) in &checks {
        let retrieved = snapshot(facts, *feed)
            .map(|found| time(found.retrieved_us))
            .transpose()?;
        freshness.push(freshness::enrichment(
            feed.name(),
            retrieved,
            check,
            now,
            thresholds.limit(feed.name(), air_gapped),
        ));
    }
    if air_gapped {
        let created = optional_time(counts.newest_bundle_us)?;
        freshness.push(freshness::bundle(
            created,
            now,
            thresholds.bundle,
            failure.as_ref(),
        ));
    }
    let missing = caveats::mark_stale(&mut freshness, now, air_gapped);
    let mut gaps = gaps(facts, current_db.is_some())?;
    // After the state gaps, before the failing connections.
    let state_gaps = gaps
        .iter()
        .take_while(|gap| gap.kind != GapKind::Unreachable)
        .count();
    let missing = caveats::missing_gaps(&missing, &gaps);
    gaps.splice(state_gaps..state_gaps, missing);
    if let Some(running) = &facts.runtime {
        gaps.extend(runtime::gaps(running, agents)?);
    }
    let mut sources = sources(facts, current_db)?;
    if let Some(licenses) = &facts.licenses {
        sources.extend(licenses.sources()?);
    }
    for (feed, _) in &checks {
        if let Some(found) = snapshot(facts, *feed) {
            // Every checked artifact's issues join the current snapshot or records when they are read.
            let mut source = models::ProvenanceSource::new(
                feed.name().to_owned(),
                found.version.clone(),
                counts.scanned,
            );
            source.at = Some(time(found.retrieved_us)?);
            sources.push(source);
        }
    }
    let mut caveats = caveats::caveats(
        &coverage,
        &gaps,
        &freshness,
        &sources,
        feeds.missing_reason(),
    );
    caveats.extend(facts.graph.caveats());
    let provenance = models::Provenance::new(sources, coverage, freshness, caveats);
    // NOTE: a waiting re-evaluation run keeps the band up until it finishes (R2, NFR8).
    let licensing = facts.licenses.as_ref().map(licenses::Facts::waiting);
    let licensing = licensing.filter(|waiting| *waiting > 0);
    let judging = facts.licenses.as_ref().map(|licenses| licenses.judging);
    let judging = judging.filter(|left| *left > 0);
    let licences_wait = licensing.is_some() || judging.is_some();
    let mut checking =
        models::Checking::new(waiting > 0 || facts.reevaluating.is_some() || licences_wait);
    checking.reevaluating = facts.reevaluating;
    checking.licensing = licensing;
    checking.judging = judging;
    checking.estimate_seconds = facts
        .estimate_seconds
        .filter(|seconds| checking.active && *seconds > 0.0)
        .map(|seconds| seconds.round() as i64);
    let trend = facts
        .trend
        .iter()
        .map(|point| Ok(models::TrendPoint::new(time(point.at_us)?, point.open)))
        .collect::<Result<_, Error>>()?;
    let mut posture =
        models::Posture::new(now, counts.connections, checking, gaps, trend, provenance);
    posture.last_checked_at = optional_time(counts.last_checked_us)?;
    Ok(posture)
}

/// The enrichment sources, in freshness and source order.
const ENRICHED: [enrichment::Feed; 4] = [
    enrichment::Feed::Kev,
    enrichment::Feed::Epss,
    enrichment::Feed::CveList,
    enrichment::Feed::Osv,
];

/// The current snapshot of `feed`; None without one.
fn snapshot(facts: &Facts, feed: enrichment::Feed) -> Option<&store::Snapshot> {
    facts
        .snapshots
        .iter()
        .find(|found| found.source == feed.name())
}

/// One gap per state with a count, naming the connection with most of it; one per failing connection.
fn gaps(facts: &Facts, db_present: bool) -> Result<Vec<models::PostureGap>, Error> {
    let mut gaps = Vec::new();
    for (state, kind) in STATE_GAPS {
        let mut parts: Vec<GapPart> = Vec::new();
        for part in facts
            .gaps
            .iter()
            .filter(|part| gap_state(&part.state, db_present) == state)
        {
            match parts
                .iter_mut()
                .find(|merged| merged.connection_id == part.connection_id)
            {
                Some(merged) => merged.count += part.count,
                None => parts.push(part.clone()),
            }
        }
        let Some(mut gap) = gap_of(kind, &parts) else {
            continue;
        };
        if kind == GapKind::Unsupported {
            gap.media_types = Some(facts.media_types.clone());
        }
        gaps.push(gap);
    }
    gaps.extend(facts.licenses.as_ref().and_then(licenses::Facts::gap));
    for failing in &facts.failing {
        let mut gap = models::PostureGap::new(GapKind::Unreachable, failing.count);
        gap.source = Some(models::GapSource::new(
            failing.connection_id,
            failing.url.clone(),
            failing.count,
        ));
        gap.since = optional_time(failing.since_us)?;
        gaps.push(gap);
    }
    Ok(gaps)
}

/// The gap of the software in `parts`, one part for each connection; None without software.
fn gap_of(kind: GapKind, parts: &[GapPart]) -> Option<models::PostureGap> {
    let top = parts.iter().max_by(|left, right| {
        left.count
            .cmp(&right.count)
            .then(right.url.cmp(&left.url))
            .then(right.connection_id.cmp(&left.connection_id))
    })?;
    let mut gap = models::PostureGap::new(kind, parts.iter().map(|part| part.count).sum());
    let source = models::GapSource::new(top.connection_id, top.url.clone(), top.count);
    gap.source = Some(source);
    Some(gap)
}

/// The gap an artifact state joins: with a current DB, a `no_database` scan is only waiting its snooze.
pub(crate) fn gap_state(state: &str, db_present: bool) -> &str {
    match state {
        "no_database" if db_present => "waiting",
        state => state,
    }
}

fn version_source(version: &store::Version) -> Result<models::ProvenanceSource, Error> {
    let mut source =
        models::ProvenanceSource::new(version.name.clone(), version.version.clone(), version.count);
    source.at = optional_time(version.at_us)?;
    Ok(source)
}

/// Each tool and DB version among the checked artifacts; the current DB is marked, and listed when unused.
fn sources(
    facts: &Facts,
    current_db: Option<&str>,
) -> Result<Vec<models::ProvenanceSource>, Error> {
    let mut sources = Vec::new();
    for version in &facts.versions {
        let mut source = version_source(version)?;
        if version.name == "grype_db" {
            source.current = Some(current_db == Some(version.version.as_str()));
        }
        sources.push(source);
    }
    let listed = |version: &str| {
        sources
            .iter()
            .any(|source| source.name == "grype_db" && source.version == version)
    };
    if let Some(version) = current_db.filter(|version| !listed(version)) {
        let mut source =
            models::ProvenanceSource::new("grype_db".to_owned(), version.to_owned(), 0);
        source.at = optional_time(facts.current_db_at_us)?;
        source.current = Some(true);
        sources.push(source);
    }
    Ok(sources)
}

#[cfg(test)]
mod enrichment_tests;
#[cfg(test)]
mod tests;

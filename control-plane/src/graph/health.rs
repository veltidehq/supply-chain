//! What is wrong with the graph now: the health warnings (code `graph`) and the provenance caveats.

use sqlx::{AssertSqlSafe, PgConnection};
use supply_chain_httpapi::models::HealthWarning;

use crate::{enrichment::records::IN_SCOPE, inventory::links};

/// NOTE: the oldest change has the lowest ID, so no index on the time is necessary.
const READ: &str = "WITH oldest AS (SELECT recorded_at FROM graph.changes ORDER BY id LIMIT 1) \
     SELECT s.differences, to_char(s.differed_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') \
     AS differed_at, (SELECT to_char(recorded_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') \
     FROM oldest WHERE recorded_at < now() - interval '15 minutes') AS waiting_since, \
     to_char(s.check_failed_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') AS check_failed_at \
     FROM graph.state s";

/// The state of the graph; the default has nothing to report. Times are UTC text.
#[derive(Debug, Default, sqlx::FromRow)]
pub struct Health {
    differences: i64,
    /// When a check first found a difference since the last rebuild.
    differed_at: Option<String>,
    /// When the oldest waiting change was made; only when it waits for more than 15 minutes.
    waiting_since: Option<String>,
    /// Since when the scheduled check fails.
    check_failed_at: Option<String>,
}

pub async fn read(sql: &mut PgConnection) -> Result<Health, sqlx::Error> {
    sqlx::query_as(READ).fetch_one(sql).await
}

/// The caveat of the software in scope with a change that the graph does not have yet: its own, or one of a
/// workload that runs it. None when no change waits.
/// NOTE: a copy that ended before its change was recorded still counts, for the hour before it.
pub async fn waiting(sql: &mut PgConnection) -> Result<Option<String>, sqlx::Error> {
    let count: i64 = sqlx::query_scalar(AssertSqlSafe(format!(
        "SELECT count(*) FROM (SELECT a.id FROM graph.changes c \
         JOIN inventory.artifacts a ON a.id = c.artifact_id WHERE {IN_SCOPE} UNION \
         SELECT a.id FROM graph.changes c JOIN agentgw.containers k ON k.cluster_id = c.cluster_id \
         AND (c.namespace IS NULL OR (k.namespace, k.workload_kind, k.workload_name) \
         = (c.namespace, c.workload_kind, c.workload_name)) \
         AND (k.ended_at IS NULL OR k.ended_at > c.recorded_at - interval '1 hour') \
         JOIN inventory.artifacts a ON {}) changed",
        links("a", "k.digest")
    )))
    .fetch_one(sql)
    .await?;
    Ok((count > 0).then(|| {
        let software = match count {
            1 => "1 piece of software".to_owned(),
            count => format!("{count} pieces of software"),
        };
        format!("The last changes of {software} are not in the exposure data yet.")
    }))
}

const REBUILD: &str = "Run `supply-chain graph rebuild` in the control-plane Pod.";
const RETRIED: &str = "The control plane tries again; its log has the reason.";

impl Health {
    /// Each problem as a caveat, with what the operator can do.
    fn problems(&self) -> Vec<(String, &'static str)> {
        let differs = self.differed_at.as_ref().map(|at| {
            let places = match self.differences {
                1 => "1 place".to_owned(),
                count => format!("{count} places"),
            };
            format!(
                "The exposure data differs from the inventory in {places} (first found at {at}), so an \
                 exposure answer can be wrong until it is rebuilt."
            )
        });
        let waits = self.waiting_since.as_ref().map(|at| {
            format!(
                "Changes since {at} are not in the exposure data yet, so an exposure answer can be out of date."
            )
        });
        let unchecked = self.check_failed_at.as_ref().map(|at| {
            format!(
                "The check of the exposure data has failed since {at}, so a wrong exposure answer can stay unnoticed."
            )
        });
        [(differs, REBUILD), (waits, RETRIED), (unchecked, RETRIED)]
            .into_iter()
            .filter_map(|(caveat, action)| Some((caveat?, action)))
            .collect()
    }

    /// The sentences of `provenance.caveats`; every answer that depends on the graph gives the same ones.
    pub fn caveats(&self) -> Vec<String> {
        let problems = self.problems().into_iter();
        problems.map(|(caveat, _)| caveat).collect()
    }

    /// The warnings of the storage health.
    pub fn warnings(&self) -> Vec<HealthWarning> {
        let warning = |(caveat, action): (String, &str)| {
            HealthWarning::new("graph".to_owned(), format!("{caveat} {action}"))
        };
        self.problems().into_iter().map(warning).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_problem_has_its_caveat_and_its_own_action() {
        assert!(Health::default().warnings().is_empty());
        let health = Health {
            differences: 3,
            differed_at: Some("T1".to_owned()),
            waiting_since: Some("T2".to_owned()),
            check_failed_at: Some("T3".to_owned()),
        };
        let messages: Vec<String> = (health.warnings().into_iter())
            .map(|warning| warning.message)
            .collect();
        for (message, (caveat, (parts, action))) in
            messages.iter().zip(health.caveats().iter().zip([
                (["in 3 places", "T1"], REBUILD),
                (["Changes since", "T2"], RETRIED),
                (["check", "T3"], RETRIED),
            ]))
        {
            assert_eq!(*message, format!("{caveat} {action}"));
            assert!(parts.iter().all(|part| caveat.contains(part)), "{caveat}");
        }
        assert_eq!(messages.len(), 3);
    }
}

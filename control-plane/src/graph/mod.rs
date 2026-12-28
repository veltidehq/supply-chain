//! Graph capability (Story 6.1): the AGE graph as a projection of inventory, findings and running
//! containers. Triggers put each change in `graph.changes`; the follower applies them, a check compares
//! the graph with the relational tables, and `supply-chain graph rebuild` makes the graph again.

mod apply;
mod compare;
mod health;
mod tables;
mod write;

use std::time::{Duration, Instant};

use sqlx::{PgConnection, PgPool, Postgres, Transaction};

use crate::postgres::interval_setting;

pub use health::{Health, read as read_health, waiting};

/// How often the follower looks for waiting changes and for a check that is due.
const TICK: Duration = Duration::from_secs(2);
/// The longest wait after a failure: at an install the follower starts before the migration Job ends.
const LONGEST_RETRY: Duration = Duration::from_secs(60);
const INTERVAL_SETTING: &str = "SUPPLY_CHAIN_GRAPH_CHECK_INTERVAL";
const DEFAULT_INTERVAL: Duration = Duration::from_secs(24 * 60 * 60);

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("the graph projection: {0}")]
    Sql(#[from] sqlx::Error),
}

/// When a failed kind of work runs again: after 4 s, then twice as long each time.
struct Retry {
    failures: u32,
    after: Instant,
}

impl Retry {
    fn new() -> Self {
        Self {
            failures: 0,
            after: Instant::now(),
        }
    }

    fn due(&self) -> bool {
        Instant::now() >= self.after
    }

    /// Notes how the work named `what` ended; true when it failed.
    fn settle(&mut self, result: Result<(), Error>, what: &str) -> bool {
        let Err(error) = result else {
            self.failures = 0;
            return false;
        };
        self.failures = self.failures.saturating_add(1);
        let wait = (TICK * 2_u32.pow(self.failures.min(5))).min(LONGEST_RETRY);
        self.after = Instant::now() + wait;
        tracing::warn!(%error, retry_in = ?wait, "{what} failed");
        true
    }
}

/// Writes and checks the graph; one transaction of any process at a time.
#[derive(Clone, Debug)]
pub struct Graph {
    pool: PgPool,
}

/// The interval of the check, like `30m` or `24h`; Err for zero, no unit or an unreadable value.
pub fn interval_from_env() -> Result<Duration, String> {
    interval(std::env::var(INTERVAL_SETTING).ok().as_deref())
}

fn interval(setting: Option<&str>) -> Result<Duration, String> {
    interval_setting(
        INTERVAL_SETTING,
        setting,
        DEFAULT_INTERVAL,
        "30m, 6h or 24h",
    )
}

impl Graph {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// The loop: applies the waiting changes and checks the graph every `interval`. Each has its own
    /// retry, so a check that fails does not slow the updates down; the health shows it.
    pub async fn follow(self, interval: Duration) {
        let (mut updates, mut checks) = (Retry::new(), Retry::new());
        loop {
            if updates.due() {
                updates.settle(self.update_waiting().await, "updating the graph");
            }
            if checks.due() && checks.settle(self.check_due(interval).await, "checking the graph") {
                // Best effort: the database may be the reason of the failure.
                let failed = "UPDATE graph.state SET check_failed_at = \
                     coalesce(check_failed_at, clock_timestamp())";
                if let Err(error) = sqlx::query(failed).execute(&self.pool).await {
                    tracing::warn!(%error, "the failed graph check is not recorded");
                }
            }
            tokio::time::sleep(TICK).await;
        }
    }

    /// NOTE: reads without the lock first, so an idle control plane does not take it every 2 s.
    async fn update_waiting(&self) -> Result<(), Error> {
        let waiting: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM graph.changes)")
            .fetch_one(&self.pool)
            .await?;
        if waiting {
            self.update().await?;
        }
        Ok(())
    }

    async fn check_due(&self, interval: Duration) -> Result<(), Error> {
        // The age, not `now()` less the interval: that time is out of range for a very long interval.
        let due: bool = sqlx::query_scalar(
            "SELECT checked_at IS NULL OR extract(epoch FROM now() - checked_at)::float8 >= $1 \
             FROM graph.state",
        )
        .bind(interval.as_secs_f64())
        .fetch_one(&self.pool)
        .await?;
        if due {
            self.check().await?;
        }
        Ok(())
    }

    async fn update(&self) -> Result<(), Error> {
        let started = Instant::now();
        let mut transaction = self.locked().await?;
        let changes = apply::waiting(&mut transaction).await?;
        transaction.commit().await?;
        tracing::debug!(changes, took = ?started.elapsed(), "graph updated");
        Ok(())
    }

    /// Applies the waiting changes, then compares every vertex and edge with the relational tables in
    /// the same snapshot; gives the number of differences. A difference stays stored until a rebuild.
    pub async fn check(&self) -> Result<i64, Error> {
        let started = Instant::now();
        let mut transaction = self.locked().await?;
        apply::waiting(&mut transaction).await?;
        whole_fleet(&mut transaction).await?;
        let found = compare::differences(&mut transaction).await?;
        let differences: i64 = found.iter().map(|(_, count)| count).sum();
        sqlx::query(
            "UPDATE graph.state SET checked_at = clock_timestamp(), check_failed_at = NULL, \
             differences = CASE WHEN $1 > 0 THEN $1 ELSE differences END, \
             differed_at = CASE WHEN $1 > 0 THEN coalesce(differed_at, clock_timestamp()) \
             ELSE differed_at END",
        )
        .bind(differences)
        .execute(&mut *transaction)
        .await?;
        transaction.commit().await?;
        let took = started.elapsed();
        if differences > 0 {
            tracing::warn!(differences, labels = ?found, ?took, "the graph differs from the relational tables");
        } else {
            tracing::info!(?took, "the graph equals the relational tables");
        }
        Ok(differences)
    }

    /// Builds the graph again from the relational tables; readers see the old graph until the commit.
    pub async fn rebuild(&self) -> Result<(), Error> {
        let started = Instant::now();
        let mut transaction = self.locked().await?;
        whole_fleet(&mut transaction).await?;
        sqlx::query("DELETE FROM graph.changes")
            .execute(&mut *transaction)
            .await?;
        write::empty(&mut transaction).await?;
        write::insert(&mut transaction, write::Part::default()).await?;
        sqlx::query(
            "UPDATE graph.state SET rebuilt_at = clock_timestamp(), differences = 0, differed_at = NULL",
        )
        .execute(&mut *transaction)
        .await?;
        transaction.commit().await?;
        tracing::info!(took = ?started.elapsed(), "graph rebuilt");
        Ok(())
    }

    /// A transaction that is the only writer of the graph. The lock comes before the first read and
    /// takes no snapshot, so the snapshot of the transaction starts after the wait. A wait of 5 minutes
    /// is an error, so that the log names it.
    async fn locked(&self) -> Result<Transaction<'static, Postgres>, Error> {
        let mut transaction = self
            .pool
            .begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ")
            .await?;
        // AGE's types, casts and functions need ag_catalog on the search_path.
        sqlx::raw_sql(
            "SET LOCAL lock_timeout = '5min'; LOCK TABLE graph.state IN EXCLUSIVE MODE; \
             SET LOCAL lock_timeout = 0; SET LOCAL search_path = ag_catalog, public",
        )
        .execute(&mut *transaction)
        .await?;
        Ok(transaction)
    }
}

/// NOTE: new rows in a label table have no statistics and the application login cannot ANALYZE them, so
/// the planner can choose a nested loop, or a sort of every edge, where a hash join is 5 times faster.
async fn whole_fleet(sql: &mut PgConnection) -> Result<(), Error> {
    sqlx::raw_sql("SET LOCAL enable_nestloop = off; SET LOCAL enable_mergejoin = off")
        .execute(sql)
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_check_runs_each_day_and_takes_only_a_positive_time_with_a_unit() {
        assert_eq!(interval(None), Ok(DEFAULT_INTERVAL));
        assert_eq!(interval(Some("6h")), Ok(Duration::from_secs(6 * 3600)));
        for refused in ["0", "0h", "24", "daily", ""] {
            let error = interval(Some(refused)).unwrap_err();
            assert!(error.contains(INTERVAL_SETTING), "{refused:?}: {error}");
        }
    }
}

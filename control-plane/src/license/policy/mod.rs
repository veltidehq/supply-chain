//! The fleet's licence policy (Story 7.3): its versions, the check of a change, and the change itself, which the
//! ledger records and which queues the judgement of all stored licences in the same transaction.

mod history;
pub mod normal;

pub use history::versions;

use std::collections::BTreeMap;

use riverqueue::{Client, database::begin_postgres};
use serde_json::json;
use sqlx::{PgConnection, PgPool};
use supply_chain_httpapi::models::{self, LicenseTreatment};

use super::{Error, apply};
use crate::evidence::{self, Person};

/// The current version in SQL; 0 until one is saved.
pub const CURRENT: &str = "(SELECT coalesce(max(version), 0) FROM license.policies)";
/// The most entries that one refusal explains.
const MOST_REASONS: usize = 5;
/// The `maxLength` of an entry in the contract, whose generated checks do not read the items of a list.
const LONGEST_ENTRY: usize = 200;
const COLUMNS: &str = "version, allow, deny, unlisted, \"unknown\", \
     floor(extract(epoch FROM changed_at) * 1000000)::bigint AS changed_us, changed_by";

/// What a policy says; the entries are in their normal form, sorted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rules {
    pub allow: Vec<String>,
    pub deny: Vec<String>,
    pub unlisted: LicenseTreatment,
    pub unknown: LicenseTreatment,
}

impl Default for Rules {
    /// Unopinionated: no violation until an admin saves a policy.
    fn default() -> Self {
        Self {
            allow: Vec::new(),
            deny: Vec::new(),
            unlisted: LicenseTreatment::Ignore,
            unknown: LicenseTreatment::Warning,
        }
    }
}

/// One version; 0 is the default, which nobody saved.
#[derive(Clone, Debug, Default)]
pub struct Policy {
    pub version: i64,
    pub rules: Rules,
    saved: Option<(jiff::Timestamp, String)>,
}

#[derive(sqlx::FromRow)]
struct Row {
    version: i64,
    allow: Vec<String>,
    deny: Vec<String>,
    unlisted: String,
    unknown: String,
    changed_us: i64,
    changed_by: String,
}

impl TryFrom<Row> for Policy {
    type Error = sqlx::Error;

    fn try_from(row: Row) -> Result<Self, sqlx::Error> {
        let treatment = |stored: &str| {
            stored
                .parse::<LicenseTreatment>()
                .map_err(|error| sqlx::Error::Decode(error.into()))
        };
        let changed = jiff::Timestamp::from_microsecond(row.changed_us)
            .map_err(|error| sqlx::Error::Decode(error.into()))?;
        Ok(Self {
            version: row.version,
            rules: Rules {
                unlisted: treatment(&row.unlisted)?,
                unknown: treatment(&row.unknown)?,
                allow: row.allow,
                deny: row.deny,
            },
            saved: Some((changed, row.changed_by)),
        })
    }
}

impl Policy {
    pub fn shown(self) -> models::LicensePolicy {
        let Rules {
            allow,
            deny,
            unlisted,
            unknown,
        } = self.rules;
        let mut shown = models::LicensePolicy::new(self.version, allow, deny, unlisted, unknown);
        (shown.changed_at, shown.changed_by) = self.saved.unzip();
        shown
    }
}

/// The newest version, else the default.
pub async fn current(connection: &mut PgConnection) -> Result<Policy, Error> {
    let row: Option<Row> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {COLUMNS} FROM license.policies ORDER BY version DESC LIMIT 1"
    )))
    .fetch_optional(connection)
    .await?;
    Ok(row.map(Policy::try_from).transpose()?.unwrap_or_default())
}

/// The lists of a change in their normal form, or why some of their entries cannot be saved.
pub fn checked(input: &models::LicensePolicyInput) -> Result<Rules, String> {
    let mut reasons = Vec::new();
    // By normal form, the first way in which each entry was written.
    let mut list = |name: &str, entries: &[String]| {
        let mut normal = BTreeMap::new();
        for written in entries {
            if written.chars().count() > LONGEST_ENTRY {
                reasons.push(format!(
                    "an entry in the {name} list is longer than {LONGEST_ENTRY} characters"
                ));
                continue;
            }
            match normal::entry(written) {
                Ok(entry) => {
                    normal.entry(entry).or_insert_with(|| written.clone());
                }
                Err(reason) => {
                    reasons.push(format!("“{written}” in the {name} list: {reason}"));
                }
            }
        }
        normal
    };
    let allow = list("allow", &input.allow);
    let deny = list("deny", &input.deny);
    for (entry, allowed) in &allow {
        if let Some(denied) = deny.get(entry) {
            reasons.push(if allowed == denied {
                format!("“{allowed}” is on both lists")
            } else {
                format!("“{allowed}” and “{denied}” are the same licence, on both lists")
            });
        }
    }
    if reasons.is_empty() {
        return Ok(Rules {
            allow: allow.into_keys().collect(),
            deny: deny.into_keys().collect(),
            unlisted: input.unlisted,
            unknown: input.unknown,
        });
    }
    let more = reasons.len().saturating_sub(MOST_REASONS);
    reasons.truncate(MOST_REASONS);
    if more > 0 {
        reasons.push(format!("and {more} more"));
    }
    Err(reasons.join("; "))
}

/// Saves `rules` in place of the version `replaces`; None when that is not the current one. The same rules write
/// nothing.
pub async fn change(
    pool: &PgPool,
    queue: &Client,
    replaces: i64,
    rules: &Rules,
    person: &Person,
) -> Result<Option<models::LicensePolicy>, Error> {
    let mut transaction = begin_postgres(pool).await?;
    // NOTE: the ledger chain lock first, as a new reading takes it: two saves do not both replace one version, and
    // a reading is judged by this version or is there for the job.
    evidence::hold_chain(&mut transaction).await?;
    let now = current(&mut transaction).await?;
    if replaces != now.version {
        return Ok(None);
    }
    if *rules == now.rules {
        return Ok(Some(now.shown()));
    }
    let version = now.version + 1;
    sqlx::query(
        "INSERT INTO license.policies (version, allow, deny, unlisted, \"unknown\", changed_at, changed_by) \
         VALUES ($1, $2, $3, $4, $5, now(), $6)",
    )
    .bind(version)
    .bind(&rules.allow)
    .bind(&rules.deny)
    .bind(rules.unlisted.to_string())
    .bind(rules.unknown.to_string())
    .bind(&person.name)
    .execute(&mut *transaction)
    .await?;
    let fact = evidence::Fact {
        entry_type: "license.policy.changed",
        subject: "license-policy".to_owned(),
        payload: json!({
            "version": version,
            "allow": rules.allow,
            "deny": rules.deny,
            "unlisted": rules.unlisted,
            "unknown": rules.unknown,
            "changes": history::changes(&now.rules, rules),
            "user_name": person.name,
        }),
        payload_digest: None,
        tool_versions: json!({}),
        actor: &person.actor,
    };
    evidence::append(&mut transaction, &fact).await?;
    apply::enqueue(&mut transaction, queue, version).await?;
    let saved = current(&mut transaction).await?;
    transaction.commit().await?;
    tracing::info!(version, "licence policy changed");
    Ok(Some(saved.shown()))
}

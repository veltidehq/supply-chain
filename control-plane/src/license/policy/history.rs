//! The saved versions of the licence policy (Story 7.3), a page at a time, each with what it changed in the one before.

use std::collections::BTreeSet;

use sqlx::PgPool;
use supply_chain_httpapi::models;

use super::{COLUMNS, Policy, Row, Rules};
use crate::{httpapi::cursor, license::Error};

/// What `after` changes in `before`.
pub fn changes(before: &Rules, after: &Rules) -> models::LicensePolicyChanges {
    let only = |one: &[String], other: &[String]| {
        let other: BTreeSet<&String> = other.iter().collect();
        one.iter()
            .filter(|entry| !other.contains(entry))
            .cloned()
            .collect()
    };
    let mut changes = models::LicensePolicyChanges::new(
        only(&after.allow, &before.allow),
        only(&before.allow, &after.allow),
        only(&after.deny, &before.deny),
        only(&before.deny, &after.deny),
    );
    changes.unlisted_before = (before.unlisted != after.unlisted).then_some(before.unlisted);
    changes.unknown_before = (before.unknown != after.unknown).then_some(before.unknown);
    changes
}

/// One page of the saved versions, the newest first; None for a cursor that this list did not give.
pub async fn versions(
    pool: &PgPool,
    cursor: Option<&str>,
    limit: u32,
) -> Result<Option<models::LicensePolicyVersionList>, Error> {
    let after = match cursor.map(cursor::decode::<i64>) {
        Some(None) => return Ok(None),
        after => after.flatten(),
    };
    let mut transaction = pool
        .begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
        .await?;
    let total = sqlx::query_scalar("SELECT count(*) FROM license.policies")
        .fetch_one(&mut *transaction)
        .await?;
    // One more than the page: the last one shows what it changed in the version before it.
    let rows: Vec<Row> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {COLUMNS} FROM license.policies WHERE $1::bigint IS NULL OR version < $1 \
         ORDER BY version DESC LIMIT $2"
    )))
    .bind(after)
    .bind(i64::from(limit) + 1)
    .fetch_all(&mut *transaction)
    .await?;
    transaction.commit().await?;
    let mut policies = rows
        .into_iter()
        .map(Policy::try_from)
        .collect::<Result<Vec<_>, _>>()?
        .into_iter()
        .peekable();
    let (mut items, mut page) = (Vec::new(), models::Page::new(total));
    while let Some(policy) = policies.next() {
        let default = Rules::default();
        let before = policies.peek().map_or(&default, |before| &before.rules);
        let changes = changes(before, &policy.rules);
        let Some((changed_at, changed_by)) = policy.saved else {
            continue;
        };
        items.push(models::LicensePolicyVersion::new(
            policy.version,
            policy.rules.allow,
            policy.rules.deny,
            policy.rules.unlisted,
            policy.rules.unknown,
            changed_at,
            changed_by,
            changes,
        ));
        if items.len() == limit as usize {
            page.next_cursor = (policies.peek().is_some())
                .then(|| cursor::encode(&policy.version))
                .flatten();
            break;
        }
    }
    Ok(Some(models::LicensePolicyVersionList::new(items, page)))
}

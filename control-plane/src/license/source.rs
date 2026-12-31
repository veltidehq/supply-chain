//! The fleet-wide source of the licences (Story 7.2): its versions, and each change, which the ledger records and
//! which queues the missing readings in the same transaction.

use riverqueue::{Client, database::begin_postgres};
use serde_json::json;
use sqlx::{PgConnection, PgPool};
use supply_chain_httpapi::models::{LicenseSource, LicenseSourceSetting};

use super::{Error, store::enqueue_changed};
use crate::evidence::{self, Person};

type Row = (i64, String, Option<i64>, Option<String>);

/// The newest version; version 0, the stored SBOM, when none is saved.
pub async fn current(connection: &mut PgConnection) -> Result<LicenseSourceSetting, Error> {
    let row: Option<Row> = sqlx::query_as(
        "SELECT version, source, floor(extract(epoch FROM changed_at) * 1000000)::bigint, changed_by \
         FROM license.source_settings ORDER BY version DESC LIMIT 1",
    )
    .fetch_optional(connection)
    .await?;
    let Some((version, source, changed_us, changed_by)) = row else {
        return Ok(LicenseSourceSetting::new(0, LicenseSource::Sbom));
    };
    let source = source.parse().map_err(|_| Error::UnknownSource(source))?;
    let mut setting = LicenseSourceSetting::new(version, source);
    setting.changed_at = changed_us.and_then(|at| jiff::Timestamp::from_microsecond(at).ok());
    setting.changed_by = changed_by;
    Ok(setting)
}

/// Saves `source` in place of the version `replaces`; None when that is not the current one. The same source
/// writes nothing.
pub async fn change(
    pool: &PgPool,
    queue: &Client,
    replaces: i64,
    source: LicenseSource,
    person: &Person,
) -> Result<Option<LicenseSourceSetting>, Error> {
    let mut transaction = begin_postgres(pool).await?;
    // NOTE: the ledger chain lock first, so two saves at the same time do not both replace one version.
    evidence::hold_chain(&mut transaction).await?;
    let now = current(&mut transaction).await?;
    if replaces != now.version {
        return Ok(None);
    }
    if source == now.source {
        return Ok(Some(now));
    }
    let version = now.version + 1;
    sqlx::query(
        "INSERT INTO license.source_settings (version, source, changed_at, changed_by) \
         VALUES ($1, $2, now(), $3)",
    )
    .bind(version)
    .bind(source.to_string())
    .bind(&person.name)
    .execute(&mut *transaction)
    .await?;
    let fact = evidence::Fact {
        entry_type: "license.source.changed",
        subject: "license-source".to_owned(),
        payload: json!({
            "version": version,
            "source": source.to_string(),
            "user_name": person.name,
        }),
        payload_digest: None,
        tool_versions: json!({}),
        actor: &person.actor,
    };
    evidence::append(&mut transaction, &fact).await?;
    let queued = enqueue_changed(&mut transaction, queue, None).await?;
    let saved = current(&mut transaction).await?;
    transaction.commit().await?;
    tracing::info!(version, %source, queued, "licence source changed");
    Ok(Some(saved))
}

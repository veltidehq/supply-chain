//! The rows of one upload in one transaction: the built-in connection, the software, its ledger entry, the software
//! that it replaces, its SBOM and Grant's reading of its files.

use riverqueue::database::begin_postgres;
use serde_json::json;
use supply_chain_httpapi::models;
use uuid::Uuid;

use super::Upload;
use crate::{
    evidence::{self, Person},
    inventory::{
        Error, Inventory,
        enumerate::removal,
        sbom::{store as sbom_store, syft::Generated},
    },
    license::{self, Reading},
};

/// The one connection of the kind `uploads`: software without a connection is out of scope.
const CONNECTION: Uuid = Uuid::from_u128(0x0197_0000_0000_7000_8000_0000_7570_6c64);

pub async fn add(
    inventory: &Inventory,
    queue: &riverqueue::Client,
    upload: &Upload,
    sbom: Generated,
    licenses: Reading,
    person: &Person,
) -> Result<models::FilesystemUpload, Error> {
    let key = inventory.blob.put_content(sbom.bytes).await?;
    let output_key = inventory.blob.put_content(licenses.output).await?;
    let mut transaction = begin_postgres(inventory.store.pool()).await?;
    // NOTE: the ledger chain lock first, as an enumeration takes it, so two replicas cannot both be the newest.
    evidence::hold_chain(&mut transaction).await?;
    // Made by the first upload and never by a migration: Home shows its start page while no connection exists.
    sqlx::query(
        "INSERT INTO inventory.connections (id, kind, url, auth_type, discovery_mode, created_by, status) \
         VALUES ($1, 'uploads', 'uploads', 'anonymous', 'repository_list', $2, 'ok') ON CONFLICT DO NOTHING",
    )
    .bind(CONNECTION)
    .bind(&person.actor)
    .execute(&mut *transaction)
    .await?;
    // The same bytes under a name are the same software, as a digest is: another version moves to it.
    let id: Uuid = sqlx::query_scalar(
        "INSERT INTO inventory.artifacts (id, connection_id, artifact_type, version, repository, digest, \
         discovered_at) VALUES ($1, $2, 'filesystem', $3, $4, $5, now()) \
         ON CONFLICT (connection_id, repository, digest) DO UPDATE \
         SET version = EXCLUDED.version, removed_at = NULL RETURNING id",
    )
    .bind(Uuid::now_v7())
    .bind(CONNECTION)
    .bind(&upload.version)
    .bind(&upload.name)
    .bind(&upload.digest)
    .fetch_one(&mut *transaction)
    .await?;
    let fact = evidence::Fact {
        entry_type: "filesystem.uploaded",
        subject: format!("artifact:{id}"),
        payload: json!({
            "id": id,
            "name": upload.name,
            "version": upload.version,
            "digest": upload.digest,
            "size": upload.size,
            "user_name": person.name,
        }),
        // The archive is not kept, so no stored content has this digest.
        payload_digest: None,
        tool_versions: json!({}),
        actor: &person.actor,
    };
    evidence::append(&mut transaction, &fact).await?;
    removal::replaced(&mut transaction, CONNECTION, id, &person.actor).await?;
    let done = sbom_store::Done {
        key: &key,
        syft_version: &sbom.syft_version,
        packages: &sbom.packages,
        keys: &sbom.keys,
        caveats: &[],
        built_at: sbom.built_at,
        direct_count: sbom.direct_count,
    };
    sbom_store::write(&mut transaction, queue, id, &upload.digest, &done).await?;
    let sbom_digest = key.replacen("sha256/", "sha256:", 1);
    let evaluation = license::Done {
        artifact_id: id,
        source: models::LicenseResultSource::Filesystem,
        sbom_digest: &sbom_digest,
        grant_version: &licenses.grant_version,
        output_key: &output_key,
        rows: &licenses.rows,
    };
    license::write(&mut transaction, &evaluation)
        .await
        .map_err(Box::new)?;
    transaction.commit().await?;
    let count = i64::try_from(sbom.packages.len()).unwrap_or(i64::MAX);
    let mut stored =
        models::FilesystemUpload::new(id, upload.name.clone(), upload.digest.clone(), count);
    stored.version.clone_from(&upload.version);
    Ok(stored)
}

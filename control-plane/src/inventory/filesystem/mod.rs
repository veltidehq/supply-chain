//! Uploaded filesystem archives (Story 7.2): one at a time, unpacked in a run folder, read by Syft and Grant, and
//! stored as software of the type `filesystem` in one step; the archive itself is not kept.

mod api;
mod store;

pub use api::take_over;

use std::{path::PathBuf, sync::Arc, time::Duration};

use supply_chain_httpapi::models;
use tokio::sync::{Mutex, OwnedMutexGuard};

use super::{
    Error, Inventory,
    packages::{
        archive::{Format, Limits},
        unpack,
    },
    sbom::{
        self,
        syft::{Generated, package_call, parse, redact},
    },
};
use crate::{
    evidence::Person,
    health::parse_quantity,
    license,
    tools::{self, RunFolder},
};

/// The name prefix of the run folders, so a start can remove those a killed process left.
pub const RUN_FOLDER: &str = "supply-chain-filesystem-";
const LIMIT_SETTING: &str = "SUPPLY_CHAIN_FILESYSTEM_UPLOAD_LIMIT";
const DEFAULT_LIMIT: u64 = 2 << 30;
/// An archive may unpack to this many times the upload limit.
const UNPACKED_FACTOR: u64 = 4;
const MOST_ENTRIES: usize = 1_000_000;
/// Syft's catalogers of installed packages that its folder defaults leave out, beside the one of `package_call`.
const INSTALLED: &str = "+php-composer-installed-cataloger,+ruby-installed-gemspec-cataloger,+conan-info-cataloger,+bitnami-cataloger";
/// In the run folder: the uploaded archive, and the folder that Syft and Grant read.
const ARCHIVE: &str = "archive";
const SOURCE: &str = "source";

/// The largest archive an upload takes, like `2Gi`; empty: 2 GiB. Err for zero or an unreadable value.
pub fn limit_from_env() -> Result<u64, String> {
    limit(std::env::var(LIMIT_SETTING).ok().as_deref())
}

fn limit(setting: Option<&str>) -> Result<u64, String> {
    let Some(value) = setting.map(str::trim).filter(|value| !value.is_empty()) else {
        return Ok(DEFAULT_LIMIT);
    };
    parse_quantity(value)
        .and_then(|bytes| u64::try_from(bytes).ok())
        .ok_or_else(|| format!("{LIMIT_SETTING} {value:?} is not a positive size like 2Gi"))
}

/// A name, or a version, of an upload: up to `most` letters, digits and `. _ / @ + -`, the first a letter or digit,
/// with no empty, `.` or `..` part between slashes, since a purl drops those.
fn plain(text: &str, most: usize) -> bool {
    let allowed = |byte: u8| {
        byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'/' | b'@' | b'+' | b'-')
    };
    text.len() <= most
        && text
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
        && text.bytes().all(allowed)
        && !text.split('/').any(|part| matches!(part, "" | "." | ".."))
}

/// What a person uploaded, once its bytes are in the run folder.
pub struct Upload {
    pub name: String,
    pub version: Option<String>,
    /// `sha256:<hex>` of the archive.
    pub digest: String,
    pub size: u64,
}

/// Why an upload stored nothing.
#[derive(Debug)]
pub enum Refusal {
    /// The archive: another format, a path or link that leaves it, or too much data.
    Archive(String),
    /// Syft or Grant could not read what was in it.
    Unread(String),
    Failed(Error),
}

impl From<Error> for Refusal {
    fn from(error: Error) -> Self {
        match error {
            Error::Archive(reason) => Self::Archive(reason),
            Error::Tool(_) | Error::Json(_) => Self::Unread(sbom::reason(&error)),
            other => Self::Failed(other),
        }
    }
}

impl From<license::Error> for Refusal {
    fn from(error: license::Error) -> Self {
        Self::Unread(license::reason(&error))
    }
}

/// The one running upload: its lock and its run folder, both released on drop.
pub struct Running {
    _lock: OwnedMutexGuard<()>,
    pub folder: RunFolder,
}

#[derive(Clone, Debug)]
pub struct Uploads {
    inventory: Inventory,
    queue: riverqueue::Client,
    syft: PathBuf,
    syft_timeout: Duration,
    grant: PathBuf,
    pub limit: u64,
    running: Arc<Mutex<()>>,
}

impl Uploads {
    pub fn new(
        inventory: Inventory,
        queue: riverqueue::Client,
        (syft, syft_timeout): (PathBuf, Duration),
        grant: PathBuf,
        limit: u64,
    ) -> Self {
        Self {
            inventory,
            queue,
            syft,
            syft_timeout,
            grant,
            limit,
            running: Arc::default(),
        }
    }

    /// Takes the one upload slot and its run folder; None while another upload runs.
    /// ponytail: the upload runs inside the request; a job with status polling is the upgrade path.
    pub fn begin(&self) -> Result<Option<Running>, tools::Error> {
        let Ok(lock) = Arc::clone(&self.running).try_lock_owned() else {
            return Ok(None);
        };
        let folder = RunFolder::create(&std::env::temp_dir(), RUN_FOLDER)?;
        Ok(Some(Running {
            _lock: lock,
            folder,
        }))
    }

    /// Unpacks and reads the archive of `running`, then stores the software; a refusal stores nothing.
    pub async fn evaluate(
        &self,
        running: &Running,
        upload: &Upload,
        person: &Person,
    ) -> Result<models::FilesystemUpload, Refusal> {
        let folder = running.folder.path();
        let archive = folder.join(ARCHIVE);
        let format = Format::detect(&archive)
            .map_err(|error| Refusal::Failed(Error::Tool(tools::Error::Io(error))))?
            .ok_or_else(|| {
                Refusal::Archive("it is not a .tar, .tar.gz or .zip archive".to_owned())
            })?;
        let limits = Limits {
            download: self.limit,
            unpacked: self.limit.saturating_mul(UNPACKED_FACTOR),
            entries: MOST_ENTRIES,
        };
        unpack(&archive, format, &folder.join(SOURCE), limits).await?;
        let sbom = self.packages(folder, upload).await?;
        let licenses = license::read_folder(&self.grant, folder, SOURCE, &sbom.bytes).await?;
        let stored =
            store::add(&self.inventory, &self.queue, upload, sbom, licenses, person).await?;
        tracing::info!(artifact_id = %stored.artifact_id, name = upload.name, size = upload.size, packages = stored.package_count, "filesystem archive read");
        Ok(stored)
    }

    async fn packages(
        &self,
        folder: &std::path::Path,
        upload: &Upload,
    ) -> Result<Generated, Error> {
        let version = upload.version.as_deref().unwrap_or_default();
        let (mut args, env) = package_call(&format!("dir:{SOURCE}"), &upload.name, version, folder);
        args.extend(["--select-catalogers", INSTALLED].map(str::to_owned));
        let output = tools::run(tools::Invocation {
            program: &self.syft,
            args,
            env,
            timeout: self.syft_timeout,
            workdir: folder,
        })
        .await
        .map_err(|error| Error::Tool(redact(error, &[], folder)))?;
        parse(output.stdout)
    }
}

#[cfg(test)]
mod tests;

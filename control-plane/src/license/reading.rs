//! One reading by Grant: its run in a run folder, and what a direct reading (an image, an unpacked folder) says
//! beside the stored SBOM.

use std::{path::Path, time::Duration};

use super::{
    Error,
    declared::{Row, direct_rows},
    grant::{CONFIG, CONFIG_FILE, grant_call, parse, redact},
};
use crate::tools;

/// Grant on an image, which it downloads, or on an unpacked folder.
pub const TIMEOUT: Duration = Duration::from_secs(20 * 60);

/// What Grant read, before it is stored.
pub struct Reading {
    pub grant_version: String,
    pub rows: Vec<Row>,
    /// Grant's whole output.
    pub output: Vec<u8>,
}

/// Grant's one run on `target`, with `extra` beside its fixed environment.
pub async fn run(
    grant: &Path,
    target: &str,
    extra: Vec<(String, String)>,
    secrets: &[String],
    folder: &Path,
    timeout: Duration,
) -> Result<tools::Output, Error> {
    std::fs::write(folder.join(CONFIG_FILE), CONFIG).map_err(Error::RunFolder)?;
    let (args, mut env) = grant_call(target, folder);
    env.extend(extra);
    tools::run(tools::Invocation {
        program: grant,
        args,
        env,
        timeout,
        workdir: folder,
    })
    .await
    .map_err(|error| Error::Tool(redact(error, secrets, folder)))
}

/// `ran` as a direct reading of `what`, joined with its stored SBOM. Grant gives no reason when it cannot read one.
pub fn direct(
    ran: Result<tools::Output, Error>,
    what: &'static str,
    sbom: &[u8],
) -> Result<Reading, Error> {
    let output = ran.map_err(|error| match error {
        Error::Tool(tools::Error::Exit { stderr, .. }) if stderr.is_empty() => Error::Silent(what),
        other => other,
    })?;
    let evaluated = parse(&output.stdout).map_err(|error| match error {
        Error::Unread => Error::Silent(what),
        other => other,
    })?;
    Ok(Reading {
        rows: direct_rows(sbom, &evaluated.findings)?,
        grant_version: evaluated.grant_version,
        output: output.stdout,
    })
}

/// Grant on the unpacked folder `name` inside the run folder (an uploaded filesystem).
pub async fn read_folder(
    grant: &Path,
    folder: &Path,
    name: &str,
    sbom: &[u8],
) -> Result<Reading, Error> {
    let target = format!("dir:{name}");
    let ran = run(grant, &target, Vec::new(), &[], folder, TIMEOUT).await;
    direct(ran, "the unpacked archive", sbom)
}

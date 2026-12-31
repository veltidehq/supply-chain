//! Why Grant could not read the licences of a piece of software, in plain words.

use super::Error;
use crate::{
    inventory::{self, FailureCode},
    tools,
};

/// What the artifact shows as the reason of its coverage gap, in plain words.
pub(crate) fn reason(error: &Error) -> String {
    match error {
        Error::Connection(inventory::Error::Registry(failure))
            if failure.code == FailureCode::CredentialsUnreadable =>
        {
            failure.message.clone()
        }
        Error::Connection(inventory::Error::Registry(failure)) => {
            format!("the registry refused or failed: {}", failure.message)
        }
        Error::Tool(tools::Error::TimedOut(limit)) => format!(
            "Grant timed out after {} min and was killed",
            limit.as_secs() / 60
        ),
        Error::Tool(tools::Error::Exit { code, stderr }) => {
            let ended = match code {
                Some(code) => format!("Grant exited with status {code}"),
                None => "Grant was stopped by a signal".to_owned(),
            };
            if stderr.is_empty() {
                ended
            } else {
                format!("{ended}: {stderr}")
            }
        }
        Error::Tool(other) => format!("Grant could not run: {other}"),
        Error::Json(error) => format!("Grant's output is not a JSON licence result: {error}"),
        Error::Sbom(error) => format!("the stored SBOM is not a syft-json SBOM: {error}"),
        Error::Unread
        | Error::LeftOut { .. }
        | Error::Silent(_)
        | Error::HttpsOnly(_)
        | Error::Token
        | Error::NoConnection => error.to_string(),
        Error::Blob(error) => {
            format!("the object store did not give the SBOM or keep the result: {error}")
        }
        Error::RunFolder(error) => {
            format!("Supply Chain could not write Grant's run folder: {error}")
        }
        Error::Late(limit) => format!(
            "the licence evaluation did not finish within {} min and was stopped",
            limit.as_secs() / 60
        ),
        _ => "Supply Chain could not read or record these licences in its database; it tries again"
            .to_owned(),
    }
}

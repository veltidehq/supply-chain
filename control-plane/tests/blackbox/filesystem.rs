//! Story 7.2 helpers: an upload of a filesystem archive, its content, and the run folders that it leaves.

use std::{io::Read, time::Duration};

use super::{Response, Server, TestResult, auth::COOKIE, feed_archives::tar_gz};

pub const UPLOADS: &str = "/api/v1/filesystems";
/// Syft and Grant run inside the request.
const ANSWERS_WITHIN: Duration = Duration::from_secs(120);

/// `POST /api/v1/filesystems?<query>` of `archive` by `session`.
pub fn upload(server: &Server, session: &str, query: &str, archive: &[u8]) -> TestResult<Response> {
    let cookie = format!("{COOKIE}={session}");
    let headers = [
        ("Cookie", cookie.as_str()),
        ("Content-Type", "application/octet-stream"),
    ];
    let path = format!("{UPLOADS}?{query}");
    server.send_on_continue_within("POST", &path, &headers, archive, ANSWERS_WITHIN)
}

/// A build output: an apk database that Grant reads, and installed npm and PHP packages that only Syft reads.
pub fn build_output(version: &str) -> Vec<(String, String)> {
    [
        (
            "lib/apk/db/installed",
            format!("P:musl\nV:{version}\nA:x86_64\nT:libc\nL:MIT\no:musl\n\n"),
        ),
        (
            "app/node_modules/left/package.json",
            r#"{"name":"left","version":"1.0.0","license":"ISC"}"#.to_owned(),
        ),
        (
            "app/vendor/composer/installed.json",
            r#"{"packages":[{"name":"acme/log","version":"3.5.0","type":"library","license":["MIT"]}]}"#
                .to_owned(),
        ),
    ]
    .map(|(path, content)| (path.to_owned(), content))
    .to_vec()
}

pub fn left_in(server: &Server) -> TestResult<Vec<String>> {
    Ok(std::fs::read_dir(&server.temp)?
        .flatten()
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .filter(|name| name.starts_with("supply-chain-filesystem-"))
        .collect())
}

/// The files as a plain tar, without compression.
pub fn tar_of(files: &[(String, String)]) -> TestResult<Vec<u8>> {
    let mut tar = Vec::new();
    flate2::read::GzDecoder::new(tar_gz(files)?.as_slice()).read_to_end(&mut tar)?;
    Ok(tar)
}

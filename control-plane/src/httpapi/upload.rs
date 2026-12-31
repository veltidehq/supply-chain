//! A large request body streamed into a file (feed bundles, filesystem archives): its type, its declared size and
//! the limit, so no upload is ever buffered.

use std::{io::Write, path::Path, time::Duration};

use axum::body::Body;
use futures::StreamExt;
use http::{
    HeaderMap,
    header::{CONTENT_LENGTH, CONTENT_TYPE},
};

/// An upload that sends nothing for this long is cut, so a lost client cannot hold an upload slot.
pub const IDLE: Duration = Duration::from_secs(300);

#[derive(Debug)]
pub enum Received {
    TooLarge,
    Cut(String),
    Io(std::io::Error),
}

/// NOTE: a form of another page cannot send this type without CORS, as JSON routes rely on.
pub fn octet_stream(headers: &HeaderMap) -> bool {
    headers
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .is_some_and(|media| {
            media
                .trim()
                .eq_ignore_ascii_case("application/octet-stream")
        })
}

/// Whether the declared size is over `limit`; a body without one is measured while it streams.
pub fn declares_more_than(headers: &HeaderMap, limit: u64) -> bool {
    headers
        .get(CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok()?.parse::<u64>().ok())
        .is_some_and(|length| length > limit)
}

/// Streams `body` into the file `into`, at most `limit` bytes, each chunk within `idle` and given to `each`; gives
/// the size.
pub async fn receive(
    body: Body,
    into: &Path,
    limit: u64,
    idle: Duration,
    mut each: impl FnMut(&[u8]),
) -> Result<u64, Received> {
    let mut file = std::fs::File::create(into).map_err(Received::Io)?;
    let mut stream = body.into_data_stream();
    let mut size = 0_u64;
    // ponytail: blocking writes of one chunk each on the async worker; chunks are small.
    loop {
        let next = tokio::time::timeout(idle, stream.next())
            .await
            .map_err(|_| Received::Cut(format!("nothing arrived for {idle:?}")))?;
        let Some(chunk) = next else { break };
        let chunk = chunk.map_err(|error| Received::Cut(error.to_string()))?;
        size += chunk.len() as u64;
        if size > limit {
            return Err(Received::TooLarge);
        }
        each(&chunk);
        file.write_all(&chunk).map_err(Received::Io)?;
    }
    file.flush().map_err(Received::Io)?;
    Ok(size)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tools::RunFolder;

    fn folder() -> RunFolder {
        RunFolder::create(&std::env::temp_dir(), "supply-chain-test-upload-").unwrap()
    }

    #[tokio::test]
    async fn an_upload_that_stops_sending_is_cut() {
        let folder = folder();
        let stalled = futures::stream::pending::<Result<axum::body::Bytes, std::io::Error>>();
        let body = Body::from_stream(stalled);
        let idle = Duration::from_millis(50);
        let received = receive(body, &folder.path().join("upload"), 10, idle, |_| {}).await;
        assert!(matches!(received, Err(Received::Cut(_))), "{received:?}");
    }

    #[tokio::test]
    async fn an_undeclared_size_is_measured_and_each_chunk_is_seen() {
        let folder = folder();
        let into = folder.path().join("upload");
        let body = || {
            let chunks = [Ok::<_, std::io::Error>("12345"), Ok("67890")];
            Body::from_stream(futures::stream::iter(chunks))
        };
        let mut seen = Vec::new();
        let size = receive(body(), &into, 10, IDLE, |chunk| {
            seen.extend_from_slice(chunk)
        })
        .await;
        assert_eq!(size.unwrap(), 10);
        assert_eq!(seen, b"1234567890");
        assert_eq!(std::fs::read(&into).unwrap(), seen);
        let over = receive(body(), &into, 9, IDLE, |_| {}).await;
        assert!(matches!(over, Err(Received::TooLarge)), "{over:?}");
    }
}

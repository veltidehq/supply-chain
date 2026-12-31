//! `POST /api/v1/filesystems` (`uploadFilesystem`): a hand-written route that takes over the generated one after
//! RBAC and caller resolution, so the archive streams to a file and is never buffered.

use async_trait::async_trait;
use aws_lc_rs::digest::{Context, SHA256};
use axum::{
    Json,
    body::Bytes,
    extract::{MatchedPath, Query, Request, State},
    middleware::Next,
    response::{IntoResponse, Response},
};
use axum_extra::extract::CookieJar;
use headers::Host;
use http::{Method, StatusCode};
use serde::Deserialize;
use supply_chain_httpapi::{
    apis::filesystems::{Filesystems, UploadFilesystemResponse},
    models,
};

use super::{ARCHIVE, Refusal, Upload, Uploads, plain};
use crate::{
    auth::{Claims, middleware::refuse},
    evidence::Person,
    httpapi::{
        Api, envelope, internal_error,
        upload::{IDLE, Received, declares_more_than, octet_stream, receive},
    },
    inventory::packages::archive::bytes,
};

const PATH: &str = "/api/v1/filesystems";
const LONGEST_NAME: usize = 200;
const LONGEST_VERSION: usize = 100;

#[derive(Deserialize)]
struct Named {
    name: String,
    version: Option<String>,
}

impl Named {
    fn of(request: &Request) -> Option<Self> {
        let Query(named) = Query::<Self>::try_from_uri(request.uri()).ok()?;
        let version = named.version.as_deref();
        let valid = plain(&named.name, LONGEST_NAME)
            && version.is_none_or(|version| plain(version, LONGEST_VERSION));
        valid.then_some(named)
    }
}

/// Route layer inside RBAC: answers an upload itself; every other request goes on.
pub async fn take_over(State(uploads): State<Uploads>, request: Request, next: Next) -> Response {
    let matched = request
        .extensions()
        .get::<MatchedPath>()
        .is_some_and(|path| path.as_str() == PATH);
    if !matched || request.method() != Method::POST {
        return next.run(request).await;
    }
    uploads.answer(request).await
}

impl Uploads {
    async fn answer(&self, request: Request) -> Response {
        let Some(person) = request.extensions().get::<Claims>().map(Person::of) else {
            // RBAC admitted the request, so a session is there; fail closed all the same.
            return envelope(
                StatusCode::UNAUTHORIZED,
                "unauthenticated",
                "Sign in to continue.",
            );
        };
        if !octet_stream(request.headers()) {
            let unsupported = envelope(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "unsupported_media_type",
                "Send the archive as application/octet-stream.",
            );
            return refuse(request, unsupported).await;
        }
        let Some(named) = Named::of(&request) else {
            let invalid = envelope(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "The name (1 to 200 characters) or the version (1 to 100) is not valid: use letters, digits and . _ / @ + -, start with a letter or digit, and leave no empty, . or .. part between slashes.",
            );
            return refuse(request, invalid).await;
        };
        if declares_more_than(request.headers(), self.limit) {
            return refuse(request, self.too_large()).await;
        }
        let running = match self.begin() {
            Ok(Some(running)) => running,
            Ok(None) => {
                let busy = envelope(
                    StatusCode::CONFLICT,
                    "upload_running",
                    "Another upload is running. Try again when it has finished.",
                );
                return refuse(request, busy).await;
            }
            Err(error) => {
                tracing::error!(%error, "the filesystem upload has no run folder");
                return internal_error();
            }
        };
        let archive = running.folder.path().join(ARCHIVE);
        let mut hash = Context::new(&SHA256);
        let received = receive(request.into_body(), &archive, self.limit, IDLE, |chunk| {
            hash.update(chunk);
        });
        let size = match received.await {
            Ok(size) => size,
            Err(Received::TooLarge) => return self.too_large(),
            Err(Received::Cut(reason)) => {
                tracing::info!(reason, "a filesystem upload stopped");
                return envelope(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    "The upload stopped before its end.",
                );
            }
            Err(Received::Io(error)) => {
                tracing::error!(%error, "writing a filesystem upload failed");
                return internal_error();
            }
        };
        let upload = Upload {
            name: named.name,
            version: named.version,
            digest: format!("sha256:{}", hex::encode(hash.finish().as_ref())),
            size,
        };
        // Its own task, so a client or proxy that stops waiting cannot cancel it halfway.
        let uploads = self.clone();
        let task = tokio::spawn(async move {
            let stored = uploads.evaluate(&running, &upload, &person).await;
            drop(running);
            stored
        });
        match task.await {
            Ok(Ok(stored)) => (StatusCode::CREATED, Json(stored)).into_response(),
            Ok(Err(Refusal::Archive(reason))) => envelope(
                StatusCode::BAD_REQUEST,
                "archive_refused",
                &format!("The archive was refused: {reason}."),
            ),
            Ok(Err(Refusal::Unread(reason))) => {
                tracing::warn!(reason, "reading a filesystem archive failed");
                envelope(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "evaluation_failed",
                    &format!("Supply Chain could not read the archive: {reason}."),
                )
            }
            Ok(Err(Refusal::Failed(error))) => {
                tracing::error!(%error, "storing a filesystem archive's result failed");
                internal_error()
            }
            Err(error) => {
                tracing::error!(%error, "the filesystem upload task stopped");
                internal_error()
            }
        }
    }

    fn too_large(&self) -> Response {
        envelope(
            StatusCode::PAYLOAD_TOO_LARGE,
            "payload_too_large",
            &format!("The archive is larger than {}.", bytes(self.limit)),
        )
    }
}

#[async_trait]
impl Filesystems for Api {
    type Claims = Claims;

    /// NOTE: `take_over` answers every upload first, so this buffering stub never runs.
    async fn upload_filesystem(
        &self,
        _method: &Method,
        _host: &Host,
        _cookies: &CookieJar,
        _claims: &Claims,
        _query: &models::UploadFilesystemQueryParams,
        _body: &Bytes,
    ) -> Result<UploadFilesystemResponse, ()> {
        tracing::error!(
            "the generated filesystem upload ran; the streaming route did not take over"
        );
        Err(())
    }
}

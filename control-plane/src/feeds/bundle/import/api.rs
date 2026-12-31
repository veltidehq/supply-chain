//! `POST /api/v1/feed-bundles` (`importFeedBundle`): a hand-written route that takes over the generated
//! one after RBAC and caller resolution, so the body streams to a file and is never buffered.

use async_trait::async_trait;
use axum::{
    Json,
    body::Bytes,
    extract::{MatchedPath, Request, State},
    middleware::Next,
    response::{IntoResponse, Response},
};
use axum_extra::extract::CookieJar;
use supply_chain_httpapi::{
    apis::feeds::{Feeds, ImportFeedBundleResponse},
    models,
};

use headers::Host;
use http::{Method, StatusCode};
use serde_json::json;

use super::{Busy, CAP, Imported, Importer, NOT_NEWER, Outcome, Refusal};
use crate::{
    auth::{Claims, middleware::refuse},
    evidence::Person,
    httpapi::{
        Api, envelope, internal_error,
        upload::{IDLE, Received, declares_more_than, octet_stream, receive},
    },
};

pub const PATH: &str = "/api/v1/feed-bundles";
/// The uploaded tar in the import's run folder.
pub(super) const UPLOAD: &str = "bundle.tar";

/// Route layer inside RBAC: answers an admin's import itself; every other request goes on.
pub async fn take_over(State(importer): State<Importer>, request: Request, next: Next) -> Response {
    let matched = request
        .extensions()
        .get::<MatchedPath>()
        .is_some_and(|path| path.as_str() == PATH);
    if !matched || request.method() != Method::POST {
        return next.run(request).await;
    }
    importer.answer(request).await
}

impl Importer {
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
                "Send the bundle as application/octet-stream.",
            );
            return refuse(request, unsupported).await;
        }
        if declares_more_than(request.headers(), CAP) {
            return refuse(request, too_large()).await;
        }
        let running = match self.begin() {
            Ok(running) => running,
            Err(Busy::Running) => {
                let busy = envelope(
                    StatusCode::CONFLICT,
                    "import_running",
                    "Another bundle import is running. Try again when it has finished.",
                );
                return refuse(request, busy).await;
            }
            Err(Busy::Folder(error)) => {
                tracing::error!(%error, "the feed bundle import has no run folder");
                return internal_error();
            }
        };
        let upload = running.folder.path().join(UPLOAD);
        match receive(request.into_body(), &upload, CAP, IDLE, |_| {}).await {
            Ok(_) => {}
            Err(Received::TooLarge) => return too_large(),
            Err(Received::Cut(reason)) => {
                tracing::info!(reason, "a feed bundle upload stopped");
                return envelope(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    "The bundle upload stopped before its end.",
                );
            }
            Err(Received::Io(error)) => {
                tracing::error!(%error, "writing a feed bundle upload failed");
                return internal_error();
            }
        }
        // Its own task, so a client or proxy that stops waiting cannot cancel it halfway.
        let importer = self.clone();
        let task = tokio::spawn(async move {
            let imported = importer.import(&running, &person).await;
            drop(running);
            imported
        });
        let Ok(imported) = task.await else {
            tracing::error!("the feed bundle import task stopped");
            self.mark(Some("the import stopped unexpectedly"));
            return internal_error();
        };
        match imported {
            Ok(imported) => match model(imported) {
                Some(answer) => (StatusCode::CREATED, Json(answer)).into_response(),
                None => internal_error(),
            },
            Err(Refusal::Rejected(reason)) => {
                envelope(StatusCode::BAD_REQUEST, "bundle_rejected", &reason)
            }
            Err(Refusal::NotNewer { older, unchanged }) => {
                let body = json!({ "error": {
                    "code": "bundle_not_newer",
                    "message": NOT_NEWER,
                    "details": { "older": older, "unchanged": unchanged },
                }});
                (StatusCode::CONFLICT, Json(body)).into_response()
            }
            Err(Refusal::Failed(reason)) => {
                tracing::error!(reason, "the feed bundle import failed");
                internal_error()
            }
        }
    }
}

/// The answer as the contract shapes it; None when the verified `created_at` is not a time.
fn model(imported: Imported) -> Option<models::FeedBundleImport> {
    let created_at = imported.created_at.parse().ok()?;
    let components = imported
        .components
        .into_iter()
        .map(|component| {
            let outcome = match component.outcome {
                Outcome::Activated => "activated",
                Outcome::Unchanged => "unchanged",
            };
            models::FeedBundleComponent::new(component.name, component.version, outcome.to_owned())
        })
        .collect();
    Some(models::FeedBundleImport::new(
        imported.manifest_digest,
        created_at,
        components,
    ))
}

#[async_trait]
impl Feeds for Api {
    type Claims = Claims;

    /// NOTE: `take_over` answers every import first, so this buffering stub never runs.
    async fn import_feed_bundle(
        &self,
        _method: &Method,
        _host: &Host,
        _cookies: &CookieJar,
        _claims: &Self::Claims,
        _body: &Bytes,
    ) -> Result<ImportFeedBundleResponse, ()> {
        tracing::error!(
            "the generated feed bundle import ran; the streaming route did not take over"
        );
        Err(())
    }
}

fn too_large() -> Response {
    envelope(
        StatusCode::PAYLOAD_TOO_LARGE,
        "payload_too_large",
        "The bundle is larger than 8 GiB.",
    )
}

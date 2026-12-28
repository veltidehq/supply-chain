//! `/api/v1/exports` (every role): the POST and the download are hand-written routes that take over the generated
//! ones after RBAC, which ignore an unknown field and cannot name a file; the list and the record are generated.

use async_trait::async_trait;
use axum::{
    Json, RequestExt,
    extract::{FromRequest, MatchedPath, Path, Request, State},
    middleware::Next,
    response::{IntoResponse, Response},
};
use axum_extra::extract::CookieJar;
use headers::Host;
use http::{
    Method, StatusCode,
    header::{CONTENT_DISPOSITION, CONTENT_TYPE, X_CONTENT_TYPE_OPTIONS},
};
use supply_chain_httpapi::{
    apis::exports::{
        CreateExportResponse, Exports as ExportsApi, GetExportFileResponse, GetExportResponse,
        ListExportsResponse,
    },
    models::{self, ExportFormat},
};
use uuid::Uuid;

use super::{Error, Exports, Made, store, view::New};
use crate::{
    auth::Claims,
    blob,
    httpapi::{Api, envelope, error_body, internal_error},
};

const PATH: &str = "/api/v1/exports";
const FILE: &str = "/api/v1/exports/{id}/file";
const DEFAULT_PAGE: u32 = 25;
const NO_SUCH_EXPORT: &str = "No export has this ID.";

/// Route layer inside RBAC: makes an export and gives out a file itself; every other request goes on.
pub async fn take_over(State(exports): State<Exports>, request: Request, next: Next) -> Response {
    let path = request.extensions().get::<MatchedPath>();
    match path.map(MatchedPath::as_str) {
        Some(PATH) if request.method() == Method::POST => exports.answer(request).await,
        // `HEAD` is a GET without its body, which the server leaves out.
        Some(FILE) if [Method::GET, Method::HEAD].contains(request.method()) => {
            exports.download(request).await
        }
        _ => next.run(request).await,
    }
}

impl Exports {
    async fn answer(&self, request: Request) -> Response {
        let Some(author) = request.extensions().get::<Claims>().cloned() else {
            // RBAC admitted the request, so a session is there; fail closed all the same.
            return envelope(
                StatusCode::UNAUTHORIZED,
                "unauthenticated",
                "Sign in to continue.",
            );
        };
        let body = match Json::<serde_json::Value>::from_request(request, &()).await {
            Ok(Json(body)) => body,
            // `httpapi::error_envelopes` gives each (400, 413, 415) its envelope.
            Err(rejection) => return rejection.into_response(),
        };
        let new = match New::checked(body) {
            Ok(new) => new,
            Err(reason) => {
                return envelope(StatusCode::UNPROCESSABLE_ENTITY, "invalid_export", reason);
            }
        };
        match self.make(new, &author).await {
            Ok(Made::Stored(export)) => (StatusCode::CREATED, Json(export)).into_response(),
            Ok(Made::Gone) => envelope(
                StatusCode::NOT_FOUND,
                "not_found",
                "No answer has this ID now: an answer is kept for 10 minutes. Ask again.",
            ),
            Ok(Made::NotComplete) => envelope(
                StatusCode::CONFLICT,
                "answer_not_complete",
                "This answer is not complete, so there is nothing to export yet.",
            ),
            Err(error) => {
                tracing::error!(%error, user_id = author.user_id, "making an export failed");
                internal_error()
            }
        }
    }

    async fn download(&self, mut request: Request) -> Response {
        let export = match request.extract_parts::<Path<Uuid>>().await {
            Ok(Path(id)) => self.one(id).await,
            // Any other text names no export either.
            Err(_) => Ok(None),
        };
        let export = match export {
            Ok(Some(export)) => export,
            Ok(None) => return envelope(StatusCode::NOT_FOUND, "not_found", NO_SUCH_EXPORT),
            Err(error) => {
                tracing::error!(%error, "reading an export failed");
                return internal_error();
            }
        };
        let (media_type, extension) = match export.format {
            ExportFormat::Csv => ("text/csv; charset=utf-8", "csv"),
            ExportFormat::Json => ("application/json", "json"),
            ExportFormat::Pdf => ("application/pdf", "pdf"),
        };
        match self
            .blob
            .get_content(&export.digest.replace(':', "/"))
            .await
        {
            Ok(bytes) => {
                let name = format!("attachment; filename=\"export-{}.{extension}\"", export.id);
                let headers = [
                    (CONTENT_TYPE, media_type.to_owned()),
                    (CONTENT_DISPOSITION, name),
                    (X_CONTENT_TYPE_OPTIONS, "nosniff".to_owned()),
                ];
                (headers, bytes).into_response()
            }
            Err(error @ blob::Error::DigestMismatch { .. }) => {
                tracing::error!(%error, export_id = %export.id, "a stored export changed");
                envelope(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "export_changed",
                    "The stored file does not match its fingerprint, so it is not given out. Its record stays.",
                )
            }
            Err(error) => {
                tracing::error!(%error, export_id = %export.id, "reading the file of an export failed");
                internal_error()
            }
        }
    }
}

#[async_trait]
impl ExportsApi for Api {
    type Claims = Claims;

    /// NOTE: `take_over` answers every new export first, so this stub never runs.
    async fn create_export(
        &self,
        _method: &Method,
        _host: &Host,
        _cookies: &CookieJar,
        _claims: &Claims,
        _body: &models::ExportInput,
    ) -> Result<CreateExportResponse, ()> {
        tracing::error!("the generated export route ran; the exports route did not take over");
        Err(())
    }

    /// NOTE: as `create_export`.
    async fn get_export_file(
        &self,
        _method: &Method,
        _host: &Host,
        _cookies: &CookieJar,
        _claims: &Claims,
        _path: &models::GetExportFilePathParams,
    ) -> Result<GetExportFileResponse, ()> {
        tracing::error!("the generated file route ran; the exports route did not take over");
        Err(())
    }

    async fn get_export(
        &self,
        _method: &Method,
        _host: &Host,
        _cookies: &CookieJar,
        claims: &Claims,
        path: &models::GetExportPathParams,
    ) -> Result<GetExportResponse, ()> {
        match self.exports.one(path.id).await {
            Ok(Some(export)) => Ok(GetExportResponse::Status200_TheRecord(export)),
            Ok(None) => Ok(GetExportResponse::Status404_NoExportHasThisID(error_body(
                "not_found",
                NO_SUCH_EXPORT,
            ))),
            Err(error) => failed(&error, claims),
        }
    }

    async fn list_exports(
        &self,
        _method: &Method,
        _host: &Host,
        _cookies: &CookieJar,
        claims: &Claims,
        query: &models::ListExportsQueryParams,
    ) -> Result<ListExportsResponse, ()> {
        let limit = query.limit.unwrap_or(DEFAULT_PAGE).clamp(1, 100);
        match store::page(&self.exports.pool, query.cursor.as_deref(), limit).await {
            Ok(Some(list)) => Ok(ListExportsResponse::Status200_OnePageOfExports(list)),
            Ok(None) => Ok(ListExportsResponse::Status400_TheCursorOrLimitIsNotValid(
                error_body("invalid_request", "The cursor is not one this list gave."),
            )),
            Err(error) => failed(&error, claims),
        }
    }
}

fn failed<T>(error: &Error, claims: &Claims) -> Result<T, ()> {
    tracing::error!(%error, user_id = claims.user_id, "reading the exports failed");
    Err(())
}

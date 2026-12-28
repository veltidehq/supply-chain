use async_trait::async_trait;
use axum::extract::*;
use axum_extra::extract::CookieJar;
use bytes::Bytes;
use headers::Host;
use http::Method;
use serde::{Deserialize, Serialize};

use crate::{models, types::*};

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[must_use]
#[allow(clippy::large_enum_variant)]
pub enum CreateExportResponse {
    /// The record of the export; `getExportFile` gives the file.
    Status201_TheRecordOfTheExport
    (models::Export)
    ,
    /// The body is not JSON (code `invalid_request`).
    Status400_TheBodyIsNotJSON
    (models::Error)
    ,
    /// No valid session (code `unauthenticated`).
    Status401_NoValidSession
    (models::Error)
    ,
    /// No answer has the `query_id` now; ask the question again (code `not_found`). Nothing is stored.
    Status404_NoAnswerHasThe
    (models::Error)
    ,
    /// The answer of `query_id` still runs or failed (code `answer_not_complete`). Nothing is stored.
    Status409_TheAnswerOf
    (models::Error)
    ,
    /// The body is not `application/json` (code `unsupported_media_type`).
    Status415_TheBodyIsNot
    (models::Error)
    ,
    /// The view, the format or an option is not valid, the options do not go with the view or the format, or the body has another field (code `invalid_export`). Nothing is stored.
    Status422_TheView
    (models::Error)
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[must_use]
#[allow(clippy::large_enum_variant)]
pub enum GetExportResponse {
    /// The record.
    Status200_TheRecord
    (models::Export)
    ,
    /// No valid session (code `unauthenticated`).
    Status401_NoValidSession
    (models::Error)
    ,
    /// No export has this ID (code `not_found`).
    Status404_NoExportHasThisID
    (models::Error)
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[must_use]
#[allow(clippy::large_enum_variant)]
pub enum GetExportFileResponse {
    /// The file as an attachment; its media type is `text/csv`, `application/json` or `application/pdf`, by the `format` of the export.
    Status200_TheFileAsAnAttachment
    (ByteArray)
    ,
    /// No valid session (code `unauthenticated`).
    Status401_NoValidSession
    (models::Error)
    ,
    /// No export has this ID (code `not_found`).
    Status404_NoExportHasThisID
    (models::Error)
    ,
    /// The stored file does not match the digest of its record, so it is not given out (code `export_changed`), or it could not be read (code `internal`).
    Status500_TheStoredFileDoesNotMatchTheDigestOfItsRecord
    (models::Error)
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[must_use]
#[allow(clippy::large_enum_variant)]
pub enum ListExportsResponse {
    /// One page of exports.
    Status200_OnePageOfExports
    (models::ExportList)
    ,
    /// The cursor or limit is not valid (code `invalid_request`).
    Status400_TheCursorOrLimitIsNotValid
    (models::Error)
    ,
    /// No valid session (code `unauthenticated`).
    Status401_NoValidSession
    (models::Error)
}




/// Exports
#[async_trait]
#[allow(clippy::ptr_arg)]
pub trait Exports<E: std::fmt::Debug + Send + Sync + 'static = ()>: super::ErrorHandler<E> {
    type Claims;

    /// Make a file of a whole view and keep it as evidence.
    ///
    /// CreateExport - POST /api/v1/exports
    async fn create_export(
    &self,
    
    method: &Method,
    host: &Host,
    cookies: &CookieJar,
        claims: &Self::Claims,
            body: &models::ExportInput,
    ) -> Result<CreateExportResponse, E>;

    /// Read the record of one export.
    ///
    /// GetExport - GET /api/v1/exports/{id}
    async fn get_export(
    &self,
    
    method: &Method,
    host: &Host,
    cookies: &CookieJar,
        claims: &Self::Claims,
      path_params: &models::GetExportPathParams,
    ) -> Result<GetExportResponse, E>;

    /// Download the file of one export, exactly as it was stored.
    ///
    /// GetExportFile - GET /api/v1/exports/{id}/file
    async fn get_export_file(
    &self,
    
    method: &Method,
    host: &Host,
    cookies: &CookieJar,
        claims: &Self::Claims,
      path_params: &models::GetExportFilePathParams,
    ) -> Result<GetExportFileResponse, E>;

    /// List the stored exports, the newest first.
    ///
    /// ListExports - GET /api/v1/exports
    async fn list_exports(
    &self,
    
    method: &Method,
    host: &Host,
    cookies: &CookieJar,
        claims: &Self::Claims,
      query_params: &models::ListExportsQueryParams,
    ) -> Result<ListExportsResponse, E>;
}

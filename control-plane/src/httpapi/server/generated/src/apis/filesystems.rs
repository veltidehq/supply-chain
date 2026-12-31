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
pub enum UploadFilesystemResponse {
    /// The software is stored; its check for vulnerabilities is queued.
    Status201_TheSoftwareIsStored
    (models::FilesystemUpload)
    ,
    /// The name or version is not valid or the upload stopped early (code `invalid_request`), or the archive is refused (code `archive_refused`; the message names the entry or the limit): another format, a path or link that leaves the archive, or too much data. Nothing is stored.
    Status400_TheNameOrVersionIsNotValidOrTheUploadStoppedEarly
    (models::Error)
    ,
    /// No valid session (code `unauthenticated`).
    Status401_NoValidSession
    (models::Error)
    ,
    /// Another upload is running (code `upload_running`).
    Status409_AnotherUploadIsRunning
    (models::Error)
    ,
    /// The archive is larger than the limit (code `payload_too_large`).
    Status413_TheArchiveIsLargerThanTheLimit
    (models::Error)
    ,
    /// The body is not `application/octet-stream` (code `unsupported_media_type`).
    Status415_TheBodyIsNot
    (models::Error)
    ,
    /// Syft or Grant could not read the unpacked archive (code `evaluation_failed`, with the reason), or another server error (code `internal`). Nothing is stored.
    Status500_SyftOrGrantCouldNotReadTheUnpackedArchive
    (models::Error)
}




/// Filesystems
#[async_trait]
#[allow(clippy::ptr_arg)]
pub trait Filesystems<E: std::fmt::Debug + Send + Sync + 'static = ()>: super::ErrorHandler<E> {
    type Claims;

    /// Upload a filesystem archive, which becomes software of the type `filesystem`.
    ///
    /// UploadFilesystem - POST /api/v1/filesystems
    async fn upload_filesystem(
    &self,
    
    method: &Method,
    host: &Host,
    cookies: &CookieJar,
        claims: &Self::Claims,
      query_params: &models::UploadFilesystemQueryParams,
            body: &Bytes,
    ) -> Result<UploadFilesystemResponse, E>;
}

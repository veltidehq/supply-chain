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
pub enum GetLicenseSourceResponse {
    /// The current setting; version 0 with `sbom` until one is saved.
    Status200_TheCurrentSetting
    (models::LicenseSourceSetting)
    ,
    /// No valid session (code `unauthenticated`).
    Status401_NoValidSession
    (models::Error)
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[must_use]
#[allow(clippy::large_enum_variant)]
pub enum UpdateLicenseSourceResponse {
    /// The current setting. The same source writes nothing; a change is the next version, a `license.source.changed` entry, and a reading of each image that has none from the new source.
    Status200_TheCurrentSetting
    (models::LicenseSourceSetting)
    ,
    /// The body is not valid, for example another source (code `invalid_request`).
    Status400_TheBodyIsNotValid
    (models::Error)
    ,
    /// No valid session (code `unauthenticated`).
    Status401_NoValidSession
    (models::Error)
    ,
    /// `version` is not the current one (code `license_source_changed`). Nothing is stored.
    Status409
    (models::Error)
}




/// Licenses
#[async_trait]
#[allow(clippy::ptr_arg)]
pub trait Licenses<E: std::fmt::Debug + Send + Sync + 'static = ()>: super::ErrorHandler<E> {
    type Claims;

    /// The fleet-wide source of the licences, the stored SBOM or the image.
    ///
    /// GetLicenseSource - GET /api/v1/license-source
    async fn get_license_source(
    &self,
    
    method: &Method,
    host: &Host,
    cookies: &CookieJar,
        claims: &Self::Claims,
    ) -> Result<GetLicenseSourceResponse, E>;

    /// Choose the source of the licences; a change is the next version and queues the missing readings.
    ///
    /// UpdateLicenseSource - PUT /api/v1/license-source
    async fn update_license_source(
    &self,
    
    method: &Method,
    host: &Host,
    cookies: &CookieJar,
        claims: &Self::Claims,
            body: &models::LicenseSourceInput,
    ) -> Result<UpdateLicenseSourceResponse, E>;
}

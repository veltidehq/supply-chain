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
pub enum GetLicensePolicyResponse {
    /// The current policy; until one is saved version 0, with empty lists, `unlisted` `ignore` and `unknown` `warning`.
    Status200_TheCurrentPolicy
    (models::LicensePolicy)
    ,
    /// No valid session (code `unauthenticated`).
    Status401_NoValidSession
    (models::Error)
}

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
pub enum ListLicensePolicyVersionsResponse {
    /// One page of versions; version 0, the default, is not one of them.
    Status200_OnePageOfVersions
    (models::LicensePolicyVersionList)
    ,
    /// The cursor or limit is not valid (code `invalid_request`).
    Status400_TheCursorOrLimitIsNotValid
    (models::Error)
    ,
    /// No valid session (code `unauthenticated`).
    Status401_NoValidSession
    (models::Error)
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[must_use]
#[allow(clippy::large_enum_variant)]
pub enum UpdateLicensePolicyResponse {
    /// The current policy, with each entry in its normal form. The same policy writes nothing; a change is the next version, a `license.policy.changed` entry, and a new judgement of the stored licences, without Grant (`Checking.judging`).
    Status200_TheCurrentPolicy
    (models::LicensePolicy)
    ,
    /// The body is not valid (code `invalid_request`): an entry that is no SPDX ID or expression, or one that is on both lists. The message has the reasons of at most 5 entries. Nothing is stored.
    Status400_TheBodyIsNotValid
    (models::Error)
    ,
    /// No valid session (code `unauthenticated`).
    Status401_NoValidSession
    (models::Error)
    ,
    /// `version` is not the current one (code `license_policy_changed`). Nothing is stored.
    Status409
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

    /// The one licence policy of the fleet.
    ///
    /// GetLicensePolicy - GET /api/v1/license-policy
    async fn get_license_policy(
    &self,
    
    method: &Method,
    host: &Host,
    cookies: &CookieJar,
        claims: &Self::Claims,
    ) -> Result<GetLicensePolicyResponse, E>;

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

    /// List the saved versions of the licence policy, the newest first.
    ///
    /// ListLicensePolicyVersions - GET /api/v1/license-policy/versions
    async fn list_license_policy_versions(
    &self,
    
    method: &Method,
    host: &Host,
    cookies: &CookieJar,
        claims: &Self::Claims,
      query_params: &models::ListLicensePolicyVersionsQueryParams,
    ) -> Result<ListLicensePolicyVersionsResponse, E>;

    /// Replace the licence policy; a change is the next version and judges the stored licences of all software again.
    ///
    /// UpdateLicensePolicy - PUT /api/v1/license-policy
    async fn update_license_policy(
    &self,
    
    method: &Method,
    host: &Host,
    cookies: &CookieJar,
        claims: &Self::Claims,
            body: &models::LicensePolicyInput,
    ) -> Result<UpdateLicensePolicyResponse, E>;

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

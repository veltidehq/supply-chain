//! HTTP entrypoint of the licence source (Story 7.2) and the licence policy (Story 7.3): every role reads them, an
//! admin saves them.

use async_trait::async_trait;
use axum_extra::extract::CookieJar;
use headers::Host;
use http::Method;
use supply_chain_httpapi::{
    apis::licenses::{
        GetLicensePolicyResponse, GetLicenseSourceResponse, Licenses,
        ListLicensePolicyVersionsResponse, UpdateLicensePolicyResponse,
        UpdateLicenseSourceResponse,
    },
    models,
};

use super::{policy, source};
use crate::{
    auth::Claims,
    evidence::Person,
    httpapi::{Api, error_body},
};

impl Api {
    async fn license_source(&self) -> Result<models::LicenseSourceSetting, super::Error> {
        let mut connection = self.inventory.store.pool().acquire().await?;
        source::current(&mut connection).await
    }

    async fn license_policy(&self) -> Result<models::LicensePolicy, super::Error> {
        let mut connection = self.inventory.store.pool().acquire().await?;
        Ok(policy::current(&mut connection).await?.shown())
    }
}

const DEFAULT_PAGE: u32 = 25;

#[async_trait]
impl Licenses for Api {
    type Claims = Claims;

    async fn get_license_source(
        &self,
        _method: &Method,
        _host: &Host,
        _cookies: &CookieJar,
        claims: &Claims,
    ) -> Result<GetLicenseSourceResponse, ()> {
        match self.license_source().await {
            Ok(setting) => Ok(GetLicenseSourceResponse::Status200_TheCurrentSetting(
                setting,
            )),
            Err(error) => {
                tracing::error!(%error, user_id = claims.user_id, "reading the licence source failed");
                Err(())
            }
        }
    }

    async fn update_license_source(
        &self,
        _method: &Method,
        _host: &Host,
        _cookies: &CookieJar,
        claims: &Claims,
        body: &models::LicenseSourceInput,
    ) -> Result<UpdateLicenseSourceResponse, ()> {
        let (pool, person) = (self.inventory.store.pool(), Person::of(claims));
        match source::change(pool, &self.queue, body.version, body.source, &person).await {
            Ok(Some(saved)) => Ok(UpdateLicenseSourceResponse::Status200_TheCurrentSetting(
                saved,
            )),
            Ok(None) => Ok(UpdateLicenseSourceResponse::Status409(error_body(
                "license_source_changed",
                "Another admin changed the licence source. Read it again, then save.",
            ))),
            Err(error) => {
                tracing::error!(%error, user_id = claims.user_id, "saving the licence source failed");
                Err(())
            }
        }
    }

    async fn get_license_policy(
        &self,
        _method: &Method,
        _host: &Host,
        _cookies: &CookieJar,
        claims: &Claims,
    ) -> Result<GetLicensePolicyResponse, ()> {
        match self.license_policy().await {
            Ok(policy) => Ok(GetLicensePolicyResponse::Status200_TheCurrentPolicy(policy)),
            Err(error) => {
                tracing::error!(%error, user_id = claims.user_id, "reading the licence policy failed");
                Err(())
            }
        }
    }

    async fn update_license_policy(
        &self,
        _method: &Method,
        _host: &Host,
        _cookies: &CookieJar,
        claims: &Claims,
        body: &models::LicensePolicyInput,
    ) -> Result<UpdateLicensePolicyResponse, ()> {
        let rules = match policy::checked(body) {
            Ok(rules) => rules,
            Err(reasons) => {
                let message = format!("The licence policy is not valid: {reasons}.");
                return Ok(UpdateLicensePolicyResponse::Status400_TheBodyIsNotValid(
                    error_body("invalid_request", &message),
                ));
            }
        };
        let (pool, person) = (self.inventory.store.pool(), Person::of(claims));
        match policy::change(pool, &self.queue, body.version, &rules, &person).await {
            Ok(Some(saved)) => Ok(UpdateLicensePolicyResponse::Status200_TheCurrentPolicy(
                saved,
            )),
            Ok(None) => Ok(UpdateLicensePolicyResponse::Status409(error_body(
                "license_policy_changed",
                "Another admin changed the licence policy. Read it again, then save.",
            ))),
            Err(error) => {
                tracing::error!(%error, user_id = claims.user_id, "saving the licence policy failed");
                Err(())
            }
        }
    }

    async fn list_license_policy_versions(
        &self,
        _method: &Method,
        _host: &Host,
        _cookies: &CookieJar,
        claims: &Claims,
        query: &models::ListLicensePolicyVersionsQueryParams,
    ) -> Result<ListLicensePolicyVersionsResponse, ()> {
        let limit = query.limit.unwrap_or(DEFAULT_PAGE).clamp(1, 100);
        let pool = self.inventory.store.pool();
        match policy::versions(pool, query.cursor.as_deref(), limit).await {
            Ok(Some(list)) => {
                Ok(ListLicensePolicyVersionsResponse::Status200_OnePageOfVersions(list))
            }
            Ok(None) => Ok(
                ListLicensePolicyVersionsResponse::Status400_TheCursorOrLimitIsNotValid(
                    error_body(
                        "invalid_request",
                        "The cursor is not one that this list gave.",
                    ),
                ),
            ),
            Err(error) => {
                tracing::error!(%error, user_id = claims.user_id, "listing the licence policy versions failed");
                Err(())
            }
        }
    }
}

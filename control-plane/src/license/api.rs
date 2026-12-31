//! HTTP entrypoint of the licence source (Story 7.2): every role reads the fleet's setting, an admin saves it.

use async_trait::async_trait;
use axum_extra::extract::CookieJar;
use headers::Host;
use http::Method;
use supply_chain_httpapi::{
    apis::licenses::{GetLicenseSourceResponse, Licenses, UpdateLicenseSourceResponse},
    models,
};

use super::source;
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
}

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
}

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
pub enum CreateBlastRadiusQueryResponse {
    /// The question and its answer so far, with the first page of findings and software.
    Status200_TheQuestionAndItsAnswerSoFar
    (models::BlastRadiusQuery)
    ,
    /// The body is not JSON or has no text `query` (code `invalid_request`).
    Status400_TheBodyIsNotJSONOrHasNoText
    (models::Error)
    ,
    /// No valid session (code `unauthenticated`).
    Status401_NoValidSession
    (models::Error)
    ,
    /// The body is not `application/json` (code `unsupported_media_type`).
    Status415_TheBodyIsNot
    (models::Error)
    ,
    /// The text is not a question that can be asked (code `invalid_identifier`), or the vulnerability data has no record of the vulnerability or of any alias of it (code `no_vulnerability_record`, with `id`, `db_version`, `sources` and `freshness` in `details`). It never means that no software has it.
    Status422_TheTextIsNotAQuestionThatCanBeAsked
    (models::Error)
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[must_use]
#[allow(clippy::large_enum_variant)]
pub enum GetBlastRadiusQueryResponse {
    /// The question and its answer so far.
    Status200_TheQuestionAndItsAnswerSoFar
    (models::BlastRadiusQuery)
    ,
    /// A cursor is not one that this answer gave in this order, or the order, the limit or `select` is not valid (code `invalid_request`).
    Status400_ACursorIsNotOneThatThisAnswerGaveInThisOrder
    (models::Error)
    ,
    /// No valid session (code `unauthenticated`).
    Status401_NoValidSession
    (models::Error)
    ,
    /// No answer has this ID now; ask again (code `not_found`).
    Status404_NoAnswerHasThisIDNow
    (models::Error)
    ,
    /// The vulnerability data has no record of the vulnerability (code `no_vulnerability_record`), found after the first response; the same envelope as that of the question.
    Status422_TheVulnerabilityDataHasNoRecordOfTheVulnerability
    (models::Error)
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[must_use]
#[allow(clippy::large_enum_variant)]
pub enum GetGraphNeighboursResponse {
    /// One page of the neighbours; a place where nothing runs now has none, and a caveat says so.
    Status200_OnePageOfTheNeighbours
    (models::GraphNeighbours)
    ,
    /// The cursor is not one that this list gave, or a parameter is not valid (code `invalid_request`).
    Status400_TheCursorIsNotOneThatThisListGave
    (models::Error)
    ,
    /// No valid session (code `unauthenticated`).
    Status401_NoValidSession
    (models::Error)
    ,
    /// No software in scope has the digest under this name (code `not_found`); its packages are not known.
    Status404_NoSoftwareInScopeHasTheDigestUnderThisName
    (models::Error)
    ,
    /// The node has neither form, or the tier is not one of it (code `invalid_identifier`).
    Status422_TheNodeHasNeitherForm
    (models::Error)
}




/// BlastRadius
#[async_trait]
#[allow(clippy::ptr_arg)]
pub trait BlastRadius<E: std::fmt::Debug + Send + Sync + 'static = ()>: super::ErrorHandler<E> {
    type Claims;

    /// Ask which software has a vulnerability or a package, or what an image digest has, and where it runs.
    ///
    /// CreateBlastRadiusQuery - POST /api/v1/blast-radius-queries
    async fn create_blast_radius_query(
    &self,
    
    method: &Method,
    host: &Host,
    cookies: &CookieJar,
        claims: &Self::Claims,
            body: &models::BlastRadiusQueryInput,
    ) -> Result<CreateBlastRadiusQueryResponse, E>;

    /// Read a blast-radius answer again, or another page of its findings or software.
    ///
    /// GetBlastRadiusQuery - GET /api/v1/blast-radius-queries/{id}
    async fn get_blast_radius_query(
    &self,
    
    method: &Method,
    host: &Host,
    cookies: &CookieJar,
        claims: &Self::Claims,
      path_params: &models::GetBlastRadiusQueryPathParams,
      query_params: &models::GetBlastRadiusQueryQueryParams,
    ) -> Result<GetBlastRadiusQueryResponse, E>;

    /// Read the neighbours of a piece of software or of a place that no blast-radius answer holds.
    ///
    /// GetGraphNeighbours - GET /api/v1/graph/neighbours
    async fn get_graph_neighbours(
    &self,
    
    method: &Method,
    host: &Host,
    cookies: &CookieJar,
        claims: &Self::Claims,
      query_params: &models::GetGraphNeighboursQueryParams,
    ) -> Result<GetGraphNeighboursResponse, E>;
}

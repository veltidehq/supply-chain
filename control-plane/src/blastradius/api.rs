//! `POST /api/v1/blast-radius-queries`: a hand-written route that takes over the generated one after RBAC,
//! which answers 400 to a question that looks like HTML (`a@<v2`); and the generated
//! `GET /api/v1/blast-radius-queries/{id}` and `GET /api/v1/graph/neighbours`. Every role.

use async_trait::async_trait;
use axum::{
    Json,
    extract::{FromRequest, MatchedPath, Request, State},
    middleware::Next,
    response::{IntoResponse, Response},
};
use axum_extra::extract::CookieJar;
use headers::Host;
use http::{Method, StatusCode};
use supply_chain_httpapi::{
    apis::blast_radius::{
        BlastRadius as BlastRadiusApi, CreateBlastRadiusQueryResponse, GetBlastRadiusQueryResponse,
        GetGraphNeighboursResponse,
    },
    models,
};

use super::{
    BlastRadius,
    found::Order,
    neighbours::Neighbours,
    operations::{Pages, Read},
    question,
    select::Select,
};
use crate::{
    auth::Claims,
    httpapi::{Api, envelope, error_body, internal_error},
};

const PATH: &str = "/api/v1/blast-radius-queries";
const DEFAULT_PAGE: u32 = 25;
const FORMS: &str = "This is not a question that can be asked. Ask for a vulnerability ID (CVE-2021-44228 or GHSA-jfh8-c2jp-5v3q), a package with a version (log4j-core@2.17.0; a Java package without its group), a version range (log4j-core@2.x or log4j-core@2.17.x), or an image digest (sha256: and 64 hex digits). A link to a node of the map has the form software:<name>@<digest>, package:<type>/<name>@<version>, vulnerability:<ID> or place:<cluster>/<namespace>/<kind>/<workload>.";

/// Route layer inside RBAC: answers each new question itself; every other request goes on.
pub async fn take_over(
    State(blast_radius): State<BlastRadius>,
    request: Request,
    next: Next,
) -> Response {
    let path = request.extensions().get::<MatchedPath>();
    if path.map(MatchedPath::as_str) == Some(PATH) && request.method() == Method::POST {
        blast_radius.answer(request).await
    } else {
        next.run(request).await
    }
}

impl BlastRadius {
    async fn answer(&self, request: Request) -> Response {
        let input = match Json::<models::BlastRadiusQueryInput>::from_request(request, &()).await {
            Ok(Json(input)) => input,
            // `httpapi::error_envelopes` gives each (400, 413, 415) its envelope.
            Err(rejection) => return rejection.into_response(),
        };
        let Some(asked) = question::parse(&input.query) else {
            return envelope(
                StatusCode::UNPROCESSABLE_ENTITY,
                "invalid_identifier",
                FORMS,
            );
        };
        let first = Pages {
            findings: None,
            software: None,
            order: None,
            limit: DEFAULT_PAGE as usize,
            select: None,
        };
        match self.ask(input.query.trim(), asked).await {
            Ok(operation) => match operation.read(first) {
                Read::Answer(answer) => Json(answer).into_response(),
                Read::NoRecord(body) => {
                    (StatusCode::UNPROCESSABLE_ENTITY, Json(body)).into_response()
                }
                Read::BadCursor => internal_error(),
            },
            Err(error) => {
                tracing::error!(%error, "starting a blast-radius question failed");
                internal_error()
            }
        }
    }
}

#[async_trait]
impl BlastRadiusApi for Api {
    type Claims = Claims;

    /// NOTE: `take_over` answers every question first, so this stub never runs.
    async fn create_blast_radius_query(
        &self,
        _method: &Method,
        _host: &Host,
        _cookies: &CookieJar,
        _claims: &Self::Claims,
        _body: &models::BlastRadiusQueryInput,
    ) -> Result<CreateBlastRadiusQueryResponse, ()> {
        tracing::error!(
            "the generated question route ran; the blast-radius route did not take over"
        );
        Err(())
    }

    async fn get_blast_radius_query(
        &self,
        _method: &Method,
        _host: &Host,
        _cookies: &CookieJar,
        _claims: &Self::Claims,
        path: &models::GetBlastRadiusQueryPathParams,
        query: &models::GetBlastRadiusQueryQueryParams,
    ) -> Result<GetBlastRadiusQueryResponse, ()> {
        use GetBlastRadiusQueryResponse as Response;
        let select = match query.select.as_deref().map(Select::parse) {
            Some(None) => {
                return Ok(
                    Response::Status400_ACursorIsNotOneThatThisAnswerGaveInThisOrder(error_body(
                        "invalid_request",
                        "The request is not valid: `select` names no node.",
                    )),
                );
            }
            select => select.flatten(),
        };
        let Some(operation) = self.blast_radius.operations.find(path.id) else {
            return Ok(Response::Status404_NoAnswerHasThisIDNow(error_body(
                "not_found",
                "No answer has this ID now: an answer is kept for 10 minutes. Ask again.",
            )));
        };
        let pages = Pages {
            findings: query.findings_cursor.as_deref(),
            software: query.software_cursor.as_deref(),
            order: query.software_sort.map(|by| Order {
                by,
                descending: query.software_descending.unwrap_or(false),
            }),
            limit: match select {
                Some(_) => DEFAULT_PAGE,
                None => query.limit.unwrap_or(DEFAULT_PAGE).clamp(1, 100),
            } as usize,
            select: select.as_ref(),
        };
        Ok(match operation.read(pages) {
            Read::Answer(answer) => Response::Status200_TheQuestionAndItsAnswerSoFar(*answer),
            Read::NoRecord(body) => {
                Response::Status422_TheVulnerabilityDataHasNoRecordOfTheVulnerability(*body)
            }
            Read::BadCursor => {
                Response::Status400_ACursorIsNotOneThatThisAnswerGaveInThisOrder(error_body(
                    "invalid_request",
                    "The request is not valid: a cursor is not one that this answer gave in this order.",
                ))
            }
        })
    }

    async fn get_graph_neighbours(
        &self,
        _method: &Method,
        _host: &Host,
        _cookies: &CookieJar,
        _claims: &Self::Claims,
        query: &models::GetGraphNeighboursQueryParams,
    ) -> Result<GetGraphNeighboursResponse, ()> {
        use GetGraphNeighboursResponse as Response;
        let limit = query.limit.unwrap_or(DEFAULT_PAGE).clamp(1, 100) as usize;
        let cursor = query.cursor.as_deref();
        let read = (self.blast_radius)
            .neighbours(&query.node, query.tier, cursor, limit)
            .await
            .map_err(|error| tracing::error!(%error, "reading the neighbours of a node failed"))?;
        Ok(match read {
            Neighbours::Page(page) => Response::Status200_OnePageOfTheNeighbours(*page),
            Neighbours::BadCursor => {
                Response::Status400_TheCursorIsNotOneThatThisListGave(error_body(
                    "invalid_request",
                    "The request is not valid: the cursor is not one that this list gave.",
                ))
            }
            Neighbours::NoSoftware => {
                Response::Status404_NoSoftwareInScopeHasTheDigestUnderThisName(error_body(
                    "not_found",
                    "No software in scope has this digest under this name, so its packages and its copies are not known.",
                ))
            }
            Neighbours::NoNode => Response::Status422_TheNodeHasNeitherForm(error_body(
                "invalid_identifier",
                "The node must be software:<name>@<digest> or place:<cluster>/<namespace>/<kind>/<workload>, and only software has packages.",
            )),
        })
    }
}

//! Self-service resource access uses verified employee identity, never the management key.
#![allow(clippy::unused_async, clippy::unused_async_trait_impl)] // Axum handlers return futures.
use std::{collections::BTreeMap, sync::Arc};

use authguard_common::{
    config::AppConfigProperties,
    model::{
        AuthenticatedPrincipalContext, EntitlementConditionType, EntitlementDefinition,
        EntitlementGrant, EntitlementRequest,
    },
    utils::{parse_id, tls::client_trust},
};
use axum::{
    extract::{Path, Query, Request, State},
    http::{header, HeaderMap, Method, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
    Extension, Json, Router,
};
use serde::{Deserialize, Serialize};

use crate::handler::entitlements::{EntitlementError, Entitlements};

#[derive(Clone)]
struct IdentityVerifier {
    client: reqwest::Client,
    session_url: String,
    service: Arc<Entitlements>,
}

#[derive(Clone)]
struct Actor {
    id: String,
    name: String,
    approver: bool,
}

#[derive(Deserialize)]
struct Session {
    principal: AuthenticatedPrincipalContext,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ApplicationRequest {
    resource_urn: String,
    reason: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Decision {
    approved: bool,
    #[serde(default)]
    note: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GrantRequest {
    principal_id: String,
    resource_urn: String,
}

#[derive(Deserialize)]
struct PageQuery {
    before_id: Option<String>,
    #[serde(default = "PageQuery::default_limit")]
    limit: u32,
}
impl PageQuery {
    const fn default_limit() -> u32 {
        50
    }
    fn validate(&self) -> Result<(), EntitlementError> {
        if !(1..=100).contains(&self.limit)
            || self.before_id.as_deref().is_some_and(|id| parse_id(id).is_err())
        {
            return Err(EntitlementError::Invalid("invalid request cursor or limit"));
        }
        Ok(())
    }
}

#[derive(Serialize)]
struct RequestPage {
    items: Vec<RequestSummary>,
    next_cursor: Option<String>,
}

#[derive(Serialize)]
struct RequestSummary {
    #[serde(flatten)]
    request: EntitlementRequest,
    principal_name: String,
}

#[derive(Serialize)]
struct CatalogResponse {
    service: String,
    entitlements: Vec<EntitlementDefinition>,
    condition_types: BTreeMap<String, EntitlementConditionType>,
}

#[derive(Serialize)]
struct ApproverSummary {
    principal_id: String,
    display_name: String,
    bootstrap: bool,
    granted_by: String,
    created_at: i64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ApproverRequest {
    principal_id: String,
}

pub struct EntitlementRoutes;
impl EntitlementRoutes {
    /// Composes the employee APIs against `AuthN`'s existing session endpoint.
    ///
    /// # Errors
    /// Rejects invalid TLS trust or a non-HTTPS canonical issuer.
    pub fn router(
        service: Arc<Entitlements>,
        config: &AppConfigProperties,
    ) -> anyhow::Result<Router> {
        let session_url =
            format!("{}/auth/session", config.authn.canonical.token.issuer.trim_end_matches('/'));
        let url = reqwest::Url::parse(&session_url)?;
        anyhow::ensure!(
            url.scheme() == "https" && url.host_str().is_some(),
            "entitlements require an HTTPS AuthN issuer"
        );
        let client = client_trust(reqwest::Client::builder(), Some(&service.config.tls))?
            .redirect(reqwest::redirect::Policy::none())
            .timeout(service.config.request_timeout)
            .build()?;
        let verifier = IdentityVerifier { client, session_url, service: service.clone() };
        Ok(Router::new()
            .route("/api/v1/entitlements/me", get(Self::me))
            .route("/api/v1/entitlements/catalog", get(Self::catalog))
            .route("/api/v1/entitlements/requests", get(Self::requests).post(Self::apply))
            .route("/api/v1/entitlements/requests/{id}", get(Self::request).delete(Self::cancel))
            .route("/api/v1/entitlements/requests/{id}/decision", post(Self::decide))
            .route("/api/v1/entitlements/approvals", get(Self::approvals))
            .route("/api/v1/entitlements/grants", get(Self::grants).post(Self::grant))
            .route("/api/v1/entitlements/grants/{id}", axum::routing::delete(Self::revoke))
            .route("/api/v1/entitlements/managed-grants", get(Self::managed_grants))
            .route("/api/v1/entitlements/approvers", get(Self::approvers).post(Self::add_approver))
            .route(
                "/api/v1/entitlements/approvers/{principal_id}",
                axum::routing::delete(Self::remove_approver),
            )
            .with_state(service)
            .route_layer(middleware::from_fn_with_state(verifier, IdentityVerifier::authenticate)))
    }

    async fn me(Extension(actor): Extension<Actor>) -> Json<serde_json::Value> {
        Json(
            serde_json::json!({"principal_id":actor.id,"display_name":actor.name,"is_approver":actor.approver}),
        )
    }

    async fn catalog(State(service): State<Arc<Entitlements>>) -> Json<CatalogResponse> {
        Json(CatalogResponse {
            service: service.definitions.service.clone(),
            entitlements: service.definitions.entitlements.clone(),
            condition_types: (*service.condition_types).clone(),
        })
    }

    async fn grants(
        State(service): State<Arc<Entitlements>>,
        Extension(actor): Extension<Actor>,
    ) -> Result<Json<Vec<EntitlementGrant>>, EntitlementError> {
        Ok(Json(service.active_grants(&actor.id).await?))
    }

    async fn managed_grants(
        State(service): State<Arc<Entitlements>>,
        Extension(actor): Extension<Actor>,
    ) -> Result<Json<Vec<EntitlementGrant>>, EntitlementError> {
        require_approver(&actor)?;
        Ok(Json(service.repository.grants(None).await.map_err(Entitlements::storage)?))
    }

    async fn approvers(
        State(service): State<Arc<Entitlements>>,
        Extension(actor): Extension<Actor>,
    ) -> Result<Json<Vec<ApproverSummary>>, EntitlementError> {
        require_approver(&actor)?;
        let listed = service.approvers().await?;
        let ids =
            listed.iter().map(|(approver, _)| approver.principal_id.clone()).collect::<Vec<_>>();
        let principals =
            service.principals.find_by_ids(&ids).await.map_err(Entitlements::storage)?;
        Ok(Json(
            listed
                .into_iter()
                .map(|(approver, bootstrap)| ApproverSummary {
                    display_name: principals
                        .iter()
                        .find(|principal| principal.id == approver.principal_id)
                        .map(|principal| principal.display_name.clone())
                        .unwrap_or_default(),
                    principal_id: approver.principal_id,
                    bootstrap,
                    granted_by: approver.granted_by,
                    created_at: approver.created_at,
                })
                .collect(),
        ))
    }

    async fn add_approver(
        State(service): State<Arc<Entitlements>>,
        Extension(actor): Extension<Actor>,
        Json(body): Json<ApproverRequest>,
    ) -> Result<impl IntoResponse, EntitlementError> {
        require_approver(&actor)?;
        valid_id(&body.principal_id)?;
        let approver = service.add_approver(&actor.id, &body.principal_id).await?;
        Ok((StatusCode::CREATED, Json(approver)))
    }

    async fn remove_approver(
        State(service): State<Arc<Entitlements>>,
        Extension(actor): Extension<Actor>,
        Path(principal_id): Path<String>,
    ) -> Result<StatusCode, EntitlementError> {
        require_approver(&actor)?;
        valid_id(&principal_id)?;
        service.remove_approver(&actor.id, &principal_id).await?;
        Ok(StatusCode::NO_CONTENT)
    }

    async fn requests(
        State(service): State<Arc<Entitlements>>,
        Extension(actor): Extension<Actor>,
        Query(page): Query<PageQuery>,
    ) -> Result<Json<RequestPage>, EntitlementError> {
        Self::page(&service, Some(&actor.id), false, page).await
    }

    async fn approvals(
        State(service): State<Arc<Entitlements>>,
        Extension(actor): Extension<Actor>,
        Query(page): Query<PageQuery>,
    ) -> Result<Json<RequestPage>, EntitlementError> {
        require_approver(&actor)?;
        Self::page(&service, None, true, page).await
    }

    async fn page(
        service: &Entitlements,
        principal: Option<&str>,
        pending: bool,
        page: PageQuery,
    ) -> Result<Json<RequestPage>, EntitlementError> {
        page.validate()?;
        let items = service
            .repository
            .requests(principal, pending, page.before_id.as_deref(), page.limit)
            .await
            .map_err(Entitlements::storage)?;
        let next_cursor = (items.len() == page.limit as usize)
            .then(|| items.last().expect("nonempty page").id.clone());
        let ids = items.iter().map(|item| item.principal_id.clone()).collect::<Vec<_>>();
        let principals =
            service.principals.find_by_ids(&ids).await.map_err(Entitlements::storage)?;
        let items = items
            .into_iter()
            .map(|request| {
                let principal_name = principals
                    .iter()
                    .find(|principal| principal.id == request.principal_id)
                    .map(|principal| principal.display_name.clone())
                    .unwrap_or_default();
                RequestSummary { request, principal_name }
            })
            .collect();
        Ok(Json(RequestPage { items, next_cursor }))
    }

    async fn request(
        State(service): State<Arc<Entitlements>>,
        Extension(actor): Extension<Actor>,
        Path(id): Path<String>,
    ) -> Result<Json<EntitlementRequest>, EntitlementError> {
        valid_id(&id)?;
        let record = service
            .repository
            .request(&id)
            .await
            .map_err(Entitlements::storage)?
            .filter(|record| actor.approver || record.principal_id == actor.id)
            .ok_or(EntitlementError::NotFound)?;
        Ok(Json(record))
    }

    async fn apply(
        State(service): State<Arc<Entitlements>>,
        Extension(actor): Extension<Actor>,
        Json(body): Json<ApplicationRequest>,
    ) -> Result<impl IntoResponse, EntitlementError> {
        Ok((
            StatusCode::CREATED,
            Json(service.request(&actor.id, &body.resource_urn, &body.reason).await?),
        ))
    }

    async fn decide(
        State(service): State<Arc<Entitlements>>,
        Extension(actor): Extension<Actor>,
        Path(id): Path<String>,
        Json(body): Json<Decision>,
    ) -> Result<Json<EntitlementRequest>, EntitlementError> {
        valid_id(&id)?;
        Ok(Json(service.decide(&actor.id, &id, body.approved, &body.note).await?))
    }

    async fn cancel(
        State(service): State<Arc<Entitlements>>,
        Extension(actor): Extension<Actor>,
        Path(id): Path<String>,
    ) -> Result<StatusCode, EntitlementError> {
        valid_id(&id)?;
        if !service.repository.cancel(&id, &actor.id, now()).await.map_err(Entitlements::storage)? {
            return Err(EntitlementError::Conflict);
        }
        tracing::info!(event="authguard.entitlements.cancelled",request_id=%id,principal_id=%actor.id,"resource request withdrawn");
        Ok(StatusCode::NO_CONTENT)
    }

    async fn grant(
        State(service): State<Arc<Entitlements>>,
        Extension(actor): Extension<Actor>,
        Json(body): Json<GrantRequest>,
    ) -> Result<impl IntoResponse, EntitlementError> {
        valid_id(&body.principal_id)?;
        Ok((
            StatusCode::CREATED,
            Json(service.grant(&actor.id, &body.principal_id, &body.resource_urn).await?),
        ))
    }

    async fn revoke(
        State(service): State<Arc<Entitlements>>,
        Extension(actor): Extension<Actor>,
        Path(id): Path<String>,
    ) -> Result<StatusCode, EntitlementError> {
        require_approver(&actor)?;
        valid_id(&id)?;
        if !service.repository.revoke(&id, &actor.id, now()).await.map_err(Entitlements::storage)? {
            return Err(EntitlementError::NotFound);
        }
        tracing::info!(event="authguard.entitlements.revoked",grant_id=%id,reviewer_id=%actor.id,"resource entitlement revoked");
        Ok(StatusCode::NO_CONTENT)
    }
}

impl IdentityVerifier {
    async fn authenticate(
        State(verifier): State<Self>,
        mut request: Request,
        next: Next,
    ) -> Response {
        let headers = request.headers();
        let mut lookup = verifier.client.get(&verifier.session_url);
        if let Some(authorization) = headers.get(header::AUTHORIZATION) {
            lookup = lookup.header(header::AUTHORIZATION, authorization);
        } else {
            if !matches!(*request.method(), Method::GET | Method::HEAD)
                && !same_origin(
                    headers,
                    request.uri().authority().map(axum::http::uri::Authority::as_str),
                )
            {
                return EntitlementError::Forbidden.into_response();
            }
            let cookie = headers
                .get(header::COOKIE)
                .and_then(|value| value.to_str().ok())
                .and_then(|value| {
                    value
                        .split(';')
                        .map(str::trim)
                        .find(|part| part.starts_with("authguard_token="))
                });
            let Some(cookie) = cookie else {
                return unauthorized();
            };
            lookup = lookup.header(header::COOKIE, cookie);
        }
        let result = match lookup.send().await {
            Ok(result) if result.status().is_success() => result,
            Ok(result) if result.status().is_client_error() => return unauthorized(),
            _ => return EntitlementError::Unavailable.into_response(),
        };
        let Ok(session) = result.json::<Session>().await else {
            return EntitlementError::Unavailable.into_response();
        };
        let principal = match verifier.service.require_user(&session.principal.principal_id).await {
            Ok(principal) => principal,
            Err(error) => return error.into_response(),
        };
        let approver = match verifier.service.is_approver(&principal.id).await {
            Ok(approver) => approver,
            Err(error) => return error.into_response(),
        };
        request.extensions_mut().insert(Actor {
            approver,
            id: principal.id,
            name: principal.display_name,
        });
        let mut response = next.run(request).await;
        response
            .headers_mut()
            .insert(header::CACHE_CONTROL, axum::http::HeaderValue::from_static("no-store"));
        response
    }
}

fn same_origin(headers: &HeaderMap, authority: Option<&str>) -> bool {
    let origin = headers
        .get(header::ORIGIN)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| reqwest::Url::parse(value).ok());
    let host = headers
        .get(header::HOST)
        .and_then(|value| value.to_str().ok())
        .or(authority)
        .and_then(|value| reqwest::Url::parse(&format!("https://{value}")).ok());
    origin.zip(host).is_some_and(|(origin, host)| {
        origin.scheme() == "https" && origin.origin() == host.origin()
    })
}
fn valid_id(id: &str) -> Result<(), EntitlementError> {
    parse_id(id)
        .map(|_| ())
        .map_err(|_| EntitlementError::Invalid("invalid entitlement identifier"))
}
fn require_approver(actor: &Actor) -> Result<(), EntitlementError> {
    if actor.approver {
        Ok(())
    } else {
        Err(EntitlementError::Forbidden)
    }
}
fn now() -> i64 {
    i64::try_from(authguard_common::epoch_seconds()).expect("current Unix time fits an i64")
}
fn unauthorized() -> Response {
    (StatusCode::UNAUTHORIZED,[(header::WWW_AUTHENTICATE,"Bearer realm=\"authguard-entitlements\"")],Json(serde_json::json!({"code":"invalid_identity","message":"employee authentication is required"}))).into_response()
}
impl IntoResponse for EntitlementError {
    fn into_response(self) -> Response {
        let (status, code) = match self {
            Self::Invalid(_) => (StatusCode::BAD_REQUEST, "entitlement_invalid"),
            Self::NotFound => (StatusCode::NOT_FOUND, "entitlement_not_found"),
            Self::Forbidden => (StatusCode::FORBIDDEN, "entitlement_forbidden"),
            Self::Conflict => (StatusCode::CONFLICT, "entitlement_conflict"),
            Self::Unavailable => (StatusCode::SERVICE_UNAVAILABLE, "entitlement_unavailable"),
        };
        (status, Json(serde_json::json!({"code":code,"message":self.to_string()}))).into_response()
    }
}

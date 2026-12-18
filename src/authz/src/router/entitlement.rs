//! Self-service resource access uses verified employee identity, never the management key.
#![allow(clippy::unused_async, clippy::unused_async_trait_impl)] // Axum handlers return futures.
use std::sync::Arc;

use authguard_common::{
    config::AppConfigProperties,
    model::{
        AuthenticatedPrincipalContext, BindingRestriction, EntitlementConditions, EntitlementGrant,
        EntitlementRequest,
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

use super::ApiAuthenticator;
use crate::handler::entitlement::{ApprovalTarget, Entitlement, EntitlementError, PolicySelector};

#[derive(Clone)]
struct IdentityVerifier {
    client: reqwest::Client,
    session_url: String,
    service: Arc<Entitlement>,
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
    project: Option<String>,
    service: Option<String>,
    scope: Option<String>,
    role_id: Option<String>,
    reason: String,
    duration_seconds: Option<u32>,
    resource_urn: Option<String>,
    #[serde(default)]
    conditions: EntitlementConditions,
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
    project: Option<String>,
    service: Option<String>,
    scope: String,
    expires_at: Option<i64>,
    resource_urn: Option<String>,
    #[serde(default)]
    conditions: EntitlementConditions,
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
    requestable_roles: Vec<authguard_common::model::role::PublishedRole>,
    entitlement: Vec<authguard_common::model::policy::PolicyDefinition>,
    project_requests:
        std::collections::BTreeMap<String, authguard_common::model::policy::PolicyRequestConfig>,
}

#[derive(Serialize)]
struct ApproverSummary {
    #[serde(flatten)]
    delegation: authguard_common::model::EntitlementApprover,
    display_name: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ApproverRequest {
    principal_id: String,
    project: String,
    expires_at: Option<i64>,
    policy_id: Option<String>,
    role_id: Option<String>,
    resource_urn: Option<String>,
}

#[derive(Deserialize)]
struct ApproverProject {
    project: String,
    delegation_id: Option<String>,
}

pub struct EntitlementRoutes;
impl EntitlementRoutes {
    /// Composes the employee APIs against `AuthN`'s existing session endpoint.
    ///
    /// # Errors
    /// Rejects invalid TLS trust or a non-HTTPS canonical issuer.
    pub fn router(
        service: Arc<Entitlement>,
        config: &AppConfigProperties,
    ) -> anyhow::Result<Router> {
        let session_url =
            format!("{}/auth/session", config.authn.canonical.token.issuer.trim_end_matches('/'));
        let url = reqwest::Url::parse(&session_url)?;
        anyhow::ensure!(
            url.scheme() == "https" && url.host_str().is_some(),
            "entitlement require an HTTPS AuthN issuer"
        );
        let client = client_trust(reqwest::Client::builder(), Some(&service.config.tls))?
            .redirect(reqwest::redirect::Policy::none())
            .timeout(service.config.request_timeout)
            .build()?;
        let verifier = IdentityVerifier { client, session_url, service: service.clone() };
        let employee = Router::new()
            .route("/api/v1/entitlement/me", get(Self::me))
            .route("/api/v1/entitlement/catalog", get(Self::catalog))
            .route("/api/v1/entitlement/requests", get(Self::requests).post(Self::apply))
            .route("/api/v1/entitlement/requests/{id}", get(Self::request).delete(Self::cancel))
            .route("/api/v1/entitlement/requests/{id}/decision", post(Self::decide))
            .route("/api/v1/entitlement/approvals", get(Self::approvals))
            .route("/api/v1/entitlement/grants", get(Self::grants))
            .with_state(service.clone())
            .route_layer(middleware::from_fn_with_state(verifier, IdentityVerifier::authenticate));
        let management = Router::new()
            .route("/api/v1/entitlement/grants", post(Self::grant))
            .route("/api/v1/entitlement/grants/{id}", axum::routing::delete(Self::revoke))
            .route("/api/v1/entitlement/managed-grants", get(Self::managed_grants))
            .route("/api/v1/entitlement/approvers", get(Self::approvers).post(Self::add_approver))
            .route(
                "/api/v1/entitlement/approvers/{principal_id}",
                axum::routing::delete(Self::remove_approver),
            )
            .with_state(service)
            .route_layer(middleware::from_fn_with_state(
                ApiAuthenticator::new(Some(config.server.authz.api_key.clone())),
                ApiAuthenticator::authenticate,
            ));
        Ok(employee.merge(management))
    }

    async fn me(Extension(actor): Extension<Actor>) -> Json<serde_json::Value> {
        Json(
            serde_json::json!({"principal_id":actor.id,"display_name":actor.name,"is_approver":actor.approver}),
        )
    }

    async fn catalog(
        State(service): State<Arc<Entitlement>>,
    ) -> Result<Json<CatalogResponse>, EntitlementError> {
        let mut entitlement = service.catalog().await?;
        if entitlement
            .iter()
            .any(|policy| policy.route().is_ok_and(|route| route.service != "authguard"))
        {
            entitlement
                .retain(|policy| policy.route().is_ok_and(|route| route.service != "authguard"));
        }
        entitlement.retain(|policy| {
            policy.active
                && policy
                    .statements
                    .iter()
                    .any(|statement| statement.effect == authguard_common::model::Effect::Allow)
        });
        let project_requests =
            service.repository.project_requests().await.map_err(Entitlement::storage)?;
        let requestable_roles =
            service.repository.requestable_roles().await.map_err(Entitlement::storage)?;
        let service = entitlement
            .first()
            .and_then(|policy| policy.route().ok())
            .map_or_else(String::new, |route| route.service.to_owned());
        Ok(Json(CatalogResponse { service, requestable_roles, entitlement, project_requests }))
    }

    async fn grants(
        State(service): State<Arc<Entitlement>>,
        Extension(actor): Extension<Actor>,
    ) -> Result<Json<Vec<EntitlementGrant>>, EntitlementError> {
        Ok(Json(service.active_grants(&actor.id).await?))
    }

    async fn managed_grants(
        State(service): State<Arc<Entitlement>>,
    ) -> Result<Json<Vec<EntitlementGrant>>, EntitlementError> {
        Ok(Json(service.repository.grants(None).await.map_err(Entitlement::storage)?))
    }

    async fn approvers(
        State(service): State<Arc<Entitlement>>,
    ) -> Result<Json<Vec<ApproverSummary>>, EntitlementError> {
        let listed = service.approvers().await?;
        let ids = listed.iter().map(|approver| approver.principal_id.clone()).collect::<Vec<_>>();
        let principals =
            service.principals.find_by_ids(&ids).await.map_err(Entitlement::storage)?;
        Ok(Json(
            listed
                .into_iter()
                .map(|approver| ApproverSummary {
                    display_name: principals
                        .iter()
                        .find(|principal| principal.id == approver.principal_id)
                        .map(|principal| principal.display_name.clone())
                        .unwrap_or_default(),
                    delegation: approver,
                })
                .collect(),
        ))
    }

    async fn add_approver(
        State(service): State<Arc<Entitlement>>,
        Json(body): Json<ApproverRequest>,
    ) -> Result<impl IntoResponse, EntitlementError> {
        valid_id(&body.principal_id)?;
        let approver = service
            .add_approver(
                &body.principal_id,
                &body.project,
                body.expires_at,
                ApprovalTarget {
                    policy_id: body.policy_id,
                    role_id: body.role_id,
                    resource_urn: body.resource_urn,
                },
            )
            .await?;
        Ok((StatusCode::CREATED, Json(approver)))
    }

    async fn remove_approver(
        State(service): State<Arc<Entitlement>>,
        Path(principal_id): Path<String>,
        Query(query): Query<ApproverProject>,
    ) -> Result<StatusCode, EntitlementError> {
        valid_id(&principal_id)?;
        if let Some(id) = &query.delegation_id {
            valid_id(id)?;
        }
        service
            .remove_approver(&principal_id, &query.project, query.delegation_id.as_deref())
            .await?;
        Ok(StatusCode::NO_CONTENT)
    }

    async fn requests(
        State(service): State<Arc<Entitlement>>,
        Extension(actor): Extension<Actor>,
        Query(page): Query<PageQuery>,
    ) -> Result<Json<RequestPage>, EntitlementError> {
        Self::page(&service, Some(&actor.id), None, false, page).await
    }

    async fn approvals(
        State(service): State<Arc<Entitlement>>,
        Extension(actor): Extension<Actor>,
        Query(page): Query<PageQuery>,
    ) -> Result<Json<RequestPage>, EntitlementError> {
        require_approver(&actor)?;
        Self::page(&service, None, Some(&actor.id), true, page).await
    }

    async fn page(
        service: &Entitlement,
        principal: Option<&str>,
        reviewer: Option<&str>,
        pending: bool,
        page: PageQuery,
    ) -> Result<Json<RequestPage>, EntitlementError> {
        page.validate()?;
        let delegations = match reviewer {
            Some(id) => {
                service.repository.approvers(Some(id)).await.map_err(Entitlement::storage)?
            }
            None => Vec::new(),
        };
        let mut items = Vec::new();
        let mut before = page.before_id;
        while items.len() < page.limit as usize {
            let batch = service
                .repository
                .requests(principal, reviewer, pending, before.as_deref(), page.limit)
                .await
                .map_err(Entitlement::storage)?;
            before = batch.last().map(|request| request.id.clone());
            let exhausted = batch.len() < page.limit as usize;
            items.extend(
                batch
                    .into_iter()
                    .filter(|request| {
                        reviewer.is_none()
                            || delegations.iter().any(|delegation| delegation.covers(request))
                    })
                    .take(page.limit as usize - items.len()),
            );
            if exhausted {
                break;
            }
        }
        let next_cursor = (items.len() == page.limit as usize)
            .then(|| items.last().expect("nonempty page").id.clone());
        let ids = items.iter().map(|item| item.principal_id.clone()).collect::<Vec<_>>();
        let principals =
            service.principals.find_by_ids(&ids).await.map_err(Entitlement::storage)?;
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
        State(service): State<Arc<Entitlement>>,
        Extension(actor): Extension<Actor>,
        Path(id): Path<String>,
    ) -> Result<Json<EntitlementRequest>, EntitlementError> {
        valid_id(&id)?;
        let record = service
            .repository
            .request(&id)
            .await
            .map_err(Entitlement::storage)?
            .ok_or(EntitlementError::NotFound)?;
        if record.principal_id != actor.id {
            let delegations = service
                .repository
                .approvers(Some(&actor.id))
                .await
                .map_err(Entitlement::storage)?;
            if !delegations.iter().any(|delegation| delegation.covers(&record)) {
                return Err(EntitlementError::NotFound);
            }
        }
        Ok(Json(record))
    }

    async fn apply(
        State(service): State<Arc<Entitlement>>,
        Extension(actor): Extension<Actor>,
        Json(body): Json<ApplicationRequest>,
    ) -> Result<impl IntoResponse, EntitlementError> {
        if let Some(id) = &body.role_id {
            valid_id(id)?;
        }
        Ok((
            StatusCode::CREATED,
            Json(
                service
                    .request(
                        &actor.id,
                        PolicySelector {
                            project: body.project.as_deref(),
                            service: body.service.as_deref(),
                            scope: body.scope.as_deref().unwrap_or_default(),
                            role_id: body.role_id.as_deref(),
                        },
                        &body.reason,
                        body.duration_seconds,
                        BindingRestriction {
                            resource_urn: body.resource_urn,
                            conditions: body.conditions,
                        },
                    )
                    .await?,
            ),
        ))
    }

    async fn decide(
        State(service): State<Arc<Entitlement>>,
        Extension(actor): Extension<Actor>,
        Path(id): Path<String>,
        Json(body): Json<Decision>,
    ) -> Result<Json<EntitlementRequest>, EntitlementError> {
        valid_id(&id)?;
        Ok(Json(service.decide(&actor.id, &id, body.approved, &body.note).await?))
    }

    async fn cancel(
        State(service): State<Arc<Entitlement>>,
        Extension(actor): Extension<Actor>,
        Path(id): Path<String>,
    ) -> Result<StatusCode, EntitlementError> {
        valid_id(&id)?;
        if !service.repository.cancel(&id, &actor.id, now()).await.map_err(Entitlement::storage)? {
            return Err(EntitlementError::Conflict);
        }
        tracing::info!(event="authguard.entitlement.cancelled",request_id=%id,principal_id=%actor.id,"resource request withdrawn");
        Ok(StatusCode::NO_CONTENT)
    }

    async fn grant(
        State(service): State<Arc<Entitlement>>,
        Json(body): Json<GrantRequest>,
    ) -> Result<impl IntoResponse, EntitlementError> {
        valid_id(&body.principal_id)?;
        Ok((
            StatusCode::CREATED,
            Json(
                service
                    .grant(
                        &body.principal_id,
                        PolicySelector {
                            project: body.project.as_deref(),
                            service: body.service.as_deref(),
                            scope: &body.scope,
                            role_id: None,
                        },
                        BindingRestriction {
                            resource_urn: body.resource_urn,
                            conditions: body.conditions,
                        },
                        body.expires_at,
                    )
                    .await?,
            ),
        ))
    }

    async fn revoke(
        State(service): State<Arc<Entitlement>>,
        Path(id): Path<String>,
    ) -> Result<StatusCode, EntitlementError> {
        valid_id(&id)?;
        let actor = service.management_principal().await?;
        if !service.repository.revoke(&id, &actor.id, now()).await.map_err(Entitlement::storage)? {
            return Err(EntitlementError::NotFound);
        }
        tracing::info!(event="authguard.entitlement.revoked",grant_id=%id,reviewer_id=%actor.id,"resource entitlement revoked");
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
    chrono::Utc::now().timestamp_millis()
}
fn unauthorized() -> Response {
    (StatusCode::UNAUTHORIZED,[(header::WWW_AUTHENTICATE,"Bearer realm=\"authguard-entitlement\"")],Json(serde_json::json!({"code":"invalid_identity","message":"employee authentication is required"}))).into_response()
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

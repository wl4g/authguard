//! Self-service resource access uses verified employee identity, never the management key.
#![allow(clippy::unused_async, clippy::unused_async_trait_impl)] // Axum handlers return futures.
use std::sync::Arc;

use anyhow::Context as _;
use authguard_common::{
    config::AppConfigProperties,
    model::{
        identity::access_token_with_cookie, BindingRestriction, PolicyBinding,
        PolicyBindingRequest, PolicyConditions, PrincipalKind,
    },
    utils::{
        jwt::{canonical_public_key, verify_canonical_token},
        key_material::material_bytes,
        parse_id,
    },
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
use crate::handler::policy_access::{
    ApprovalTarget, PolicyAccess, PolicyAccessError, PolicySelector,
};

#[derive(Clone)]
struct IdentityVerifier {
    public_key: String,
    issuer: String,
    audiences: Vec<String>,
    access_cookie: String,
    realm: String,
    service: Arc<PolicyAccess>,
}

#[derive(Clone)]
struct Actor {
    id: String,
    name: String,
    approver: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ApplicationRequest {
    service: Option<String>,
    scope: Option<String>,
    role_id: Option<String>,
    reason: String,
    duration_seconds: Option<u32>,
    resource_urn: Option<String>,
    #[serde(default)]
    conditions: PolicyConditions,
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
    service: Option<String>,
    scope: String,
    expires_at: Option<i64>,
    resource_urn: Option<String>,
    #[serde(default)]
    conditions: PolicyConditions,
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
    fn validate(&self) -> Result<(), PolicyAccessError> {
        if !(1..=100).contains(&self.limit)
            || self.before_id.as_deref().is_some_and(|id| parse_id(id).is_err())
        {
            return Err(PolicyAccessError::Invalid("invalid request cursor or limit"));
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
    request: PolicyBindingRequest,
    principal_name: String,
}

#[derive(Serialize)]
struct CatalogResponse {
    requestable_roles: Vec<authguard_common::model::role::PublishedRole>,
    policies: Vec<authguard_common::model::policy::PolicyDefinition>,
    request_config: authguard_common::model::policy::PolicyRequestConfig,
}

#[derive(Serialize)]
struct ApproverSummary {
    #[serde(flatten)]
    delegation: authguard_common::model::PolicyApprover,
    display_name: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ApproverRequest {
    principal_id: String,
    expires_at: Option<i64>,
    policy_id: Option<String>,
    role_id: Option<String>,
    resource_urn: Option<String>,
}

#[derive(Deserialize)]
struct ApproverQuery {
    delegation_id: Option<String>,
}

pub struct PolicyAccessRoutes;
impl PolicyAccessRoutes {
    /// Composes the employee APIs with local canonical JWT verification.
    ///
    /// # Errors
    /// Rejects missing or invalid canonical signing public key material.
    pub fn router(
        service: Arc<PolicyAccess>,
        config: &AppConfigProperties,
    ) -> anyhow::Result<Router> {
        let key = material_bytes(&service.config.public_key_base64)
            .context("decode authz.policy.public_key_base64")?
            .context("authz.policy.public_key_base64 is required")?;
        let public_key = canonical_public_key(std::str::from_utf8(&key)?)
            .context("load authz.policy.public_key_base64")?;
        let verifier = IdentityVerifier {
            public_key,
            issuer: config.authn.canonical.token.issuer.clone(),
            audiences: config.authn.canonical_access_audiences().map(str::to_owned).collect(),
            access_cookie: config.authn.canonical.http_params.access_cookie.clone(),
            realm: config.authn.canonical.http_params.policy_realm.clone(),
            service: service.clone(),
        };
        let employee = Router::new()
            .route("/api/v1/policy/me", get(Self::me))
            .route("/api/v1/policy/catalog", get(Self::catalog))
            .route("/api/v1/policy/requests", get(Self::requests).post(Self::apply))
            .route("/api/v1/policy/requests/{id}", get(Self::request).delete(Self::cancel))
            .route("/api/v1/policy/requests/{id}/decision", post(Self::decide))
            .route("/api/v1/policy/approvals", get(Self::approvals))
            .route("/api/v1/policy/grants", get(Self::grants))
            .with_state(service.clone())
            .route_layer(middleware::from_fn_with_state(verifier, IdentityVerifier::authenticate));
        let management = Router::new()
            .route("/api/v1/policy/grants", post(Self::grant))
            .route("/api/v1/policy/grants/{id}", axum::routing::delete(Self::revoke))
            .route("/api/v1/policy/managed-grants", get(Self::managed_grants))
            .route("/api/v1/policy/approvers", get(Self::approvers).post(Self::add_approver))
            .route(
                "/api/v1/policy/approvers/{principal_id}",
                axum::routing::delete(Self::remove_approver),
            )
            .with_state(service)
            .route_layer(middleware::from_fn_with_state(
                ApiAuthenticator::new(Some(config.server.authz.api_key.clone()))
                    .with_bearer_realm(&config.authn.canonical.http_params.api_realm),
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
        State(service): State<Arc<PolicyAccess>>,
    ) -> Result<Json<CatalogResponse>, PolicyAccessError> {
        let mut policies = service.catalog().await?;
        policies.retain(|policy| {
            policy.active
                && policy.route().is_ok_and(|route| route.service != "authguard")
                && policy
                    .statements
                    .iter()
                    .any(|statement| statement.effect == authguard_common::model::Effect::Allow)
        });
        let request_config = service.config.request_config.clone();
        let requestable_roles =
            service.repository.requestable_roles().await.map_err(PolicyAccess::storage)?;
        Ok(Json(CatalogResponse { requestable_roles, policies, request_config }))
    }

    async fn grants(
        State(service): State<Arc<PolicyAccess>>,
        Extension(actor): Extension<Actor>,
    ) -> Result<Json<Vec<PolicyBinding>>, PolicyAccessError> {
        Ok(Json(service.active_grants(&actor.id).await?))
    }

    async fn managed_grants(
        State(service): State<Arc<PolicyAccess>>,
    ) -> Result<Json<Vec<PolicyBinding>>, PolicyAccessError> {
        Ok(Json(service.repository.grants(None).await.map_err(PolicyAccess::storage)?))
    }

    async fn approvers(
        State(service): State<Arc<PolicyAccess>>,
    ) -> Result<Json<Vec<ApproverSummary>>, PolicyAccessError> {
        let listed = service.approvers().await?;
        let ids = listed.iter().map(|approver| approver.principal_id.clone()).collect::<Vec<_>>();
        let principals =
            service.principals.find_by_ids(&ids).await.map_err(PolicyAccess::storage)?;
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
        State(service): State<Arc<PolicyAccess>>,
        Json(body): Json<ApproverRequest>,
    ) -> Result<impl IntoResponse, PolicyAccessError> {
        valid_id(&body.principal_id)?;
        let approver = service
            .add_approver(
                &body.principal_id,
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
        State(service): State<Arc<PolicyAccess>>,
        Path(principal_id): Path<String>,
        Query(query): Query<ApproverQuery>,
    ) -> Result<StatusCode, PolicyAccessError> {
        valid_id(&principal_id)?;
        if let Some(id) = &query.delegation_id {
            valid_id(id)?;
        }
        service.remove_approver(&principal_id, query.delegation_id.as_deref()).await?;
        Ok(StatusCode::NO_CONTENT)
    }

    async fn requests(
        State(service): State<Arc<PolicyAccess>>,
        Extension(actor): Extension<Actor>,
        Query(page): Query<PageQuery>,
    ) -> Result<Json<RequestPage>, PolicyAccessError> {
        Self::page(&service, Some(&actor.id), None, false, page).await
    }

    async fn approvals(
        State(service): State<Arc<PolicyAccess>>,
        Extension(actor): Extension<Actor>,
        Query(page): Query<PageQuery>,
    ) -> Result<Json<RequestPage>, PolicyAccessError> {
        require_approver(&actor)?;
        Self::page(&service, None, Some(&actor.id), true, page).await
    }

    async fn page(
        service: &PolicyAccess,
        principal: Option<&str>,
        reviewer: Option<&str>,
        pending: bool,
        page: PageQuery,
    ) -> Result<Json<RequestPage>, PolicyAccessError> {
        page.validate()?;
        let delegations = match reviewer {
            Some(id) => {
                service.repository.approvers(Some(id)).await.map_err(PolicyAccess::storage)?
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
                .map_err(PolicyAccess::storage)?;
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
            service.principals.find_by_ids(&ids).await.map_err(PolicyAccess::storage)?;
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
        State(service): State<Arc<PolicyAccess>>,
        Extension(actor): Extension<Actor>,
        Path(id): Path<String>,
    ) -> Result<Json<PolicyBindingRequest>, PolicyAccessError> {
        valid_id(&id)?;
        let record = service
            .repository
            .request(&id)
            .await
            .map_err(PolicyAccess::storage)?
            .ok_or(PolicyAccessError::NotFound)?;
        if record.principal_id != actor.id {
            let delegations = service
                .repository
                .approvers(Some(&actor.id))
                .await
                .map_err(PolicyAccess::storage)?;
            if !delegations.iter().any(|delegation| delegation.covers(&record)) {
                return Err(PolicyAccessError::NotFound);
            }
        }
        Ok(Json(record))
    }

    async fn apply(
        State(service): State<Arc<PolicyAccess>>,
        Extension(actor): Extension<Actor>,
        Json(body): Json<ApplicationRequest>,
    ) -> Result<impl IntoResponse, PolicyAccessError> {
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
        State(service): State<Arc<PolicyAccess>>,
        Extension(actor): Extension<Actor>,
        Path(id): Path<String>,
        Json(body): Json<Decision>,
    ) -> Result<Json<PolicyBindingRequest>, PolicyAccessError> {
        valid_id(&id)?;
        Ok(Json(service.decide(&actor.id, &id, body.approved, &body.note).await?))
    }

    async fn cancel(
        State(service): State<Arc<PolicyAccess>>,
        Extension(actor): Extension<Actor>,
        Path(id): Path<String>,
    ) -> Result<StatusCode, PolicyAccessError> {
        valid_id(&id)?;
        if !service.repository.cancel(&id, &actor.id, now()).await.map_err(PolicyAccess::storage)? {
            return Err(PolicyAccessError::Conflict);
        }
        tracing::info!(event="authguard.policy.cancelled",request_id=%id,principal_id=%actor.id,"resource request withdrawn");
        Ok(StatusCode::NO_CONTENT)
    }

    async fn grant(
        State(service): State<Arc<PolicyAccess>>,
        Json(body): Json<GrantRequest>,
    ) -> Result<impl IntoResponse, PolicyAccessError> {
        valid_id(&body.principal_id)?;
        Ok((
            StatusCode::CREATED,
            Json(
                service
                    .grant(
                        &body.principal_id,
                        PolicySelector {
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
        State(service): State<Arc<PolicyAccess>>,
        Path(id): Path<String>,
    ) -> Result<StatusCode, PolicyAccessError> {
        valid_id(&id)?;
        let actor = service.management_principal().await?;
        if !service.repository.revoke(&id, &actor.id, now()).await.map_err(PolicyAccess::storage)? {
            return Err(PolicyAccessError::NotFound);
        }
        tracing::info!(event="authguard.policy.revoked",grant_id=%id,reviewer_id=%actor.id,"resource policies revoked");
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
        if !headers.contains_key(header::AUTHORIZATION)
            && !matches!(*request.method(), Method::GET | Method::HEAD)
            && !same_origin(
                headers,
                request.uri().authority().map(axum::http::uri::Authority::as_str),
            )
        {
            return PolicyAccessError::Forbidden.into_response();
        }
        let Some(token) = access_token_with_cookie(headers, &verifier.access_cookie) else {
            return verifier.unauthorized();
        };
        let Ok(session) = verify_canonical_token(
            &verifier.public_key,
            token,
            &verifier.issuer,
            verifier.audiences.iter().map(String::as_str),
            "access",
        ) else {
            return verifier.unauthorized();
        };
        if session.principal.kind != PrincipalKind::User {
            return verifier.unauthorized();
        }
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

    fn unauthorized(&self) -> Response {
        (
            StatusCode::UNAUTHORIZED,
            [(header::WWW_AUTHENTICATE, format!("Bearer realm=\"{}\"", self.realm))],
            Json(serde_json::json!({"code": "invalid_identity", "message": "employee authentication is required"})),
        )
            .into_response()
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
fn valid_id(id: &str) -> Result<(), PolicyAccessError> {
    parse_id(id).map(|_| ()).map_err(|_| PolicyAccessError::Invalid("invalid policy identifier"))
}
fn require_approver(actor: &Actor) -> Result<(), PolicyAccessError> {
    if actor.approver {
        Ok(())
    } else {
        Err(PolicyAccessError::Forbidden)
    }
}
fn now() -> i64 {
    chrono::Utc::now().timestamp_millis()
}
impl IntoResponse for PolicyAccessError {
    fn into_response(self) -> Response {
        let (status, code) = match self {
            Self::Invalid(_) => (StatusCode::BAD_REQUEST, "policy_invalid"),
            Self::NotFound => (StatusCode::NOT_FOUND, "policy_not_found"),
            Self::Forbidden => (StatusCode::FORBIDDEN, "policy_forbidden"),
            Self::Conflict => (StatusCode::CONFLICT, "policy_conflict"),
            Self::Unavailable => (StatusCode::SERVICE_UNAVAILABLE, "policy_unavailable"),
        };
        (status, Json(serde_json::json!({"code":code,"message":self.to_string()}))).into_response()
    }
}

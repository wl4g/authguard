//! Policy and role administration over the published IAM records.

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::handler::{AuthorizeRequest, PolicyHandler, PolicyHandlerError};
use authguard_common::model::policy::{PolicyManifest, PublishedPolicy};
use authguard_common::model::role::{PublishedRole, RoleDefinition, RoleGrantInput};

use super::ApiError;

pub struct PolicyRoutes(PolicyHandler);

#[derive(Default, Deserialize)]
struct CatalogQuery {
    #[serde(default)]
    published: bool,
    service: Option<String>,
}

impl PolicyRoutes {
    #[must_use]
    pub fn new(handler: PolicyHandler) -> Self {
        Self(handler)
    }

    pub fn router(self) -> Router {
        Router::new()
            .route(
                "/api/v1/policy",
                get(Self::policies).put(Self::import).delete(Self::disable_policies),
            )
            .route("/api/v1/bindings", axum::routing::put(Self::import_bindings))
            .route("/api/v1/actions", get(Self::actions).post(Self::create_action))
            .route(
                "/api/v1/actions/{id}",
                get(Self::action).put(Self::edit_action).delete(Self::disable_action),
            )
            .route("/api/v1/roles", get(Self::roles).post(Self::publish_role))
            .route(
                "/api/v1/roles/{id}",
                get(Self::role).put(Self::edit_role).delete(Self::disable_role),
            )
            .route("/api/v1/role-bindings", get(Self::bindings).post(Self::grant_role))
            .route(
                "/api/v1/role-bindings/{id}",
                get(Self::binding).put(Self::replace_binding).delete(Self::revoke_role),
            )
            .route("/api/v1/authorize", post(Self::authorize))
            .route("/api/v1/status", get(Self::status))
            .with_state(self.0)
    }

    async fn policies(
        State(handler): State<PolicyHandler>,
        Query(view): Query<CatalogQuery>,
    ) -> Result<Json<Value>, ApiFailure> {
        let policies = handler.published_definitions().await?;
        if view.published {
            return Ok(Json(json!({"policies": policies})));
        }
        let actions: Vec<_> = policies.iter().map(action_view).collect();
        Ok(Json(json!({
            "revision": handler.revision().await?,
            "policies": policies,
            "actions": actions,
            "roles": handler.published_roles().await?,
            "role_bindings": handler.published_role_bindings().await?
        })))
    }

    async fn import(
        State(handler): State<PolicyHandler>,
        Json(body): Json<Value>,
    ) -> Result<Json<PolicyManifest>, ApiFailure> {
        let manifest = decode_manifest(body)?;
        handler.import_policies(&manifest).await?;
        Ok(Json(manifest))
    }

    async fn import_bindings(
        State(handler): State<PolicyHandler>,
        Query(query): Query<CatalogQuery>,
        Json(body): Json<Value>,
    ) -> Result<StatusCode, ApiFailure> {
        let service =
            query.service.as_deref().ok_or_else(|| invalid("binding service is required"))?;
        handler.import_bindings(service, body).await?;
        Ok(StatusCode::NO_CONTENT)
    }

    async fn disable_policies(
        State(handler): State<PolicyHandler>,
        Query(query): Query<CatalogQuery>,
    ) -> Result<StatusCode, ApiFailure> {
        let Some(service) = query.service.as_deref() else {
            return Err(invalid("service is required to disable a policy catalog"));
        };
        if service == "authguard" {
            return Err(invalid("the system policy catalog is managed by its manifest"));
        }
        let entries = handler.published_definitions().await?;
        let policies = entries
            .into_iter()
            .filter_map(|entry| {
                let mut definition = entry.definition;
                let route = definition.route().ok()?;
                if !definition.active || route.service != service {
                    return None;
                }
                definition.active = false;
                Some(definition)
            })
            .collect::<Vec<_>>();
        if !policies.is_empty() {
            handler.import_policies(&PolicyManifest { policies }).await?;
        }
        Ok(StatusCode::NO_CONTENT)
    }

    async fn actions(State(handler): State<PolicyHandler>) -> Result<Json<Value>, ApiFailure> {
        let items =
            handler.published_definitions().await?.iter().map(action_view).collect::<Vec<_>>();
        Ok(Json(
            json!({"policy_revision": handler.revision().await?, "total": items.len(), "items": items}),
        ))
    }

    async fn action(
        State(handler): State<PolicyHandler>,
        Path(id): Path<String>,
    ) -> Result<Json<Value>, ApiFailure> {
        let record = find_policy(&handler, &id).await?;
        Ok(Json(
            json!({"policy_revision": handler.revision().await?, "resource": action_view(&record)}),
        ))
    }

    async fn create_action(
        State(handler): State<PolicyHandler>,
        Json(body): Json<Value>,
    ) -> Result<impl IntoResponse, ApiFailure> {
        let definition =
            serde_json::from_value(body).map_err(|error| invalid(error.to_string()))?;
        let manifest = PolicyManifest { policies: vec![definition] };
        handler.import_policies(&manifest).await?;
        Ok((StatusCode::CREATED, Json(manifest)))
    }

    async fn edit_action(
        State(handler): State<PolicyHandler>,
        Path(id): Path<String>,
        Json(body): Json<Value>,
    ) -> Result<Json<PolicyManifest>, ApiFailure> {
        let previous = find_policy(&handler, &id).await?.definition;
        let definition =
            serde_json::from_value(body).map_err(|error| invalid(error.to_string()))?;
        let manifest = PolicyManifest { policies: vec![definition] };
        let revised = &manifest.policies[0];
        if revised.scope != previous.scope
            || revised.urn != previous.urn
            || revised.method != previous.method
        {
            return Err(invalid("a policy revision must retain its scope, URN and method"));
        }
        handler.import_policies(&manifest).await?;
        Ok(Json(manifest))
    }

    async fn disable_action(
        State(handler): State<PolicyHandler>,
        Path(id): Path<String>,
    ) -> Result<StatusCode, ApiFailure> {
        let mut definition = find_policy(&handler, &id).await?.definition;
        definition.active = false;
        handler.import_policies(&PolicyManifest { policies: vec![definition] }).await?;
        Ok(StatusCode::NO_CONTENT)
    }

    async fn roles(
        State(handler): State<PolicyHandler>,
        Query(view): Query<CatalogQuery>,
    ) -> Result<Json<Value>, ApiFailure> {
        let roles = handler.published_roles().await?;
        if view.published {
            return Ok(Json(json!({"roles": roles})));
        }
        Ok(Json(
            json!({"policy_revision": handler.revision().await?, "total": roles.len(), "items": roles}),
        ))
    }

    async fn publish_role(
        State(handler): State<PolicyHandler>,
        Json(body): Json<RoleDefinition>,
    ) -> Result<(StatusCode, Json<PublishedRole>), ApiFailure> {
        Ok((StatusCode::CREATED, Json(handler.publish_role(&body).await?)))
    }

    async fn role(
        State(handler): State<PolicyHandler>,
        Path(id): Path<String>,
    ) -> Result<Json<Value>, ApiFailure> {
        Ok(Json(
            json!({"policy_revision": handler.revision().await?, "resource": find_role(&handler, &id).await?}),
        ))
    }

    async fn edit_role(
        State(handler): State<PolicyHandler>,
        Path(id): Path<String>,
        Json(body): Json<RoleDefinition>,
    ) -> Result<Json<PublishedRole>, ApiFailure> {
        let previous = find_role(&handler, &id).await?.definition;
        if previous.name != body.name {
            return Err(invalid("a role revision must retain its name"));
        }
        Ok(Json(handler.publish_role(&body).await?))
    }

    async fn disable_role(
        State(handler): State<PolicyHandler>,
        Path(id): Path<String>,
    ) -> Result<StatusCode, ApiFailure> {
        let mut definition = find_role(&handler, &id).await?.definition;
        definition.active = false;
        handler.publish_role(&definition).await?;
        Ok(StatusCode::NO_CONTENT)
    }

    async fn bindings(
        State(handler): State<PolicyHandler>,
        Query(view): Query<CatalogQuery>,
    ) -> Result<Json<Value>, ApiFailure> {
        let bindings = handler.published_role_bindings().await?;
        if view.published {
            return Ok(Json(json!({"role_bindings": bindings})));
        }
        Ok(Json(
            json!({"policy_revision": handler.revision().await?, "total": bindings.len(), "items": bindings}),
        ))
    }

    async fn grant_role(
        State(handler): State<PolicyHandler>,
        Json(body): Json<RoleGrantInput>,
    ) -> Result<impl IntoResponse, ApiFailure> {
        Ok((StatusCode::CREATED, Json(handler.grant_role(body).await?)))
    }

    async fn binding(
        State(handler): State<PolicyHandler>,
        Path(id): Path<String>,
    ) -> Result<Json<Value>, ApiFailure> {
        let binding = handler
            .published_role_bindings()
            .await?
            .into_iter()
            .find(|entry| entry.id == id)
            .ok_or_else(|| not_found("role binding", &id))?;
        Ok(Json(json!({"policy_revision": handler.revision().await?, "resource": binding})))
    }

    async fn replace_binding(
        State(handler): State<PolicyHandler>,
        Path(id): Path<String>,
        Json(body): Json<RoleGrantInput>,
    ) -> Result<Json<impl serde::Serialize>, ApiFailure> {
        Ok(Json(handler.replace_binding(&id, body).await?))
    }

    async fn revoke_role(
        State(handler): State<PolicyHandler>,
        Path(id): Path<String>,
    ) -> Result<StatusCode, ApiFailure> {
        handler.revoke_role(&id).await?;
        Ok(StatusCode::NO_CONTENT)
    }

    async fn authorize(
        State(handler): State<PolicyHandler>,
        Json(body): Json<AuthorizeRequest>,
    ) -> Result<impl IntoResponse, ApiFailure> {
        let decision = handler.authorize_request(body).await?;
        let status = if decision.allowed { StatusCode::OK } else { StatusCode::FORBIDDEN };
        Ok((status, Json(decision)))
    }

    async fn status(
        State(handler): State<PolicyHandler>,
    ) -> Result<Json<impl serde::Serialize>, ApiFailure> {
        Ok(Json(handler.status().await?))
    }
}

fn decode_manifest(body: Value) -> Result<PolicyManifest, ApiFailure> {
    PolicyHandler::parse_manifest(body).map_err(|error| invalid(error.to_string()))
}

async fn find_policy(handler: &PolicyHandler, id: &str) -> Result<PublishedPolicy, ApiFailure> {
    let mut records = handler.published_definitions().await?.into_iter();
    if authguard_common::utils::parse_id(id).is_ok() {
        return records.find(|entry| entry.id == id).ok_or_else(|| not_found("policy", id));
    }
    let mut candidates = records.filter(|entry| entry.definition.scope == id);
    let first = candidates.next().ok_or_else(|| not_found("policy", id))?;
    if candidates.next().is_some() {
        return Err(invalid("this scope has multiple published policies; supply the policy ID"));
    }
    Ok(first)
}

async fn find_role(handler: &PolicyHandler, id: &str) -> Result<PublishedRole, ApiFailure> {
    handler
        .published_roles()
        .await?
        .into_iter()
        .find(|entry| entry.id == id)
        .ok_or_else(|| not_found("role", id))
}

fn action_view(policy: &PublishedPolicy) -> Value {
    json!({"identifier": policy.definition.scope, "id": policy.id,
           "description": policy.definition.description, "definition": policy.definition})
}

struct ApiFailure(PolicyHandlerError);

impl From<PolicyHandlerError> for ApiFailure {
    fn from(error: PolicyHandlerError) -> Self {
        Self(error)
    }
}

impl IntoResponse for ApiFailure {
    fn into_response(self) -> Response {
        let (status, code) = match self.0 {
            PolicyHandlerError::NotFound { .. } => (StatusCode::NOT_FOUND, "resource_not_found"),
            PolicyHandlerError::AlreadyExists { .. } => (StatusCode::CONFLICT, "resource_exists"),
            PolicyHandlerError::AuthorizationPrincipalInactive(_) => {
                (StatusCode::FORBIDDEN, "principal_inactive")
            }
            PolicyHandlerError::Storage(_) => {
                (StatusCode::SERVICE_UNAVAILABLE, "storage_unavailable")
            }
            _ => (StatusCode::BAD_REQUEST, "invalid_policy_request"),
        };
        if let PolicyHandlerError::Storage(error) = &self.0 {
            tracing::error!(%error, "authorization catalog storage error");
            return (status, Json(ApiError::new(code, "authorization storage unavailable")))
                .into_response();
        }
        (status, Json(ApiError::new(code, self.0.to_string()))).into_response()
    }
}

fn invalid(message: impl Into<String>) -> ApiFailure {
    PolicyHandlerError::InvalidRequest(message.into()).into()
}

fn not_found(resource: &'static str, id: &str) -> ApiFailure {
    PolicyHandlerError::NotFound { resource, id: id.to_owned() }.into()
}

pub mod authorization;
mod invitation;
pub mod policy;
mod policy_access;
pub mod principal;
pub mod scim;

use std::sync::Arc;

use authguard_common::apm::metrics::AuthzMetrics;
use authguard_common::config::DEFAULT_API_REALM;
use axum::extract::{MatchedPath, Request, State};
use axum::http::header::{AUTHORIZATION, WWW_AUTHENTICATE};
use axum::http::StatusCode;
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};

use self::policy::PolicyRoutes;
use self::principal::PrincipalRoutes;
use self::scim::ScimRoutes;
use crate::handler::{PolicyHandler, PrincipalHandler, PrincipalHandlerError};

/// Authenticated composition of `AuthGuard`'s product APIs.
pub struct ApiRoutes {
    policy: PolicyHandler,
    principals: PrincipalHandler,
    authenticator: ApiAuthenticator,
    invitations: Option<crate::handler::invitation::InvitationHandler>,
    employee_apis: Option<Router>,
}

#[derive(Clone)]
pub struct ApiAuthenticator {
    token: Option<Arc<str>>,
    realm: Arc<str>,
}

#[derive(Clone)]
pub struct HttpMetrics {
    metrics: AuthzMetrics,
}

#[derive(Debug, serde::Serialize)]
struct ApiError {
    code: String,
    message: String,
}

impl ApiError {
    fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self { code: code.into(), message: message.into() }
    }
}

impl ApiAuthenticator {
    #[must_use]
    pub fn new(token: Option<String>) -> Self {
        Self {
            token: token.filter(|token| !token.is_empty()).map(Arc::from),
            realm: Arc::from(DEFAULT_API_REALM),
        }
    }

    #[must_use]
    pub fn with_bearer_realm(mut self, realm: &str) -> Self {
        self.realm = Arc::from(realm);
        self
    }

    pub async fn authenticate(
        State(authenticator): State<Self>,
        request: Request,
        next: Next,
    ) -> Response {
        let Some(expected) = authenticator.token.as_deref() else {
            tracing::warn!("rejected API request because its credential is not configured");
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(ApiError::new("api_disabled", "API credential is not configured")),
            )
                .into_response();
        };
        let provided = request
            .headers()
            .get(AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.strip_prefix("Bearer "));
        if !provided.is_some_and(|provided| {
            Self::constant_time_eq(provided.as_bytes(), expected.as_bytes())
        }) {
            tracing::warn!("rejected API request with invalid credentials");
            return (
                StatusCode::UNAUTHORIZED,
                [(WWW_AUTHENTICATE, format!("Bearer realm=\"{}\"", authenticator.realm))],
                Json(ApiError::new("invalid_api_token", "valid API bearer token required")),
            )
                .into_response();
        }
        next.run(request).await
    }

    fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
        if left.len() != right.len() {
            return false;
        }
        left.iter().zip(right).fold(0_u8, |difference, (left, right)| difference | left ^ right)
            == 0
    }
}

impl ApiRoutes {
    #[must_use]
    pub fn new(
        policy: PolicyHandler,
        principals: PrincipalHandler,
        api_token: Option<String>,
    ) -> Self {
        Self {
            policy,
            principals,
            authenticator: ApiAuthenticator::new(api_token),
            invitations: None,
            employee_apis: None,
        }
    }

    #[must_use]
    pub fn with_bearer_realm(mut self, realm: &str) -> Self {
        self.authenticator = self.authenticator.with_bearer_realm(realm);
        self
    }

    #[must_use]
    pub fn with_registration(
        mut self,
        config: &authguard_common::config::AppConfigProperties,
    ) -> Self {
        self.invitations =
            crate::handler::invitation::InvitationHandler::new(self.principals.clone(), config);
        self
    }

    pub fn router(self) -> Router {
        let mut routes = Self::local_administration(self.policy, self.principals);
        if let Some(handler) = self.invitations {
            routes = routes.merge(invitation::InvitationRoutes::router(handler));
        }
        let routes = routes.route_layer(middleware::from_fn_with_state(
            self.authenticator,
            ApiAuthenticator::authenticate,
        ));
        match self.employee_apis {
            Some(employee_apis) => routes.merge(employee_apis),
            None => routes,
        }
    }

    pub(crate) fn local_administration(
        policy: PolicyHandler,
        principals: PrincipalHandler,
    ) -> Router {
        PolicyRoutes::new(policy)
            .router()
            .merge(PrincipalRoutes::new(principals.clone()).router())
            .merge(ScimRoutes::new(principals).router())
    }

    #[must_use]
    pub fn with_employee_apis(mut self, routes: Option<Router>) -> Self {
        self.employee_apis = routes;
        self
    }
}

fn principal_error(error: &PrincipalHandlerError) -> Response {
    let (status, code) = match error {
        PrincipalHandlerError::NotFound(_) => (StatusCode::NOT_FOUND, "principal_not_found"),
        PrincipalHandlerError::Disabled(_) => (StatusCode::CONFLICT, "principal_disabled"),
        PrincipalHandlerError::KindMismatch(_) => (StatusCode::CONFLICT, "principal_kind_mismatch"),
        PrincipalHandlerError::Referenced(_) => {
            (StatusCode::CONFLICT, "principal_still_referenced")
        }
        PrincipalHandlerError::IdentityConflict => {
            (StatusCode::CONFLICT, "principal_identity_conflict")
        }
        PrincipalHandlerError::ProviderUnavailable => {
            (StatusCode::SERVICE_UNAVAILABLE, "principal_discovery_unavailable")
        }
        PrincipalHandlerError::Discovery(_) => {
            (StatusCode::BAD_GATEWAY, "principal_discovery_failed")
        }
        PrincipalHandlerError::Storage(_) => {
            (StatusCode::SERVICE_UNAVAILABLE, "principal_storage_unavailable")
        }
    };
    if matches!(error, PrincipalHandlerError::Storage(_)) {
        tracing::error!(
            authguard.principal.error_code = code,
            %error,
            "principal operation failed because storage is unavailable"
        );
    } else {
        tracing::warn!(
            authguard.principal.error_code = code,
            %error,
            "principal operation rejected"
        );
    }
    (status, Json(ApiError::new(code, error.to_string()))).into_response()
}

impl HttpMetrics {
    #[must_use]
    pub fn new(metrics: AuthzMetrics) -> Self {
        Self { metrics }
    }

    pub async fn observe(State(state): State<Self>, request: Request, next: Next) -> Response {
        let method = request.method().as_str().to_string();
        let route = request
            .extensions()
            .get::<MatchedPath>()
            .map_or_else(|| "unmatched".to_string(), |path| path.as_str().to_string());
        let response = next.run(request).await;
        state.metrics.record_http(&route, &method, response.status().as_u16());
        response
    }
}

pub use authorization::EnvoyAuthzRoutes;
pub use policy_access::PolicyAccessRoutes;

#[cfg(test)]
#[path = "../../tests/router/mod.rs"]
mod tests;

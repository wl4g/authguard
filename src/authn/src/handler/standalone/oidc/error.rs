use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::json;

pub(crate) struct OidcError {
    pub code: &'static str,
    pub description: &'static str,
    pub status: StatusCode,
    pub(super) challenge: Option<String>,
}

impl OidcError {
    #[allow(clippy::needless_pass_by_value)]
    pub(crate) fn client_authentication(error: crate::ProviderError) -> Self {
        if matches!(error, crate::ProviderError::Unavailable(_)) {
            Self::unavailable()
        } else {
            Self::client()
        }
    }

    pub fn request(description: &'static str) -> Self {
        Self {
            code: "invalid_request",
            description,
            status: StatusCode::BAD_REQUEST,
            challenge: None,
        }
    }
    pub fn grant() -> Self {
        Self {
            code: "invalid_grant",
            description: "The grant is invalid or expired",
            status: StatusCode::BAD_REQUEST,
            challenge: None,
        }
    }
    pub fn client() -> Self {
        Self {
            code: "invalid_client",
            description: "Client authentication failed",
            status: StatusCode::UNAUTHORIZED,
            challenge: None,
        }
    }
    pub fn unavailable() -> Self {
        Self {
            code: "temporarily_unavailable",
            description: "Authentication is temporarily unavailable",
            status: StatusCode::SERVICE_UNAVAILABLE,
            challenge: None,
        }
    }
    pub fn code(code: &'static str, description: &'static str) -> Self {
        Self { code, description, status: StatusCode::BAD_REQUEST, challenge: None }
    }

    pub(super) fn invalid_userinfo_token(realm: &str) -> Self {
        Self {
            code: "invalid_token",
            description: "A current user access token is required",
            status: StatusCode::UNAUTHORIZED,
            challenge: Some(format!("Bearer realm=\"{realm}\", error=\"invalid_token\"")),
        }
    }

    pub(super) fn userinfo_scope_required(realm: &str) -> Self {
        Self {
            code: "insufficient_scope",
            description: "The openid scope is required",
            status: StatusCode::FORBIDDEN,
            challenge: Some(format!(
                "Bearer realm=\"{realm}\", error=\"insufficient_scope\", scope=\"openid\""
            )),
        }
    }
}

impl IntoResponse for OidcError {
    fn into_response(self) -> Response {
        tracing::warn!(
            event = "authguard.authn.oidc.rejected",
            error_code = self.code,
            reason = self.description,
            "OIDC request rejected"
        );
        let mut response =
            (self.status, Json(json!({"error":self.code,"error_description":self.description})))
                .into_response();
        response.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        response.headers_mut().insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
        if let Some(challenge) = self.challenge.and_then(|value| HeaderValue::from_str(&value).ok())
        {
            response.headers_mut().insert(header::WWW_AUTHENTICATE, challenge);
        }
        response
    }
}

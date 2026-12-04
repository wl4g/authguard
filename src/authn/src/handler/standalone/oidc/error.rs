use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::json;

pub(crate) struct OidcError {
    pub code: &'static str,
    pub description: &'static str,
    pub status: StatusCode,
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
        Self { code: "invalid_request", description, status: StatusCode::BAD_REQUEST }
    }
    pub fn grant() -> Self {
        Self {
            code: "invalid_grant",
            description: "The grant is invalid or expired",
            status: StatusCode::BAD_REQUEST,
        }
    }
    pub fn client() -> Self {
        Self {
            code: "invalid_client",
            description: "Client authentication failed",
            status: StatusCode::UNAUTHORIZED,
        }
    }
    pub fn unavailable() -> Self {
        Self {
            code: "temporarily_unavailable",
            description: "Authentication is temporarily unavailable",
            status: StatusCode::SERVICE_UNAVAILABLE,
        }
    }
    pub fn code(code: &'static str, description: &'static str) -> Self {
        Self { code, description, status: StatusCode::BAD_REQUEST }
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
        if self.code == "invalid_token" {
            response.headers_mut().insert(
                header::WWW_AUTHENTICATE,
                HeaderValue::from_static("Bearer realm=\"authguard\", error=\"invalid_token\""),
            );
        }
        if self.code == "insufficient_scope" {
            response.headers_mut().insert(
                header::WWW_AUTHENTICATE,
                HeaderValue::from_static(
                    "Bearer realm=\"authguard\", error=\"insufficient_scope\", scope=\"openid\"",
                ),
            );
        }
        response
    }
}

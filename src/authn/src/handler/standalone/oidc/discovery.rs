use authguard_common::utils::jwt::client_assertion::SUPPORTED_SIGNING_ALGORITHMS;
use axum::extract::State;
use axum::Json;
use serde_json::{json, Value};

use super::*;

impl OidcStandaloneHandler {
    #[allow(clippy::unused_async, clippy::unused_async_trait_impl)]
    pub(crate) async fn discovery(
        State(server): State<Arc<OidcStandaloneHandler>>,
        axum::extract::RawQuery(query): axum::extract::RawQuery,
    ) -> Result<Json<Value>, OidcError> {
        if query.is_some_and(|query| !query.is_empty()) {
            return Err(OidcError::request("Discovery does not accept query parameters"));
        }
        Ok(Json(json!({
            "issuer": server.oidc.config.canonical.token.issuer,
            "authorization_endpoint": server.oidc.endpoint("/auth/oidc/authorize"),
            "token_endpoint": server.oidc.endpoint("/auth/oidc/token"),
            "userinfo_endpoint": server.oidc.endpoint("/auth/oidc/userinfo"),
            "jwks_uri": server.oidc.endpoint("/auth/oidc/jwks"),
            "response_types_supported":["code"], "response_modes_supported":["query"],
            "grant_types_supported":["authorization_code","client_credentials"],
            "subject_types_supported":["public"], "id_token_signing_alg_values_supported":["RS256"],
            "token_endpoint_auth_methods_supported":["none","private_key_jwt"],
            "token_endpoint_auth_signing_alg_values_supported":SUPPORTED_SIGNING_ALGORITHMS,
            "code_challenge_methods_supported":["S256"], "scopes_supported":["openid","profile","api"],
            "claims_supported":["sub","iss","aud","exp","iat","auth_time","nonce","acr","amr","name"],
        })))
    }

    pub(crate) async fn userinfo(
        State(server): State<Arc<OidcStandaloneHandler>>,
        headers: HeaderMap,
        axum::extract::RawQuery(query): axum::extract::RawQuery,
        body: axum::body::Bytes,
    ) -> Result<Response, OidcError> {
        if query.is_some_and(|query| !query.is_empty()) || !body.is_empty() {
            return Err(OidcError::request(
                "UserInfo supports only Authorization bearer authentication",
            ));
        }
        let session = server.oidc.bearer_session(&headers).map_err(|_| OidcError {
            code: "invalid_token",
            description: "A current user access token is required",
            status: axum::http::StatusCode::UNAUTHORIZED,
        })?;
        let principal = server
            .active_principal(&session.principal, PrincipalKind::User)
            .await
            .map_err(|_| OidcError {
                code: "invalid_token",
                description: "A current user access token is required",
                status: axum::http::StatusCode::UNAUTHORIZED,
            })?;
        if !session.scope.split_ascii_whitespace().any(|scope| scope == "openid") {
            return Err(OidcError {
                code: "insufficient_scope",
                description: "The openid scope is required",
                status: axum::http::StatusCode::FORBIDDEN,
            });
        }
        let mut info = json!({"sub":session.principal.principal_id});
        if session.scope.split_ascii_whitespace().any(|scope| scope == "profile") {
            info["name"] = json!(principal.display_name);
        }
        let mut response = Json(info).into_response();
        response.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        Ok(response)
    }

    #[allow(clippy::unused_async, clippy::unused_async_trait_impl)]
    pub(crate) async fn jwks(
        State(oidc): State<Arc<OidcIssuer>>,
        axum::extract::RawQuery(query): axum::extract::RawQuery,
    ) -> Result<Json<Value>, OidcError> {
        if query.is_some_and(|query| !query.is_empty()) {
            return Err(OidcError::request("JWKS does not accept query parameters"));
        }
        oidc.jwks().map(Json).map_err(|_| OidcError::unavailable())
    }

    #[allow(clippy::unused_async, clippy::unused_async_trait_impl)]
    pub(crate) async fn unsupported(
        axum::extract::Path(operation): axum::extract::Path<String>,
    ) -> Result<Response, OidcError> {
        tracing::warn!(
            event = "authguard.authn.oidc.rejected",
            operation,
            "unsupported OIDC endpoint"
        );
        Err(OidcError {
            code: "invalid_request",
            description: "OIDC endpoint is not supported",
            status: axum::http::StatusCode::NOT_FOUND,
        })
    }
}

mod error;
pub(crate) mod federation;
#[path = "api/federation.rs"]
pub(crate) mod federation_api;
pub(crate) mod meta;
pub(crate) mod standalone;

use authguard_common::model::AuthenticatedPrincipalContext;
use axum::http::{header, HeaderValue};
use axum::response::{IntoResponse, Redirect, Response};
use axum::Json;
use serde::Serialize;

pub(crate) use error::ApiError;
pub(crate) use federation::ldap::LdapFederationHandler;

pub(crate) const TOKEN_COOKIE: &str = "authguard_token";

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct LoginResponse {
    return_uri: String,
    principal: AuthenticatedPrincipalContext,
    #[serde(skip)]
    sso: Option<(String, u64)>,
}

impl LoginResponse {
    pub(crate) fn new(
        authentication: &authguard_common::model::AuthenticationResult,
        principal: AuthenticatedPrincipalContext,
        oidc: &crate::handler::standalone::oidc::OidcIssuer,
        return_uri: String,
    ) -> Result<Self, ApiError> {
        Self::from_proof(authentication, principal, oidc, return_uri, false)
    }

    pub(crate) fn federated(
        authentication: &authguard_common::model::AuthenticationResult,
        principal: AuthenticatedPrincipalContext,
        oidc: &crate::handler::standalone::oidc::OidcIssuer,
        return_uri: String,
    ) -> Result<Self, ApiError> {
        Self::from_proof(authentication, principal, oidc, return_uri, true)
    }

    fn from_proof(
        authentication: &authguard_common::model::AuthenticationResult,
        principal: AuthenticatedPrincipalContext,
        oidc: &crate::handler::standalone::oidc::OidcIssuer,
        return_uri: String,
        federated: bool,
    ) -> Result<Self, ApiError> {
        let mut session = oidc
            .session(authentication, principal)
            .map_err(|_| ApiError::internal("canonical token could not be issued"))?;
        session.federated |= federated;
        let sso = if session.principal.kind == authguard_common::model::PrincipalKind::User {
            Some((
                oidc.sso_token(&session)
                    .map_err(|_| ApiError::internal("canonical token could not be issued"))?,
                session.expires_at.saturating_sub(authguard_common::epoch_seconds()),
            ))
        } else {
            None
        };
        Ok(Self { return_uri, principal: session.principal, sso })
    }

    pub(crate) fn into_redirect(self) -> Result<Response, ApiError> {
        if self.return_uri.is_empty() {
            return Ok(self.into_response());
        }
        let mut response = Redirect::to(&self.return_uri).into_response();
        if let Some(cookie) = self.sso_cookie()? {
            response.headers_mut().append(header::SET_COOKIE, cookie);
        }
        response.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        Ok(response)
    }

    fn sso_cookie(&self) -> Result<Option<HeaderValue>, ApiError> {
        if let Some((token, ttl)) = &self.sso {
            return LoginResponse::cookie("authguard_sso", token, *ttl).map(Some);
        }
        Ok(None)
    }
}

impl IntoResponse for LoginResponse {
    fn into_response(self) -> Response {
        let sso = match self.sso_cookie() {
            Ok(cookie) => cookie,
            Err(error) => return error.into_response(),
        };
        let mut response = Json(self).into_response();
        if let Some(cookie) = sso {
            response.headers_mut().append(header::SET_COOKIE, cookie);
        }
        response.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        response
    }
}

impl LoginResponse {
    pub(crate) fn cookie(name: &str, token: &str, ttl: u64) -> Result<HeaderValue, ApiError> {
        HeaderValue::from_str(&format!(
            "{name}={token}; Path=/; Max-Age={ttl}; HttpOnly; Secure; SameSite=Lax"
        ))
        .map_err(|_| ApiError::internal("authentication cookie could not be created"))
    }
}

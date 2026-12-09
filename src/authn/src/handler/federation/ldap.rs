//! Search-and-user-bind authentication; no directory credentials are persisted.

use crate::handler::standalone::oidc::OidcIssuer;
use crate::handler::{ApiError, LoginResponse};
use crate::provider::principal::PrincipalProvider;
use crate::server::AuthnServer;
use crate::{AuthenticationResult, PrincipalKind};
use authguard_common::{apm::AuthnMetrics, config::AppConfig};
use axum::{extract::State, http::HeaderMap, Json};
use chrono::Utc;
use serde::Deserialize;
use std::{sync::Arc, time::Instant};

#[derive(Clone)]
pub(crate) struct LdapFederationHandler {
    provider: crate::provider::ldap::LdapProvider,
    credentials: Arc<dyn authguard_common::storage::CredentialRepository>,
    oidc: Arc<OidcIssuer>,
    principals: Arc<PrincipalProvider>,
    metrics: AuthnMetrics,
    totp: Option<Arc<crate::provider::password::totp::TotpService>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct LdapLoginRequest {
    login: String,
    password: String,
    #[serde(default, rename = "totp")]
    totp: Option<String>,
    #[serde(default)]
    return_to: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct LdapLinkRequest {
    login: String,
    password: String,
}

impl LdapFederationHandler {
    pub(crate) fn init(
        metrics: AuthnMetrics,
        server: &AuthnServer,
    ) -> anyhow::Result<Option<Self>> {
        let config = AppConfig::get().get_authn().federation.ldap.clone();
        if !config.enabled {
            return Ok(None);
        }
        Ok(Some(Self {
            provider: crate::provider::ldap::LdapProvider::new(config)?,
            oidc: server.oidc.clone(),
            principals: server.principals.clone(),
            credentials: server.credentials.clone(),
            metrics,
            totp: server.totp.clone(),
        }))
    }
    /// Binds a directory identity to the authenticated Principal after a
    /// search-and-user-bind proof; no directory password is persisted.
    pub(crate) async fn link(
        State(handler): State<Self>,
        headers: HeaderMap,
        Json(request): Json<LdapLinkRequest>,
    ) -> Result<LoginResponse, ApiError> {
        let principal_id =
            handler.oidc.authenticate_request_principal(&headers).map_err(ApiError::token)?;
        handler.principals.ensure_link_allowed("ldap").map_err(ApiError::authentication)?;
        let mut identity = handler.provider.authenticate(&request.login, &request.password).await?;
        identity.claims.remove("authguard_external_group_ids");
        let authentication = AuthenticationResult::new(identity, ["pwd"], None, Utc::now());
        let issued = handler
            .principals
            .link_identity(&principal_id, &authentication)
            .await
            .map_err(ApiError::authentication)?;
        LoginResponse::new(&authentication, issued, &handler.oidc, String::new())
    }

    pub(crate) async fn verify(
        State(handler): State<Self>,
        headers: HeaderMap,
        Json(request): Json<LdapLoginRequest>,
    ) -> Result<LoginResponse, ApiError> {
        let started = Instant::now();
        let result = async {
            let return_to =
                crate::router::appresolver::ApplicationResolver::new(&AppConfig::get(), &headers)
                    .validate_return_to(&request.return_to)?;
            let mut identity =
                handler.provider.authenticate(&request.login, &request.password).await?;
            let groups = identity
                .claims
                .remove("authguard_external_group_ids")
                .and_then(|value| serde_json::from_value::<Vec<String>>(value).ok())
                .unwrap_or_default();
            let groups = handler
                .principals
                .resolve_groups(&identity.provider, &identity.issuer, &groups)
                .await
                .map_err(ApiError::authentication)?;
            identity.claims.insert("authguard_group_ids".into(), serde_json::json!(groups));
            let mut authentication = AuthenticationResult::new(identity, ["pwd"], None, Utc::now());
            handler
                .principals
                .verify_totp(
                    handler.totp.as_deref(),
                    handler.credentials.as_ref(),
                    &mut authentication,
                    request.totp.as_deref(),
                )
                .await
                .map_err(ApiError::authentication)?;
            let issued = handler
                .principals
                .resolve_login(&authentication, PrincipalKind::User)
                .await
                .map_err(ApiError::authentication)?;
            if issued.kind != PrincipalKind::User {
                return Err(ApiError::unauthorized("invalid credentials"));
            }
            LoginResponse::new(&authentication, issued, &handler.oidc, return_to)
        }
        .await;
        handler.metrics.record_flow(
            "ldap",
            "ldap_password",
            result.as_ref().err().map_or("success", ApiError::metric_outcome),
            started.elapsed().as_secs_f64(),
        );
        result
    }
}

#[cfg(test)]
#[path = "../../../tests/handler/federation/ldap.rs"]
mod tests;

//! `AuthN` HTTP route composition.
//!
//! Process bootstrap delegates route wiring here so protocol handlers remain
//! cohesive and the server lifecycle does not acquire provider knowledge.

use std::sync::Arc;

use authguard_common::apm::{propagate_http_trace_context, AuthnMetrics};
use authguard_common::config::AppConfig;
use authguard_common::route::management::{self, ManagementState};
use axum::{middleware, Router};
use crate::handler::standalone::{
    oidc::OidcStandaloneHandler,
    password::PasswordStandaloneHandler,
    webauthn::WebauthnStandaloneHandler,
};
#[cfg(feature = "web3")]
use crate::handler::standalone::wallet::WalletStandaloneHandler;
use crate::handler::federation::{
    ldap::LdapFederationHandler,
    oauth2::OAuth2LikeFederationHandler,
    oidc::OidcFederationHandler,
    saml2::Saml2FederationHandler,
};
use self::standalone::{
    oidc::OidcStandaloneRouter,
    password::PasswordStandaloneRouter,
    webauthn::WebauthnStandaloneRouter,
};
#[cfg(feature = "web3")]
use self::standalone::wallet::WalletStandaloneRouter;
use self::federation::{
    ldap::LdapFederationRouter,
    oauth2::OAuth2LikeFederationRouter,
    oidc::OidcFederationRouter,
    saml2::Saml2FederationRouter,
};
use self::meta::MetaRouter;
use crate::server::AuthnServer;

pub(crate) mod appresolver;
pub(crate) mod federation;
pub(crate) mod standalone;
mod meta;

pub(crate) struct AuthnRoutes;

impl AuthnRoutes {
    pub(crate) async fn router(
        server: &AuthnServer,
        metrics: AuthnMetrics,
    ) -> anyhow::Result<Router> {
        let federated_ldap = LdapFederationHandler::open(metrics.clone(), server).await?;
        let federated_oauth2 = OAuth2LikeFederationHandler::open(metrics.clone(), server).await?;
        let federated_oidc = OidcFederationHandler::open(metrics.clone(), server).await?;
        let federated_saml2 = Saml2FederationHandler::open(metrics.clone(), server).await?;
        let standalone_password = PasswordStandaloneHandler::open(server)?;
        let standalone_oidc = OidcStandaloneHandler::open(server, metrics.clone())?;
        let standalone_webauthn = WebauthnStandaloneHandler::open(server)?;
        #[cfg(feature = "web3")]
        let standalone_wallet = WalletStandaloneHandler::open(server)?;

        let mut routes = MetaRouter::router(server.oidc.clone());
        if let Some(handler) = federated_ldap {
            routes = routes.merge(LdapFederationRouter::router(handler));
        }
        if let Some(handler) = federated_oauth2 {
            routes = routes.merge(OAuth2LikeFederationRouter::router(handler));
        }
        if let Some(handler) = federated_oidc {
            routes = routes.merge(OidcFederationRouter::router(handler));
        }
        if let Some(handler) = federated_saml2 {
            routes = routes.merge(Saml2FederationRouter::router(handler));
        }
        if let Some(handler) = standalone_password {
            routes = routes
                .merge(PasswordStandaloneRouter::router(handler.clone()))
                .merge(PasswordStandaloneRouter::totp_router(handler));
        }
        if let Some(server) = standalone_oidc {
            routes = routes.merge(OidcStandaloneRouter::router(server));
            routes = routes.merge(OidcStandaloneRouter::jwks_router(server.oidc.clone()));
        }
        if let Some(handler) = standalone_webauthn {
            routes = routes.merge(WebauthnStandaloneRouter::router(handler));
        }
        #[cfg(feature = "web3")]
        if let Some(handler) = standalone_wallet {
            routes = routes.merge(WalletStandaloneRouter::router(handler));
        }
        Ok(routes
            .layer(middleware::from_fn(appresolver::ApplicationResolver::normalize_authority))
            .layer(middleware::from_fn(propagate_http_trace_context)))
    }

    pub(crate) fn management(server: &Arc<AuthnServer>, metrics: AuthnMetrics) -> Router {
        management::router(
            AppConfig::get().get_mgmt(),
            ManagementState::new(Arc::new(metrics), server.clone()),
        )
        .layer(middleware::from_fn(propagate_http_trace_context))
    }
}

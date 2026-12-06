//! `AuthN` HTTP route composition.
//!
//! Process bootstrap delegates route wiring here so protocol handlers remain
//! cohesive and the server lifecycle does not acquire provider knowledge.

use std::sync::Arc;

use authguard_common::apm::{propagate_http_trace_context, AuthnMetrics};
use authguard_common::config::AppConfig;
use authguard_common::route::management::{self, ManagementState};
use axum::{middleware, Router};

use self::federation::{
    ldap::LdapFederationRouter, oauth2::OAuth2LikeFederationRouter, oidc::OidcFederationRouter,
    saml2::Saml2FederationRouter,
};
use self::meta::MetaRouter;
#[cfg(feature = "web3")]
use self::standalone::wallet::WalletStandaloneRouter;
use self::standalone::{
    oidc::OidcStandaloneRouter, password::PasswordStandaloneRouter,
    webauthn::WebauthnStandaloneRouter,
};
use crate::handler::federation::{
    ldap::LdapFederationHandler, oauth2::OAuth2LikeFederationHandler, oidc::OidcFederationHandler,
    saml2::Saml2FederationHandler,
};
#[cfg(feature = "web3")]
use crate::handler::standalone::wallet::WalletStandaloneHandler;
use crate::handler::standalone::{
    oidc::OidcStandaloneHandler, password::PasswordStandaloneHandler,
    webauthn::WebauthnStandaloneHandler,
};
use crate::server::AuthnServer;

pub(crate) mod appresolver;
pub(crate) mod federation;
mod meta;
pub(crate) mod standalone;

pub(crate) struct AuthnRoutes;

impl AuthnRoutes {
    pub(crate) async fn router(
        server: &AuthnServer,
        metrics: AuthnMetrics,
    ) -> anyhow::Result<Router> {
        let federated_oidc = OidcFederationHandler::open(metrics.clone(), server).await?;
        let saml = Saml2FederationHandler::open(metrics.clone(), server).await?;
        let oauth = OAuth2LikeFederationHandler::open(metrics.clone(), server).await?;
        let standalone = PasswordStandaloneHandler::open(server)?;
        let webauthn = WebauthnStandaloneHandler::open(server)?;
        let ldap = LdapFederationHandler::open(metrics.clone(), server)?;
        #[cfg(feature = "web3")]
        let wallet = WalletStandaloneHandler::open(server)?;

        let mut routes = MetaRouter::router(server.oidc.clone())
            .merge(OidcStandaloneRouter::keys(server.oidc.clone()));
        if let Some(server) = OidcStandaloneHandler::open(server, metrics.clone())? {
            routes = routes.merge(OidcStandaloneRouter::router(server));
        }
        if let Some(handler) = ldap {
            routes = routes.merge(LdapFederationRouter::router(handler));
        }
        if let Some(handler) = oauth {
            routes = routes.merge(OAuth2LikeFederationRouter::router(handler));
        }
        if let Some(handler) = saml {
            routes = routes.merge(Saml2FederationRouter::router(handler));
        }
        if let Some(handler) = federated_oidc {
            routes = routes.merge(OidcFederationRouter::router(handler));
        }
        if let Some(handler) = standalone {
            routes = routes
                .merge(PasswordStandaloneRouter::router(handler.clone()))
                .merge(PasswordStandaloneRouter::totp_routes(handler));
        }
        if let Some(handler) = webauthn {
            routes = routes.merge(WebauthnStandaloneRouter::router(handler));
        }
        #[cfg(feature = "web3")]
        if let Some(handler) = wallet {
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

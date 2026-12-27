//! `AuthN` HTTP route composition.
//!
//! Process bootstrap delegates route wiring here so protocol handlers remain
//! cohesive and the server lifecycle does not acquire provider knowledge.

use std::sync::Arc;

use self::federation::{
    ldap::LdapFederationRouter, oauth2::OAuth2LikeFederationRouter, oidc::OidcFederationRouter,
    saml2::Saml2FederationRouter,
};
use self::meta::MetaRouter;
#[cfg(feature = "web3")]
use self::standalone::wallet::WalletStandaloneRouter;
use self::standalone::{
    mobile::MobileStandaloneRouter, oidc::OidcStandaloneRouter, password::PasswordStandaloneRouter,
    saml2::Saml2StandaloneRouter, webauthn::WebauthnStandaloneRouter,
};
use crate::handler::federation::{
    ldap::LdapFederationHandler, oauth2::OAuth2LikeFederationHandler, oidc::OidcFederationHandler,
    saml2::Saml2FederationHandler,
};
#[cfg(feature = "web3")]
use crate::handler::standalone::wallet::WalletStandaloneHandler;
use crate::handler::standalone::{
    mobile::MobileLinkHandler, oidc::OidcStandaloneHandler, password::PasswordStandaloneHandler,
    saml2::Saml2StandaloneHandler, webauthn::WebauthnStandaloneHandler,
};
use crate::server::AuthnServer;
use authguard_common::apm::{propagate_http_trace_context, AuthnMetrics};
use authguard_common::config::AppConfig;
use authguard_common::route::management::{self, ManagementState};
use axum::{middleware, Router};

pub(crate) mod appresolver;
pub(crate) mod federation;
#[path = "api/federation.rs"]
mod federation_api;
mod meta;
pub(crate) mod standalone;

pub(crate) struct AuthnRoutes;

impl AuthnRoutes {
    pub(crate) async fn router(
        server: &AuthnServer,
        metrics: AuthnMetrics,
    ) -> anyhow::Result<Router> {
        let federated_ldap = LdapFederationHandler::init(metrics.clone(), server)?;
        let federated_oauth2 = OAuth2LikeFederationHandler::init(metrics.clone(), server)?;
        let federated_oidc = OidcFederationHandler::init(metrics.clone(), server)?;
        let federated_saml2 = Saml2FederationHandler::init(metrics.clone(), server).await?;
        let standalone_password = PasswordStandaloneHandler::init(server)?;
        let standalone_oidc = OidcStandaloneHandler::init(server, metrics.clone())?;
        let standalone_saml2 = Saml2StandaloneHandler::init(server)?;
        let standalone_webauthn = WebauthnStandaloneHandler::init(server)?;
        let standalone_mobile = MobileLinkHandler::init(server)?;
        #[cfg(feature = "web3")]
        let standalone_wallet = WalletStandaloneHandler::init(server)?;

        let mut routes = MetaRouter::router(
            server.oidc.clone(),
            server.principals.repository.clone(),
            server.federation.clone(),
            server.dynamic_federation,
        );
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
            routes = routes.merge(OidcStandaloneRouter::jwks_router(server.oidc.clone()));
            routes = routes.merge(OidcStandaloneRouter::router(server));
        }
        if let Some(handler) = standalone_saml2 {
            routes = routes.merge(Saml2StandaloneRouter::router(handler));
        }
        if let Some(handler) = standalone_webauthn {
            routes = routes.merge(WebauthnStandaloneRouter::router(handler));
        }
        if let Some(handler) = standalone_mobile {
            routes = routes.merge(MobileStandaloneRouter::router(handler));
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
        let config = AppConfig::get();
        let mut routes = management::router(
            config.get_mgmt(),
            ManagementState::new(Arc::new(metrics), server.clone()),
        );
        if let Some(api_key) = &server.federation_admin_key {
            routes = routes.merge(federation_api::FederationRouter::router(
                server.federation.clone(),
                api_key,
            ));
        }
        routes.layer(middleware::from_fn(propagate_http_trace_context))
    }
}

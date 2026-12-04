//! SAML 2.0 federation routes.
use crate::handler::federation::saml::SamlFederationHandler;
use axum::{
    routing::{get, post},
    Router,
};

pub(crate) struct SamlFederationRouter;

impl SamlFederationRouter {
    pub(crate) fn router(handler: SamlFederationHandler) -> Router {
        Router::new()
            .route(
                "/auth/federation/saml/{provider}/metadata",
                get(SamlFederationHandler::metadata),
            )
            .route("/auth/federation/saml/{provider}/connect", get(SamlFederationHandler::connect))
            .route("/auth/federation/saml/{provider}/link", post(SamlFederationHandler::link))
            .route(
                "/auth/federation/saml/{provider}/callback",
                post(SamlFederationHandler::callback)
                    .get(SamlFederationHandler::unsupported_binding),
            )
            .layer(axum::extract::DefaultBodyLimit::max(196_608))
            .with_state(handler)
    }
}

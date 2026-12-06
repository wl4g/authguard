//! SAML 2.0 federation routes.
use crate::handler::federation::saml2::Saml2FederationHandler;
use axum::{
    routing::{get, post},
    Router,
};

pub(crate) struct Saml2FederationRouter;

impl Saml2FederationRouter {
    pub(crate) fn router(handler: Saml2FederationHandler) -> Router {
        Router::new()
            .route(
                "/auth/federation/saml2/{provider}/metadata",
                get(Saml2FederationHandler::metadata),
            )
            .route(
                "/auth/federation/saml2/{provider}/connect",
                get(Saml2FederationHandler::connect),
            )
            .route("/auth/federation/saml2/{provider}/link", post(Saml2FederationHandler::link))
            .route(
                "/auth/federation/saml2/{provider}/callback",
                post(Saml2FederationHandler::callback)
                    .get(Saml2FederationHandler::unsupported_binding),
            )
            .layer(axum::extract::DefaultBodyLimit::max(196_608))
            .with_state(handler)
    }
}

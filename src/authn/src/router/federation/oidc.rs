//! External Oidc identity-provider routes.
use crate::handler::federation::oidc::OidcFederationHandler;
use axum::{
    routing::{get, post},
    Router,
};

pub(crate) struct OidcFederationRouter;

impl OidcFederationRouter {
    pub(crate) fn router(handler: OidcFederationHandler) -> Router {
        Router::new()
            .route(
                "/auth/federation/oidc/{provider}/connect",
                get(OidcFederationHandler::authorize),
            )
            .route(
                "/auth/federation/oidc/{provider}/callback",
                get(OidcFederationHandler::callback),
            )
            .route(
                "/auth/federation/oidc/{provider}/link",
                post(OidcFederationHandler::link_authorize),
            )
            .route(
                "/auth/federation/oidc/{provider}/token-exchange",
                post(OidcFederationHandler::token_exchange),
            )
            .with_state(handler)
    }
}

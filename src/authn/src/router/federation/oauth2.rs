//! External `OAuth2` identity-provider routes.
use crate::handler::federation::oauth2::OAuth2LikeFederationHandler;
use axum::{
    routing::{get, post},
    Router,
};

pub(crate) struct OAuth2LikeFederationRouter;

impl OAuth2LikeFederationRouter {
    pub(crate) fn router(handler: OAuth2LikeFederationHandler) -> Router {
        Router::new()
            .route(
                "/auth/federation/oauth2/{provider}/connect",
                get(OAuth2LikeFederationHandler::authorize),
            )
            .route(
                "/auth/federation/oauth2/{provider}/callback",
                get(OAuth2LikeFederationHandler::callback),
            )
            .route(
                "/auth/federation/oauth2/{provider}/link",
                post(OAuth2LikeFederationHandler::link_authorize),
            )
            .route(
                "/auth/federation/oauth2/{provider}/token-exchange",
                post(OAuth2LikeFederationHandler::token_exchange),
            )
            .with_state(handler)
    }
}

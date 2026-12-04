//! `WebAuthn` registration and authentication ceremony routes.

use crate::handler::standalone::webauthn::WebauthnStandaloneHandler;
use axum::routing::post;
use axum::Router;

pub(crate) struct WebauthnStandaloneRouter;

impl WebauthnStandaloneRouter {
    pub(crate) fn router(handler: WebauthnStandaloneHandler) -> Router {
        Router::new()
            .route(
                "/auth/webauthn/register/challenge",
                post(WebauthnStandaloneHandler::registration_challenge),
            )
            .route(
                "/auth/webauthn/register/verify",
                post(WebauthnStandaloneHandler::registration_verify),
            )
            .route(
                "/auth/webauthn/authenticate/challenge",
                post(WebauthnStandaloneHandler::authentication_challenge),
            )
            .route(
                "/auth/webauthn/authenticate/verify",
                post(WebauthnStandaloneHandler::authentication_verify),
            )
            .with_state(handler)
    }
}

//! Standalone password routes.

use axum::routing::post;
use axum::Router;
use crate::handler::standalone::password::PasswordStandaloneHandler;

pub(crate) struct PasswordStandaloneRouter;

impl PasswordStandaloneRouter {

    pub(crate) fn router(handler: PasswordStandaloneHandler) -> Router {
        if !handler.config.password.enabled {
            return Router::new();
        }
        Router::new()
            .route("/auth/password/register", post(PasswordStandaloneHandler::register))
            .route("/auth/password/link", post(PasswordStandaloneHandler::link_password))
            .route(
                "/auth/password/activation/info",
                post(PasswordStandaloneHandler::activation_info),
            )
            .route(
                "/auth/password/activation/challenge",
                post(PasswordStandaloneHandler::activation_challenge),
            )
            .route(
                "/auth/password/activation/verify",
                post(PasswordStandaloneHandler::activation_verify),
            )
            .route("/auth/password/verify", post(PasswordStandaloneHandler::verify))
            .with_state(handler)
    }

    pub(crate) fn totp_router(handler: PasswordStandaloneHandler) -> Router {
        if handler.totp.is_none() {
            return Router::new();
        }
        Router::new()
            .route("/auth/totp/enroll/challenge", post(PasswordStandaloneHandler::totp_challenge))
            .route("/auth/totp/enroll/verify", post(PasswordStandaloneHandler::totp_verify))
            .with_state(handler)
    }
}

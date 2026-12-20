//! Native OIDC authorization-server routes.
use crate::handler::standalone::oidc::OidcIssuer;
use crate::handler::standalone::oidc::OidcStandaloneHandler;
use axum::{
    routing::{any, get, post},
    Router,
};
use std::sync::Arc;

pub(crate) struct OidcStandaloneRouter;

impl OidcStandaloneRouter {
    pub(crate) fn router(handler: Arc<OidcStandaloneHandler>) -> Router {
        let cors = OidcStandaloneHandler::cors_layer(&handler.oidc.config.standalone.oidc_server);
        Router::new()
            .route("/.well-known/openid-configuration", get(OidcStandaloneHandler::discovery))
            .route("/.well-known/oauth-authorization-server", get(OidcStandaloneHandler::discovery))
            .route("/auth/oidc/{operation}", any(OidcStandaloneHandler::unsupported))
            .route(
                "/auth/oidc/token",
                post(OidcStandaloneHandler::token)
                    .layer(axum::extract::DefaultBodyLimit::max(16_384)),
            )
            .route(
                "/auth/oidc/userinfo",
                get(OidcStandaloneHandler::userinfo).post(OidcStandaloneHandler::userinfo),
            )
            .layer(cors)
            .merge(
                Router::new().route("/auth/oidc/authorize", get(OidcStandaloneHandler::authorize)),
            )
            .with_state(handler)
    }

    pub(crate) fn jwks_router(oidc: Arc<OidcIssuer>) -> Router {
        let cors = OidcStandaloneHandler::cors_layer(oidc.oidc_properties());
        Router::new()
            .route("/auth/oidc/jwks", get(OidcStandaloneHandler::jwks).layer(cors))
            .with_state(oidc)
    }
}

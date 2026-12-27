//! Native OIDC authorization-server routes.
use crate::handler::standalone::oidc::{
    OidcIssuer, OidcStandaloneHandler, AUTHORIZE_PATH, DISCOVERY_PATH, JWKS_PATH,
    OAUTH_DISCOVERY_PATH, TOKEN_PATH, USERINFO_PATH,
};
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
            .route(DISCOVERY_PATH, get(OidcStandaloneHandler::discovery))
            .route(OAUTH_DISCOVERY_PATH, get(OidcStandaloneHandler::discovery))
            .route("/auth/oidc/{operation}", any(OidcStandaloneHandler::unsupported))
            .route(
                TOKEN_PATH,
                post(OidcStandaloneHandler::token)
                    .layer(axum::extract::DefaultBodyLimit::max(16_384)),
            )
            .route(
                USERINFO_PATH,
                get(OidcStandaloneHandler::userinfo).post(OidcStandaloneHandler::userinfo),
            )
            .layer(cors)
            .merge(Router::new().route(AUTHORIZE_PATH, get(OidcStandaloneHandler::authorize)))
            .with_state(handler)
    }

    pub(crate) fn jwks_router(oidc: Arc<OidcIssuer>) -> Router {
        let cors = OidcStandaloneHandler::cors_layer(oidc.oidc_properties());
        Router::new()
            .route(JWKS_PATH, get(OidcStandaloneHandler::jwks).layer(cors))
            .with_state(oidc)
    }
}

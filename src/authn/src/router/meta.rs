//! Public capability discovery and browser session routes.
use crate::handler::meta::MetaHandler;
use crate::handler::standalone::oidc::OidcIssuer;
use axum::{routing::get, Router};

pub(crate) struct MetaRouter;
impl MetaRouter {
    pub(crate) fn router(oidc: std::sync::Arc<OidcIssuer>) -> Router {
        Router::new()
            .route("/.well-known/authn.json", get(MetaHandler::metadata))
            .route("/auth/session", get(MetaHandler::session))
            .route("/auth/logout", axum::routing::post(MetaHandler::logout))
            .with_state(oidc)
    }
}

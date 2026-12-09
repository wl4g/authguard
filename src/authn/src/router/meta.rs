//! Public capability discovery and browser session routes.
use std::sync::Arc;

use authguard_common::storage::IdentityBindingRepository;
use axum::{routing::get, Router};

use crate::handler::meta::{MetaHandler, MetaState};
use crate::handler::standalone::oidc::OidcIssuer;

pub(crate) struct MetaRouter;
impl MetaRouter {
    pub(crate) fn router(
        oidc: Arc<OidcIssuer>,
        identities: Arc<dyn IdentityBindingRepository>,
    ) -> Router {
        Router::new()
            .route("/.well-known/authn.json", get(MetaHandler::metadata))
            .route("/auth/session", get(MetaHandler::session))
            .route("/auth/account/bindings", get(MetaHandler::bindings))
            .route("/auth/logout", axum::routing::post(MetaHandler::logout))
            .with_state(MetaState { oidc, identities })
    }
}

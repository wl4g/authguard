//! Public capability discovery and browser session routes.
use std::sync::Arc;

use authguard_common::storage::IdentityBindingRepository;
use axum::{
    extract::DefaultBodyLimit,
    routing::{get, post},
    Router,
};

use crate::handler::meta::{MetaHandler, MetaState, FEDERATION_DISCOVERY_ENDPOINT};
use crate::handler::standalone::oidc::OidcIssuer;
use authguard_common::storage::authn::federation::FederationRepository;

pub(crate) struct MetaRouter;
impl MetaRouter {
    pub(crate) fn router(
        oidc: Arc<OidcIssuer>,
        identities: Arc<dyn IdentityBindingRepository>,
        federation: Arc<dyn FederationRepository>,
    ) -> Router {
        Router::new()
            .route("/.well-known/authn.json", get(MetaHandler::metadata))
            .route(
                FEDERATION_DISCOVERY_ENDPOINT,
                post(MetaHandler::discover_federation).layer(DefaultBodyLimit::max(1024)),
            )
            .route("/auth/session", get(MetaHandler::session))
            .route("/auth/account/bindings", get(MetaHandler::bindings))
            .route("/auth/logout", post(MetaHandler::logout))
            .with_state(MetaState { oidc, identities, federation })
    }
}

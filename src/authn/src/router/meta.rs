//! Public capability discovery and browser session routes.
use std::sync::Arc;

use authguard_common::storage::IdentityBindingRepository;
use axum::{
    extract::DefaultBodyLimit,
    routing::{get, post},
    Router,
};

use crate::handler::meta::{
    MetaHandler, MetaState, BINDINGS_ENDPOINT, FEDERATION_DISCOVERY_ENDPOINT, LOGOUT_ENDPOINT,
    SESSION_ENDPOINT,
};
use crate::handler::standalone::oidc::OidcIssuer;
use authguard_common::storage::authn::federation::FederationRepository;

pub(crate) struct MetaRouter;
impl MetaRouter {
    pub(crate) fn router(
        oidc: Arc<OidcIssuer>,
        identities: Arc<dyn IdentityBindingRepository>,
        federation: Arc<dyn FederationRepository>,
        dynamic_federation: bool,
    ) -> Router {
        Router::new()
            .route("/.well-known/authn.json", get(MetaHandler::metadata))
            .route(
                FEDERATION_DISCOVERY_ENDPOINT,
                post(MetaHandler::discover_federation).layer(DefaultBodyLimit::max(1024)),
            )
            .route(SESSION_ENDPOINT, get(MetaHandler::session))
            .route(BINDINGS_ENDPOINT, get(MetaHandler::bindings))
            .route(LOGOUT_ENDPOINT, post(MetaHandler::logout))
            .with_state(MetaState { oidc, identities, federation, dynamic_federation })
    }
}

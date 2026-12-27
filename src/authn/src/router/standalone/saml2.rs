//! Native SAML 2.0 identity-provider routes.

use std::sync::Arc;

use axum::{routing::get, Router};

use crate::handler::standalone::saml2::{Saml2StandaloneHandler, METADATA_PATH, SSO_PATH};

pub(crate) struct Saml2StandaloneRouter;

impl Saml2StandaloneRouter {
    pub(crate) fn router(handler: Arc<Saml2StandaloneHandler>) -> Router {
        Router::new()
            .route(METADATA_PATH, get(Saml2StandaloneHandler::metadata))
            .route(SSO_PATH, get(Saml2StandaloneHandler::sso))
            .with_state(handler)
    }
}

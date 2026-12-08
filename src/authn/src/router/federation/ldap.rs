//! LDAP password login routes, independent of standalone credentials.

use crate::handler::LdapFederationHandler;
use axum::{routing::post, Router};

pub(crate) struct LdapFederationRouter;

impl LdapFederationRouter {
    pub(crate) fn router(handler: LdapFederationHandler) -> Router {
        Router::new()
            .route("/auth/federation/ldap/verify", post(LdapFederationHandler::verify))
            .route("/auth/federation/ldap/link", post(LdapFederationHandler::link))
            .with_state(handler)
    }
}

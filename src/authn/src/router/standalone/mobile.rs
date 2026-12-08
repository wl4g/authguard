//! Explicit mobile-number linking routes.

use axum::routing::post;
use axum::Router;

use crate::handler::standalone::mobile::MobileLinkHandler;

pub(crate) struct MobileStandaloneRouter;

impl MobileStandaloneRouter {
    pub(crate) fn router(handler: MobileLinkHandler) -> Router {
        Router::new()
            .route("/auth/mobile/link/challenge", post(MobileLinkHandler::challenge))
            .route("/auth/mobile/link/verify", post(MobileLinkHandler::verify))
            .with_state(handler)
    }
}

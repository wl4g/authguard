//! CAIP/SIWX wallet authentication routes.

use crate::handler::standalone::wallet::WalletStandaloneHandler;
use axum::routing::post;
use axum::Router;

pub(crate) struct WalletStandaloneRouter;

impl WalletStandaloneRouter {
    pub(crate) fn router(handler: WalletStandaloneHandler) -> Router {
        Router::new()
            .route("/auth/wallet/challenge", post(WalletStandaloneHandler::challenge))
            .route("/auth/wallet/verify", post(WalletStandaloneHandler::verify))
            .route("/auth/wallet/link", post(WalletStandaloneHandler::link))
            .with_state(handler)
    }
}

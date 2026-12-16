//! Credential-protected enterprise SSO registration routes.

use std::sync::Arc;

use axum::{
    extract::{DefaultBodyLimit, Request, State},
    http::header,
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
    Router,
};
use subtle::ConstantTimeEq as _;

use authguard_common::storage::authn::federation::FederationRepository;

use crate::handler::{federation_api::FederationHandler, ApiError};

pub(in crate::router) struct FederationRouter;

impl FederationRouter {
    pub(in crate::router) fn router(
        repository: Arc<dyn FederationRepository>,
        api_key: &str,
    ) -> Router {
        Router::new()
            .route(
                "/api/federation/providers",
                get(FederationHandler::list).post(FederationHandler::create),
            )
            .route(
                "/api/federation/providers/{id}",
                get(FederationHandler::get)
                    .put(FederationHandler::update)
                    .delete(FederationHandler::delete),
            )
            .route("/api/federation/providers/{id}/refresh", post(FederationHandler::refresh))
            .layer(DefaultBodyLimit::max(1_500_000))
            .route_layer(middleware::from_fn_with_state(
                Arc::<str>::from(api_key),
                Self::authenticate,
            ))
            .with_state(repository)
    }

    async fn authenticate(
        State(expected): State<Arc<str>>,
        request: Request,
        next: Next,
    ) -> Response {
        let supplied = request
            .headers()
            .get(header::AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.strip_prefix("Bearer "));
        if !supplied.is_some_and(|value| bool::from(value.as_bytes().ct_eq(expected.as_bytes()))) {
            return ApiError::unauthorized("valid federation management bearer token required")
                .into_response();
        }
        let mut response = next.run(request).await;
        response
            .headers_mut()
            .insert(header::CACHE_CONTROL, axum::http::HeaderValue::from_static("no-store"));
        response
    }
}

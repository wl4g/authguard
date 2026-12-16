//! OAuth2/OAuth2-like federation with external identity providers.

use crate::provider::principal::PrincipalProvider;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use authguard_common::apm::AuthnMetrics;
use authguard_common::cache::ICache;
use authguard_common::model::PrincipalKind;
use authguard_common::storage::authn::federation::FederationRepository;
use axum::extract::{Path as AxumPath, Query, State};
use axum::http::HeaderMap;
use axum::response::Response;
use axum::Json;

use crate::handler::standalone::oidc::OidcIssuer;
use crate::handler::{ApiError, LoginResponse};
use crate::server::AuthnServer;

use super::{
    AuthorizeQuery, CallbackQuery, FederationChallenge, ProviderProtocol, ProviderRegistration,
    TokenExchangeRequest,
};

#[derive(Clone)]
pub(crate) struct OAuth2LikeFederationHandler {
    providers: Arc<BTreeMap<String, ProviderRegistration>>,
    federation: Option<Arc<dyn FederationRepository>>,
    challenges: Arc<dyn ICache>,
    oidc: Arc<OidcIssuer>,
    principals: Arc<PrincipalProvider>,
    challenge_ttl: Duration,
    metrics: AuthnMetrics,
}

impl OAuth2LikeFederationHandler {
    pub(crate) fn init(
        metrics: AuthnMetrics,
        server: &AuthnServer,
    ) -> anyhow::Result<Option<Self>> {
        let application = authguard_common::config::AppConfig::get();
        let config = application.get_authn();
        let providers = ProviderRegistration::init(config, ProviderProtocol::OAuth2)?;
        if providers.is_empty() && !server.dynamic_federation {
            return Ok(None);
        }
        let challenges = server
            .challenges
            .clone()
            .ok_or_else(|| anyhow::anyhow!("OAuth providers require the challenge cache"))?;
        tracing::info!(
            provider_count = providers.len(),
            "OAuth/OIDC authentication adapters configured"
        );
        Ok(Some(Self {
            providers: Arc::new(providers),
            federation: server.dynamic_federation.then(|| server.federation.clone()),
            challenges,
            oidc: server.oidc.clone(),
            principals: server.principals.clone(),
            challenge_ttl: config.canonical.challenge_ttl,
            metrics,
        }))
    }
    pub(crate) async fn authorize(
        AxumPath(provider): AxumPath<String>,
        Query(query): Query<AuthorizeQuery>,
        State(state): State<OAuth2LikeFederationHandler>,
        headers: HeaderMap,
    ) -> Result<Response, ApiError> {
        OAuth2LikeFederationHandler::prepare_authorization(
            &state,
            &provider,
            &headers,
            query.return_to,
            None,
        )
        .await
    }
    pub(crate) async fn link_authorize(
        AxumPath(provider): AxumPath<String>,
        Query(query): Query<AuthorizeQuery>,
        State(state): State<OAuth2LikeFederationHandler>,
        headers: HeaderMap,
    ) -> Result<Response, ApiError> {
        let principal_id =
            state.oidc.authenticate_request_principal(&headers).map_err(ApiError::token)?;
        state
            .principals
            .ensure_link_allowed(&format!("oauth2:{provider}"))
            .map_err(ApiError::authentication)?;
        OAuth2LikeFederationHandler::prepare_authorization(
            &state,
            &provider,
            &headers,
            query.return_to,
            Some(principal_id),
        )
        .await
    }
    async fn prepare_authorization(
        state: &OAuth2LikeFederationHandler,
        provider: &str,
        headers: &HeaderMap,
        return_uri: String,
        link_principal_id: Option<String>,
    ) -> Result<Response, ApiError> {
        let started = Instant::now();
        let result = async {
            let application = authguard_common::config::AppConfig::get();
            let resolver =
                crate::router::appresolver::ApplicationResolver::new(&application, headers);
            let return_uri = resolver.validate_return_to(&return_uri)?;
            let server = ProviderRegistration::lookup(
                &state.providers,
                state.federation.as_deref(),
                provider,
                "oauth2",
            )
            .await?;
            FederationChallenge::issue(
                provider,
                &server,
                state.challenges.as_ref(),
                state.challenge_ttl,
                return_uri,
                link_principal_id,
            )
            .await
        }
        .await;
        let outcome = result.as_ref().err().map_or("success", ApiError::metric_outcome);
        state.metrics.record_flow(provider, "authorize", outcome, started.elapsed().as_secs_f64());
        result
    }
    pub(crate) async fn callback(
        AxumPath(provider): AxumPath<String>,
        Query(query): Query<CallbackQuery>,
        State(state): State<OAuth2LikeFederationHandler>,
        headers: HeaderMap,
    ) -> Result<Response, ApiError> {
        let started = Instant::now();
        let result = async {
            let (flow, cookie_name) = FederationChallenge::consume(
                state.challenges.as_ref(),
                &query.state,
                &headers,
                &provider,
            )
            .await?;
            let server = ProviderRegistration::lookup(
                &state.providers,
                state.federation.as_deref(),
                &provider,
                "oauth2",
            )
            .await?;
            if flow.revision != server.revision {
                return Err(ApiError::bad_request(
                    "federation provider changed; start sign-in again",
                ));
            }
            let authentication =
                server.authenticate_code(query.code, flow.nonce, flow.pkce_verifier).await?;
            let issued = if let Some(principal_id) = flow.link_principal_id {
                state.principals.link_identity(&principal_id, &authentication).await
            } else {
                state.principals.resolve_login(&authentication, PrincipalKind::User).await
            }
            .map_err(ApiError::authentication)?;
            let response =
                LoginResponse::federated(&authentication, issued, &state.oidc, flow.return_uri)?;
            let mut response = response.into_redirect()?;
            response.headers_mut().append(
                axum::http::header::SET_COOKIE,
                crate::handler::LoginResponse::cookie(&cookie_name, "", 0)?,
            );
            Ok(response)
        }
        .await;
        let outcome = result.as_ref().err().map_or("success", ApiError::metric_outcome);
        state.metrics.record_flow(&provider, "callback", outcome, started.elapsed().as_secs_f64());
        result
    }
    pub(crate) async fn token_exchange(
        AxumPath(provider): AxumPath<String>,
        State(state): State<OAuth2LikeFederationHandler>,
        Json(request): Json<TokenExchangeRequest>,
    ) -> Result<LoginResponse, ApiError> {
        let started = Instant::now();
        let result = async {
            if request.subject_token.is_empty() {
                return Err(ApiError::bad_request("subjectToken is required"));
            }
            if request.kind == PrincipalKind::Group {
                return Err(ApiError::bad_request(
                    "GROUP principals cannot authenticate with bearer tokens",
                ));
            }
            let server = state
                .providers
                .get(&provider)
                .ok_or_else(|| ApiError::not_found("authentication provider is not configured"))?;
            let authentication =
                server.authenticate_bearer(&request.subject_token, request.kind).await?;
            let issued = state
                .principals
                .resolve_bound(&authentication, request.kind)
                .await
                .map_err(ApiError::authentication)?;
            LoginResponse::new(&authentication, issued, &state.oidc, String::new())
        }
        .await;
        let outcome = result.as_ref().err().map_or("success", ApiError::metric_outcome);
        state.metrics.record_flow(
            &provider,
            "token_exchange",
            outcome,
            started.elapsed().as_secs_f64(),
        );
        result
    }
}

#[cfg(test)]
#[path = "../../../tests/handler/federation/oauth2.rs"]
mod tests;

//! SAML SP endpoints establish the same canonical authorization-server session as other proofs.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Instant;

use authguard_common::{
    apm::AuthnMetrics,
    cache::ICache,
    config::{AppConfig, ProviderProperties},
};
use axum::extract::{Form, Path, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::{Deserialize, Serialize};

use super::{AuthorizeQuery, FederationChallenge};
use crate::handler::standalone::oidc::OidcIssuer;
use crate::handler::{ApiError, LoginResponse};
use crate::provider::{principal::PrincipalProvider, saml2::Saml2Provider};
use crate::server::AuthnServer;

#[derive(Clone)]
pub(crate) struct Saml2FederationHandler {
    providers: Arc<BTreeMap<String, Saml2Provider>>,
    principals: Arc<PrincipalProvider>,
    oidc: Arc<OidcIssuer>,
    cache: Arc<dyn ICache>,
    challenge_ttl: std::time::Duration,
    capacity: Arc<tokio::sync::Semaphore>,
    metrics: AuthnMetrics,
}

#[derive(Serialize, Deserialize)]
struct SamlChallenge {
    provider: String,
    request_id: String,
    return_uri: String,
    link_principal_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SamlCallback {
    #[serde(rename = "SAMLResponse")]
    response: String,
    #[serde(rename = "RelayState")]
    state: String,
}

impl Saml2FederationHandler {
    pub(crate) async fn init(
        metrics: AuthnMetrics,
        server: &AuthnServer,
    ) -> anyhow::Result<Option<Self>> {
        let application = AppConfig::get();
        let authn = application.get_authn();
        let mut providers = BTreeMap::new();
        for (id, properties) in &authn.provider_configs() {
            if let ProviderProperties::Saml2(config) = properties {
                let cache = server
                    .challenges
                    .clone()
                    .ok_or_else(|| anyhow::anyhow!("SAML requires the shared challenge cache"))?;
                providers.insert(id.clone(), Saml2Provider::init(id, config.clone(), cache).await?);
            }
        }
        if providers.is_empty() {
            return Ok(None);
        }
        Ok(Some(Self {
            providers: Arc::new(providers),
            principals: server.principals.clone(),
            oidc: server.oidc.clone(),
            cache: server
                .challenges
                .clone()
                .ok_or_else(|| anyhow::anyhow!("SAML requires the shared challenge cache"))?,
            challenge_ttl: authn.canonical.challenge_ttl,
            capacity: Arc::new(tokio::sync::Semaphore::new(8)),
            metrics,
        }))
    }

    #[allow(clippy::unused_async, clippy::unused_async_trait_impl)]
    pub(crate) async fn metadata(
        Path(id): Path<String>,
        State(handler): State<Self>,
    ) -> Result<Response, ApiError> {
        let provider = handler
            .providers
            .get(&id)
            .ok_or_else(|| ApiError::not_found("SAML provider is not configured"))?;
        let xml = provider
            .metadata()
            .map_err(|_| ApiError::unavailable("SAML SP metadata is unavailable"))?;
        Ok((
            [
                (header::CONTENT_TYPE, "application/samlmetadata+xml"),
                (header::CACHE_CONTROL, "no-store"),
            ],
            xml,
        )
            .into_response())
    }

    pub(crate) async fn connect(
        Path(id): Path<String>,
        State(handler): State<Self>,
        headers: HeaderMap,
        Query(query): Query<AuthorizeQuery>,
    ) -> Result<Response, ApiError> {
        handler.begin(&id, &headers, query.return_to, None).await
    }

    pub(crate) async fn link(
        Path(id): Path<String>,
        State(handler): State<Self>,
        headers: HeaderMap,
        Query(query): Query<AuthorizeQuery>,
    ) -> Result<Response, ApiError> {
        let principal =
            handler.oidc.authenticate_request_principal(&headers).map_err(ApiError::token)?;
        handler.principals.ensure_link_allowed(&id).map_err(ApiError::authentication)?;
        handler.begin(&id, &headers, query.return_to, Some(principal)).await
    }

    async fn begin(
        &self,
        id: &str,
        headers: &HeaderMap,
        return_uri: String,
        link_principal_id: Option<String>,
    ) -> Result<Response, ApiError> {
        let started = Instant::now();
        let result = async {
            let return_uri =
                crate::router::appresolver::ApplicationResolver::new(&AppConfig::get(), headers)
                    .validate_return_to(&return_uri)?;
            let provider = self
                .providers
                .get(id)
                .ok_or_else(|| ApiError::not_found("SAML provider is not configured"))?;
            let state = OidcIssuer::random_id();
            let binding = OidcIssuer::random_id();
            let (request_id, authorization_uri) = provider.authorize(&state)?;
            OidcIssuer::put_json(
                self.cache.as_ref(),
                "saml",
                &format!("{state}:{binding}"),
                &SamlChallenge {
                    provider: id.to_string(),
                    request_id,
                    return_uri,
                    link_principal_id,
                },
                self.challenge_ttl,
            )
            .await
            .map_err(ApiError::challenge)?;
            let mut response =
                Json(serde_json::json!({"authorizationUri":authorization_uri})).into_response();
            response.headers_mut().append(
                header::SET_COOKIE,
                Self::cookie(
                    &FederationChallenge::cookie_name(&state),
                    &binding,
                    self.challenge_ttl.as_secs(),
                )?,
            );
            response
                .headers_mut()
                .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            Ok(response)
        }
        .await;
        self.metrics.record_flow(
            id,
            "saml_connect",
            result.as_ref().err().map_or("success", ApiError::metric_outcome),
            started.elapsed().as_secs_f64(),
        );
        result
    }

    pub(crate) async fn callback(
        Path(id): Path<String>,
        State(handler): State<Self>,
        headers: HeaderMap,
        form: Result<Form<SamlCallback>, axum::extract::rejection::FormRejection>,
    ) -> Result<Response, ApiError> {
        let started = Instant::now();
        let result = async {
            let _permit = handler
                .capacity
                .try_acquire()
                .map_err(|_| ApiError::unavailable("SAML verification is busy"))?;
            let Form(form) = form.map_err(|_| {
                ApiError::bad_request(
                    "SAML callback requires a form-encoded SAMLResponse and RelayState",
                )
            })?;
            if form.state.len() != 43
                || !form
                    .state
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
            {
                return Err(ApiError::bad_request("invalid SAML RelayState"));
            }
            let cookie_name = FederationChallenge::cookie_name(&form.state);
            let binding = headers
                .get(header::COOKIE)
                .and_then(|value| value.to_str().ok())
                .and_then(|value| OidcIssuer::cookie_value(value, &cookie_name))
                .ok_or_else(|| {
                    ApiError::bad_request("SAML RelayState is not bound to this browser")
                })?;
            let flow = OidcIssuer::consume_json::<SamlChallenge>(
                handler.cache.as_ref(),
                "saml",
                &format!("{}:{binding}", form.state),
            )
            .await
            .map_err(ApiError::challenge)?
            .filter(|flow| flow.provider == id)
            .ok_or_else(|| ApiError::bad_request("invalid or expired SAML request"))?;
            let provider = handler
                .providers
                .get(&id)
                .ok_or_else(|| ApiError::not_found("SAML provider is not configured"))?;
            let proof = provider.authenticate(form.response, flow.request_id).await?;
            let principal = if let Some(principal) = flow.link_principal_id {
                handler.principals.link_identity(&principal, &proof).await
            } else {
                handler.principals.resolve_login(&proof, crate::PrincipalKind::User).await
            }
            .map_err(ApiError::authentication)?;
            let mut response =
                LoginResponse::new(&proof, principal, &handler.oidc, flow.return_uri)?
                    .into_redirect()?;
            response.headers_mut().append(header::SET_COOKIE, Self::cookie(&cookie_name, "", 0)?);
            Ok(response)
        }
        .await;
        handler.metrics.record_flow(
            &id,
            "saml_callback",
            result.as_ref().err().map_or("success", ApiError::metric_outcome),
            started.elapsed().as_secs_f64(),
        );
        if let Err(error) = &result {
            tracing::warn!(provider = id, reason = error.code, "SAML callback rejected");
        }
        result
    }

    #[allow(clippy::unused_async, clippy::unused_async_trait_impl)]
    pub(crate) async fn unsupported_binding() -> Response {
        tracing::warn!("SAML callback requires HTTP POST; other response bindings are unsupported");
        StatusCode::METHOD_NOT_ALLOWED.into_response()
    }

    fn cookie(name: &str, value: &str, ttl: u64) -> Result<HeaderValue, ApiError> {
        // Cross-site IdP POSTs require SameSite=None; the opaque cookie binds RelayState to this browser.
        HeaderValue::from_str(&format!(
            "{name}={value}; Path=/; Max-Age={ttl}; HttpOnly; Secure; SameSite=None"
        ))
        .map_err(|_| ApiError::internal("SAML binding cookie could not be created"))
    }
}

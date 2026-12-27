//! SAML SP endpoints establish the same canonical authorization-server session as other proofs.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Instant;

use authguard_common::storage::authn::federation::FederationRepository;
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
    providers: Arc<BTreeMap<String, Arc<Saml2Provider>>>,
    federation: Option<Arc<dyn FederationRepository>>,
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
    #[serde(default)]
    revision: Option<String>,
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
                providers.insert(
                    id.clone(),
                    Arc::new(Saml2Provider::init(id, config.clone(), cache).await?),
                );
            }
        }
        if providers.is_empty() && !server.dynamic_federation {
            return Ok(None);
        }
        Ok(Some(Self {
            providers: Arc::new(providers),
            federation: server.dynamic_federation.then(|| server.federation.clone()),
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

    async fn provider(&self, id: &str) -> Result<(Arc<Saml2Provider>, Option<String>), ApiError> {
        if let Some(provider) = self.providers.get(id) {
            return Ok((provider.clone(), None));
        }
        let (stored, config) =
            super::ProviderRegistration::load_dynamic(self.federation.as_deref(), id, "saml2")
                .await?;
        let ProviderProperties::Saml2(config) = config else {
            return Err(ApiError::unavailable("SAML federation configuration is unavailable"));
        };
        let provider = Saml2Provider::from_config(id, config, self.cache.clone())
            .map_err(|_| ApiError::unavailable("SAML federation configuration is unavailable"))?;
        Ok((Arc::new(provider), Some(stored.updated_at.to_rfc3339())))
    }

    pub(crate) async fn metadata(
        Path(id): Path<String>,
        State(handler): State<Self>,
    ) -> Result<Response, ApiError> {
        let (provider, _) = handler.provider(&id).await?;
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
            let (provider, revision) = self.provider(id).await?;
            let linking = link_principal_id.is_some();
            let state = OidcIssuer::random_id();
            let binding = OidcIssuer::random_id();
            let (request_id, authorization_uri) = provider.authorize(&state)?;
            OidcIssuer::put_json(
                self.cache.as_ref(),
                "saml",
                &format!("{state}:{binding}"),
                &SamlChallenge {
                    provider: id.to_string(),
                    revision,
                    request_id,
                    return_uri,
                    link_principal_id,
                },
                self.challenge_ttl,
            )
            .await
            .map_err(ApiError::challenge)?;
            let mut response = if linking {
                Json(serde_json::json!({"authorizationUri": authorization_uri})).into_response()
            } else {
                (StatusCode::FOUND, [(header::LOCATION, authorization_uri.as_str())])
                    .into_response()
            };
            response.headers_mut().append(
                header::SET_COOKIE,
                Self::cookie(
                    &FederationChallenge::cookie_name(
                        &self.oidc.http_params().federation_cookie_prefix,
                        &state,
                    ),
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
            let cookie_name = FederationChallenge::cookie_name(
                &handler.oidc.http_params().federation_cookie_prefix,
                &form.state,
            );
            let binding = authguard_common::model::identity::cookie_value(&headers, &cookie_name)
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
            let (provider, revision) = handler.provider(&id).await?;
            if flow.revision != revision {
                return Err(ApiError::bad_request("SSO provider changed; start sign-in again"));
            }
            let proof = provider.authenticate(form.response, flow.request_id).await?;
            let principal = if let Some(principal) = flow.link_principal_id {
                handler.principals.link_identity(&principal, &proof).await
            } else {
                handler.principals.resolve_login(&proof, crate::PrincipalKind::User).await
            }
            .map_err(ApiError::authentication)?;
            let mut response =
                LoginResponse::federated(&proof, principal, &handler.oidc, flow.return_uri)?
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

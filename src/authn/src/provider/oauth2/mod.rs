mod entraid;
mod github;
mod google;
#[allow(clippy::module_inception)]
mod oauth2;
mod qq;
mod wechat;
mod wecom;

pub use entraid::OAuth2LikeEntraIdProvider;
pub use github::OAuth2LikeGithubProvider;
pub use google::OAuth2LikeGoogleProvider;
pub use oauth2::OAuth2LikeProvider;
pub use qq::OAuth2LikeQqProvider;
pub use wechat::OAuth2LikeWechatProvider;
pub use wecom::OAuth2LikeWecomProvider;

use std::collections::BTreeMap;

use async_trait::async_trait;
use authguard_common::PrincipalKind;
use serde_json::Value;

use crate::config::HttpMethod;
use crate::model::ExternalIdentity;
use crate::provider::oidc::ProviderAuthorization;
use crate::provider::ProviderError;

/// Validated values received from an OAuth/OAuth-like callback.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OAuth2LikeCallback {
    pub authorization_code: String,
    pub redirect_uri: String,
    pub client_id: String,
    pub client_secret: String,
    pub nonce: Option<String>,
    pub pkce_verifier: Option<String>,
}

/// Minimal provider SPI: authenticate and normalize one external identity.
#[async_trait]
pub trait IProviderAdapter: Send + Sync {
    fn provider_id(&self) -> &str;
    /// Builds the authorization redirect for one provider flow.
    ///
    /// # Errors
    ///
    /// Returns an error when the provider authorization endpoint is invalid.
    fn authorization_url(
        &self,
        client_id: &str,
        redirect_uri: &str,
        state: &str,
    ) -> Result<reqwest::Url, ProviderError>;

    /// Builds authorization metadata used by state persistence and callback validation.
    ///
    /// # Errors
    ///
    /// Returns an error when the provider authorization endpoint is invalid.
    fn authorize(
        &self,
        client_id: &str,
        redirect_uri: &str,
        state: &str,
    ) -> Result<ProviderAuthorization, ProviderError> {
        Ok(ProviderAuthorization {
            url: self.authorization_url(client_id, redirect_uri, state)?,
            nonce: None,
            pkce_verifier: None,
        })
    }
    async fn authenticate(
        &self,
        callback: OAuth2LikeCallback,
    ) -> Result<ExternalIdentity, ProviderError>;

    /// Normalizes a bearer token issued by the configured OIDC provider.
    /// OAuth-like adapters reject this flow unless their SPI overrides it.
    async fn authenticate_bearer(
        &self,
        _access_token: &str,
        _kind: PrincipalKind,
    ) -> Result<ExternalIdentity, ProviderError> {
        Err(ProviderError::UnsupportedFlow)
    }
}

/// Provider token-exchange request after bounded configuration rendering.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenExchangeRequest {
    pub endpoint: String,
    pub method: HttpMethod,
    pub headers: BTreeMap<String, String>,
    pub query: BTreeMap<String, String>,
    pub body: BTreeMap<String, String>,
}

/// Optional identity lookup performed with a Provider access token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentityLookupRequest {
    pub endpoint: String,
    pub access_token: String,
    pub access_token_query: Option<String>,
}

/// Narrow HTTP seam used by configuration-backed OAuth-like adapters.
#[async_trait]
pub trait ProviderTransport: Send + Sync {
    async fn exchange_token(&self, request: TokenExchangeRequest) -> Result<Value, ProviderError>;
    async fn lookup_identity(&self, request: IdentityLookupRequest)
        -> Result<Value, ProviderError>;
}

/// Redirect-disabled production transport shared by OAuth-like Providers.
#[derive(Debug, Clone)]
pub struct ReqwestProviderTransport {
    client: reqwest::Client,
}

impl ReqwestProviderTransport {
    /// Creates a bounded Provider HTTP client.
    ///
    /// # Errors
    ///
    /// Returns an error when the HTTP client cannot be constructed.
    pub fn new(timeout: std::time::Duration) -> Result<Self, ProviderError> {
        Self::with_tls(timeout, None)
    }

    pub(crate) fn with_tls(
        timeout: std::time::Duration,
        tls: Option<&authguard_common::config::ClientTlsProperties>,
    ) -> Result<Self, ProviderError> {
        let client = authguard_common::utils::tls::client_trust(reqwest::Client::builder(), tls)
            .map_err(|_| ProviderError::InvalidConfiguration("invalid provider TLS trust"))?
            .timeout(timeout)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|error| ProviderError::Transport(error.without_url().to_string()))?;
        Ok(Self { client })
    }
}

#[async_trait]
impl ProviderTransport for ReqwestProviderTransport {
    async fn exchange_token(&self, request: TokenExchangeRequest) -> Result<Value, ProviderError> {
        let mut builder = match request.method {
            HttpMethod::Get => self.client.get(&request.endpoint),
            HttpMethod::Post => self.client.post(&request.endpoint),
        }
        .query(&request.query);
        for (name, value) in request.headers {
            builder = builder.header(name, value);
        }
        if request.method == HttpMethod::Post {
            builder = builder.form(&request.body);
        }
        let response = builder
            .send()
            .await
            .map_err(|error| ProviderError::Transport(error.without_url().to_string()))?;
        if !response.status().is_success() {
            return Err(ProviderError::ProviderRejected(response.status().as_u16()));
        }
        response
            .json()
            .await
            .map_err(|error| ProviderError::Transport(error.without_url().to_string()))
    }

    async fn lookup_identity(
        &self,
        request: IdentityLookupRequest,
    ) -> Result<Value, ProviderError> {
        let mut builder = self.client.get(request.endpoint).header("accept", "application/json");
        if let Some(parameter) = request.access_token_query {
            builder = builder.query(&[(parameter, request.access_token)]);
        } else {
            builder = builder.bearer_auth(request.access_token);
        }
        let response = builder
            .send()
            .await
            .map_err(|error| ProviderError::Transport(error.without_url().to_string()))?;
        if !response.status().is_success() {
            return Err(ProviderError::ProviderRejected(response.status().as_u16()));
        }
        response
            .json()
            .await
            .map_err(|error| ProviderError::Transport(error.without_url().to_string()))
    }
}

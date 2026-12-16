use async_trait::async_trait;
use openidconnect::core::{
    CoreAuthenticationFlow, CoreClient, CoreGenderClaim, CoreJsonWebKeySet, CoreProviderMetadata,
    CoreResponseType, CoreSubjectIdentifierType,
};
use openidconnect::{
    AdditionalClaims, AuthorizationCode, ClientId, ClientSecret, CsrfToken, EndpointMaybeSet,
    EndpointNotSet, EndpointSet, Nonce, OAuth2TokenResponse as _, PkceCodeChallenge,
    PkceCodeVerifier, RedirectUrl, Scope, TokenResponse as _, UserInfoClaims,
};
use serde::{Deserialize, Serialize};
use tracing::Instrument as _;

use crate::config::OidcProviderProperties;
use crate::model::ExternalIdentity;
use crate::provider::normalization::IdentityNormalizer;
use crate::provider::oauth2::{IProviderAdapter, OAuth2LikeCallback};
use crate::provider::ProviderError;
use authguard_common::PrincipalKind;

pub struct ProviderAuthorization {
    pub url: reqwest::Url,
    pub nonce: Option<String>,
    pub pkce_verifier: Option<String>,
}

type OidcClient = CoreClient<
    EndpointSet,
    EndpointNotSet,
    EndpointNotSet,
    EndpointNotSet,
    EndpointMaybeSet,
    EndpointMaybeSet,
>;

type OidcUserInfoClaims = UserInfoClaims<OidcAdditionalClaims, CoreGenderClaim>;

#[derive(Debug, Serialize, Deserialize)]
struct OidcAdditionalClaims {
    #[serde(flatten)]
    values: std::collections::BTreeMap<String, serde_json::Value>,
}

impl AdditionalClaims for OidcAdditionalClaims {}

/// Standards-compliant OIDC Authorization Code adapter with discovery,
/// nonce validation, PKCE, and ID-token signature/issuer/audience validation.
pub struct OidcProvider {
    provider_id: String,
    config: OidcProviderProperties,
    issuer: String,
    client: OidcClient,
    metadata: CoreProviderMetadata,
    http: openidconnect::reqwest::Client,
}

impl OidcProvider {
    pub(crate) fn new(
        provider_id: &str,
        config: OidcProviderProperties,
    ) -> Result<Self, ProviderError> {
        let metadata = Self::metadata(&config)?;
        let client = Self::client(metadata.clone(), &config)?;
        let http = Self::http(&config)?;
        Ok(Self {
            provider_id: provider_id.into(),
            issuer: config.issuer.clone(),
            config,
            client,
            metadata,
            http,
        })
    }

    fn http(config: &OidcProviderProperties) -> Result<reqwest::Client, ProviderError> {
        authguard_common::utils::tls::client_trust(reqwest::Client::builder(), config.tls.as_ref())
            .map_err(|_| ProviderError::InvalidConfiguration("invalid OIDC TLS trust"))?
            .timeout(std::time::Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|error| ProviderError::Transport(error.to_string()))
    }

    fn metadata(config: &OidcProviderProperties) -> Result<CoreProviderMetadata, ProviderError> {
        let invalid = |_| ProviderError::InvalidConfiguration("invalid OIDC issuer or endpoints");
        let issuer = openidconnect::IssuerUrl::new(config.issuer.clone()).map_err(invalid)?;
        let authorization =
            openidconnect::AuthUrl::new(config.authorization_endpoint.clone()).map_err(invalid)?;
        let token = openidconnect::TokenUrl::new(config.token_endpoint.clone()).map_err(invalid)?;
        let jwks =
            openidconnect::JsonWebKeySetUrl::new(config.jwks_uri.clone()).map_err(invalid)?;
        let userinfo = config
            .userinfo_endpoint
            .as_ref()
            .map(|url| openidconnect::UserInfoUrl::new(url.clone()))
            .transpose()
            .map_err(invalid)?;
        let algorithms = serde_json::to_value(&config.id_token_signing_alg_values_supported)
            .and_then(serde_json::from_value)
            .map_err(|_| ProviderError::InvalidConfiguration("invalid OIDC signing algorithms"))?;
        if config.client_id.is_empty()
            || config.identity.subject != "$.sub"
            || ![issuer.url(), authorization.url(), token.url(), jwks.url()]
                .into_iter()
                .chain(userinfo.iter().map(openidconnect::UserInfoUrl::url))
                .all(Self::secure_url)
        {
            return Err(ProviderError::InvalidConfiguration(
                "invalid OIDC issuer, client or endpoints",
            ));
        }
        if config.token_introspection.as_ref().is_some_and(|introspection| {
            introspection.enabled
                && (introspection.accepted_audiences.is_empty()
                    || !reqwest::Url::parse(&introspection.endpoint)
                        .is_ok_and(|url| Self::secure_url(&url)))
        }) {
            return Err(ProviderError::InvalidConfiguration(
                "invalid OIDC token introspection configuration",
            ));
        }
        Ok(CoreProviderMetadata::new(
            issuer,
            authorization,
            jwks,
            vec![openidconnect::ResponseTypes::new(vec![CoreResponseType::Code])],
            vec![CoreSubjectIdentifierType::Public],
            algorithms,
            openidconnect::EmptyAdditionalProviderMetadata {},
        )
        .set_token_endpoint(Some(token))
        .set_userinfo_endpoint(userinfo))
    }

    fn client(
        metadata: CoreProviderMetadata,
        config: &OidcProviderProperties,
    ) -> Result<OidcClient, ProviderError> {
        let redirect = RedirectUrl::new(config.callback_url.clone())
            .map_err(|_| ProviderError::InvalidConfiguration("invalid OIDC callback URL"))?;
        Ok(CoreClient::from_provider_metadata(
            metadata,
            ClientId::new(config.client_id.clone()),
            (!config.client_secret.is_empty())
                .then(|| ClientSecret::new(config.client_secret.clone())),
        )
        .set_redirect_uri(redirect))
    }

    fn secure_url(url: &reqwest::Url) -> bool {
        url.scheme() == "https"
            && url.has_host()
            && url.username().is_empty()
            && url.password().is_none()
            && url.fragment().is_none()
    }

    /// Resolves and validates discovery before a registration is persisted.
    pub(crate) async fn refresh_metadata(
        config: &mut OidcProviderProperties,
    ) -> anyhow::Result<()> {
        anyhow::ensure!(
            reqwest::Url::parse(&config.issuer)
                .is_ok_and(|url| Self::secure_url(&url) && url.query().is_none()),
            "OIDC issuer must be an HTTPS URL without a query or fragment"
        );
        let url =
            format!("{}/.well-known/openid-configuration", config.issuer.trim_end_matches('/'));
        let metadata: CoreProviderMetadata =
            Self::http(config)?.get(url).send().await?.error_for_status()?.json().await?;
        anyhow::ensure!(
            metadata.issuer().as_str() == config.issuer,
            "OIDC discovery issuer does not match the registered issuer"
        );
        config.authorization_endpoint = metadata.authorization_endpoint().as_str().into();
        config.token_endpoint = metadata
            .token_endpoint()
            .ok_or_else(|| anyhow::anyhow!("OIDC discovery omitted token_endpoint"))?
            .as_str()
            .into();
        config.jwks_uri = metadata.jwks_uri().as_str().into();
        config.userinfo_endpoint = metadata.userinfo_endpoint().map(|url| url.as_str().to_string());
        config.id_token_signing_alg_values_supported = serde_json::from_value(
            serde_json::to_value(metadata.id_token_signing_alg_values_supported())?,
        )?;
        Self::metadata(config)?;
        Ok(())
    }

    fn authorization(&self, state: &str) -> ProviderAuthorization {
        let state = state.to_string();
        let request = self.client.authorize_url(
            CoreAuthenticationFlow::AuthorizationCode,
            move || CsrfToken::new(state),
            Nonce::new_random,
        );
        let (request, verifier) = if self.config.pkce_enabled {
            let (challenge, verifier) = PkceCodeChallenge::new_random_sha256();
            (request.set_pkce_challenge(challenge), Some(verifier.secret().clone()))
        } else {
            (request, None)
        };
        let (url, _, nonce) = self
            .config
            .scopes
            .iter()
            .filter(|scope| scope.as_str() != "openid")
            .fold(request, |request, scope| request.add_scope(Scope::new(scope.clone())))
            .url();
        ProviderAuthorization { url, nonce: Some(nonce.secret().clone()), pkce_verifier: verifier }
    }

    async fn userinfo_identity(
        &self,
        access_token: openidconnect::AccessToken,
        expected_subject: Option<openidconnect::SubjectIdentifier>,
    ) -> Result<ExternalIdentity, ProviderError> {
        let request = self.client.user_info(access_token, expected_subject).map_err(|_| {
            ProviderError::InvalidConfiguration("OIDC UserInfo endpoint is missing")
        })?;
        let claims: OidcUserInfoClaims = request
            .request_async(&self.http)
            .await
            .map_err(|error| ProviderError::Transport(error.to_string()))?;
        let claims =
            serde_json::to_value(claims).map_err(|_| ProviderError::InvalidIdentityToken)?;
        IdentityNormalizer::normalize_identity(
            &self.provider_id,
            &self.issuer,
            &self.config.identity,
            &claims,
            None,
        )
    }

    async fn introspection_identity(
        &self,
        access_token: &str,
    ) -> Result<ExternalIdentity, ProviderError> {
        let introspection = self
            .config
            .token_introspection
            .as_ref()
            .filter(|value| value.enabled)
            .ok_or(ProviderError::UnsupportedFlow)?;
        let response = self
            .http
            .post(&introspection.endpoint)
            .basic_auth(&self.config.client_id, Some(&self.config.client_secret))
            .form(&[("token", access_token), ("token_type_hint", "access_token")])
            .send()
            .await
            .map_err(|error| ProviderError::Transport(error.to_string()))?;
        if !response.status().is_success() {
            return Err(ProviderError::ProviderRejected(response.status().as_u16()));
        }
        let claims = response
            .json::<serde_json::Value>()
            .await
            .map_err(|_| ProviderError::InvalidIdentityToken)?;
        if claims.get("active").and_then(serde_json::Value::as_bool) != Some(true)
            || claims.get("iss").and_then(serde_json::Value::as_str) != Some(self.issuer.as_str())
            || !OidcProvider::has_accepted_audience(&claims, &introspection.accepted_audiences)
        {
            return Err(ProviderError::InvalidIdentityToken);
        }
        IdentityNormalizer::normalize_identity(
            &self.provider_id,
            &self.issuer,
            &self.config.identity,
            &claims,
            None,
        )
    }
}

#[async_trait]
impl IProviderAdapter for OidcProvider {
    fn provider_id(&self) -> &str {
        &self.provider_id
    }

    fn authorization_url(
        &self,
        _client_id: &str,
        _redirect_uri: &str,
        state: &str,
    ) -> Result<reqwest::Url, ProviderError> {
        Ok(self.authorization(state).url)
    }

    fn authorize(
        &self,
        _client_id: &str,
        _redirect_uri: &str,
        state: &str,
    ) -> Result<ProviderAuthorization, ProviderError> {
        Ok(self.authorization(state))
    }

    async fn authenticate(
        &self,
        callback: OAuth2LikeCallback,
    ) -> Result<ExternalIdentity, ProviderError> {
        let started = std::time::Instant::now();
        tracing::info!(
            event = "authguard.authn.provider.started",
            provider = %self.provider_id,
            flow = "authorization_code",
            "OIDC provider authentication started"
        );
        let span = tracing::info_span!(
            "authn.provider.authenticate",
            otel.kind = "client",
            authguard.provider = %self.provider_id,
            authguard.provider.type = "oidc",
            authguard.provider.flow = "authorization_code",
        );
        let result = async {
            let nonce = callback.nonce.ok_or(ProviderError::InvalidIdentityToken)?;
            if self.config.pkce_enabled && callback.pkce_verifier.is_none() {
                return Err(ProviderError::InvalidIdentityToken);
            }
            let jwks = CoreJsonWebKeySet::fetch_async(self.metadata.jwks_uri(), &self.http)
                .await
                .map_err(|error| ProviderError::Transport(error.to_string()))?;
            let client = Self::client(self.metadata.clone().set_jwks(jwks), &self.config)?;
            let exchange =
                client.exchange_code(AuthorizationCode::new(callback.authorization_code)).map_err(
                    |_| ProviderError::InvalidConfiguration("OIDC token endpoint is missing"),
                )?;
            let exchange = if let Some(verifier) = callback.pkce_verifier {
                exchange.set_pkce_verifier(PkceCodeVerifier::new(verifier))
            } else {
                exchange
            };
            let response = exchange
                .request_async(&self.http)
                .await
                .map_err(|error| ProviderError::Transport(error.to_string()))?;
            let id_token = response.id_token().ok_or(ProviderError::InvalidIdentityToken)?;
            let claims = id_token
                .claims(&client.id_token_verifier(), &Nonce::new(nonce))
                .map_err(|_| ProviderError::InvalidIdentityToken)?;
            if self.config.userinfo && self.config.userinfo_endpoint.is_some() {
                self.userinfo_identity(
                    response.access_token().clone(),
                    Some(claims.subject().clone()),
                )
                .await
            } else {
                let claims = serde_json::to_value(claims)
                    .map_err(|_| ProviderError::InvalidIdentityToken)?;
                IdentityNormalizer::normalize_identity(
                    &self.provider_id,
                    &self.issuer,
                    &self.config.identity,
                    &claims,
                    None,
                )
            }
        }
        .instrument(span)
        .await;
        OidcProvider::log_provider_result(
            &self.provider_id,
            "authorization_code",
            started,
            &result,
        );
        result
    }

    async fn authenticate_bearer(
        &self,
        access_token: &str,
        kind: PrincipalKind,
    ) -> Result<ExternalIdentity, ProviderError> {
        let started = std::time::Instant::now();
        tracing::info!(
            event = "authguard.authn.provider.started",
            provider = %self.provider_id,
            flow = "token_exchange",
            "OIDC provider bearer normalization started"
        );
        let span = tracing::info_span!(
            "authn.provider.authenticate",
            otel.kind = "client",
            authguard.provider = %self.provider_id,
            authguard.provider.type = "oidc",
            authguard.provider.flow = "token_exchange",
        );
        let result = async {
            if self.config.token_introspection.as_ref().is_some_and(|value| value.enabled) {
                self.introspection_identity(access_token).await
            } else if kind == PrincipalKind::User {
                self.userinfo_identity(
                    openidconnect::AccessToken::new(access_token.to_string()),
                    None,
                )
                .await
            } else {
                Err(ProviderError::UnsupportedFlow)
            }
        }
        .instrument(span)
        .await;
        OidcProvider::log_provider_result(&self.provider_id, "token_exchange", started, &result);
        result
    }
}

impl OidcProvider {
    fn has_accepted_audience(claims: &serde_json::Value, accepted: &[String]) -> bool {
        claims.get("aud").is_some_and(|audience| match audience {
            serde_json::Value::String(value) => accepted.contains(value),
            serde_json::Value::Array(values) => values.iter().any(|value| {
                value.as_str().is_some_and(|value| accepted.iter().any(|item| item == value))
            }),
            _ => false,
        })
    }

    fn log_provider_result(
        provider: &str,
        flow: &str,
        started: std::time::Instant,
        result: &Result<ExternalIdentity, ProviderError>,
    ) {
        match result {
            Ok(identity) => tracing::info!(
                event = "authguard.authn.provider.succeeded",
                provider,
                flow,
                subject_present = !identity.subject.is_empty(),
                duration_seconds = started.elapsed().as_secs_f64(),
                "OIDC provider authentication completed"
            ),
            Err(error) => tracing::warn!(
                event = "authguard.authn.provider.failed",
                provider,
                flow,
                error_category = error.category(),
                duration_seconds = started.elapsed().as_secs_f64(),
                "OIDC provider authentication failed"
            ),
        }
    }
}

#[cfg(test)]
#[path = "../../../tests/provider/oidc/oidc.rs"]
mod tests;

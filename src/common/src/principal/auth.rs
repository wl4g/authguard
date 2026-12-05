//! Standard service-account bearer authentication for discovery APIs.

use std::{
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use async_trait::async_trait;
use reqwest::{Client, Url};
use serde::Deserialize;
use tokio::sync::Mutex;

use super::http::{response_json, StaticBearerToken};
use super::{BearerTokenProvider, PrincipalDiscoveryError};
use crate::config::{DiscoveryAuthProperties, PrivateKeyJwtProperties};
use crate::utils::{jwt, key_material};

/// Creates one immutable API-key or OIDC identity with its own token cache.
///
/// # Errors
/// Rejects ambiguous credentials, unsafe endpoints or invalid signing keys.
pub fn bearer_provider(
    provider_id: &str,
    auth: &DiscoveryAuthProperties,
    client: Client,
    default_token_endpoint: &str,
    allow_insecure_http: bool,
) -> Result<Arc<dyn BearerTokenProvider>, PrincipalDiscoveryError> {
    match (&auth.api_key.is_empty(), &auth.private_key_jwt) {
        (false, None) if valid_token(&auth.api_key) => {
            Ok(Arc::new(StaticBearerToken(auth.api_key.clone())))
        }
        (true, Some(options)) => Ok(Arc::new(PrivateKeyBearerProvider::new(
            provider_id,
            options,
            client,
            default_token_endpoint,
            allow_insecure_http,
        )?)),
        _ => Err(invalid("discovery auth requires one api_key or private_key_jwt")),
    }
}

struct PrivateKeyBearerProvider {
    provider_id: String,
    options: PrivateKeyJwtProperties,
    endpoint: Url,
    client: Client,
    cache: Mutex<TokenCache>,
}

#[derive(Default)]
struct TokenCache {
    token: Option<CachedToken>,
    failure: Option<(Instant, PrincipalDiscoveryError)>,
}

struct CachedToken {
    value: String,
    refresh_at: Instant,
}

#[derive(Deserialize)]
struct TokenResponse {
    access_token: String,
    token_type: String,
    expires_in: u64,
}

impl PrivateKeyBearerProvider {
    fn new(
        provider_id: &str,
        options: &PrivateKeyJwtProperties,
        client: Client,
        default_endpoint: &str,
        allow_insecure: bool,
    ) -> Result<Self, PrincipalDiscoveryError> {
        if options.client_id.is_empty()
            || options.key_id.is_empty()
            || options.max_cache_ttl.is_zero()
        {
            return Err(invalid(
                "private_key_jwt requires client_id, key_id and a positive cache lifetime",
            ));
        }
        let endpoint = Url::parse(if options.token_endpoint.is_empty() {
            default_endpoint
        } else {
            &options.token_endpoint
        })
        .map_err(|_| invalid("invalid private_key_jwt token endpoint"))?;
        if endpoint.host_str().is_none()
            || !endpoint.username().is_empty()
            || endpoint.password().is_some()
            || endpoint.fragment().is_some()
            || endpoint.query().is_some()
            || !(endpoint.scheme() == "https" || (allow_insecure && endpoint.scheme() == "http"))
        {
            return Err(invalid(
                "private_key_jwt token endpoint must use HTTPS without URL credentials, query or fragment",
            ));
        }
        let provider = Self {
            provider_id: provider_id.into(),
            options: options.clone(),
            endpoint,
            client,
            cache: Mutex::new(TokenCache::default()),
        };
        provider.signing_key()?;
        Ok(provider)
    }

    fn signing_key(&self) -> Result<jwt::JwtSigningKey, PrincipalDiscoveryError> {
        let bytes = key_material::material_bytes(
            &self.options.private_key_base64,
            &self.options.private_key_file,
        )
        .map_err(|_| invalid("cannot load private_key_jwt signing key"))?
        .ok_or_else(|| {
            invalid("private_key_jwt requires private_key_base64 or private_key_file")
        })?;
        let pem = std::str::from_utf8(&bytes)
            .map_err(|_| invalid("private_key_jwt signing key is not PEM"))?;
        jwt::load_signing_key(pem)
            .map_err(|_| invalid("private_key_jwt requires a PKCS#8 RSA key of at least 2048 bits"))
    }

    async fn refresh(&self) -> Result<CachedToken, PrincipalDiscoveryError> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| invalid("system clock precedes Unix epoch"))?
            .as_secs();
        let assertion = serde_json::to_vec(&serde_json::json!({
            "iss": self.options.client_id, "sub": self.options.client_id,
            "aud": self.endpoint.as_str(), "iat": now, "exp": now + 60,
            "jti": crate::utils::new_id(),
        }))
        .map_err(|_| invalid("cannot encode client assertion"))?;
        let assertion =
            jwt::sign_with_key_id(&self.signing_key()?, &assertion, &self.options.key_id)
                .map_err(|_| invalid("cannot sign client assertion"))?;
        let mut form = vec![
            ("grant_type", "client_credentials"),
            ("client_id", self.options.client_id.as_str()),
            ("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"),
            ("client_assertion", assertion.as_str()),
        ];
        if !self.options.scope.is_empty() {
            form.push(("scope", self.options.scope.as_str()));
        }
        let request_started = Instant::now();
        let response =
            self.client.post(self.endpoint.clone()).form(&form).send().await.map_err(|_| {
                PrincipalDiscoveryError::Transport {
                    provider_id: self.provider_id.clone(),
                    operation: "client_credentials",
                    reason: "token endpoint unavailable",
                }
            })?;
        if !response.status().is_success() {
            return Err(PrincipalDiscoveryError::Authentication {
                provider_id: self.provider_id.clone(),
            });
        }
        let token: TokenResponse = response_json(&self.provider_id, response, 65_536).await?;
        if !token.token_type.eq_ignore_ascii_case("bearer")
            || !valid_token(&token.access_token)
            || token.expires_in == 0
        {
            return Err(PrincipalDiscoveryError::InvalidResponse {
                provider_id: self.provider_id.clone(),
                message: "token response requires a Bearer token and positive expires_in".into(),
            });
        }
        let ttl = Duration::from_secs(token.expires_in).min(self.options.max_cache_ttl);
        let early = Duration::from_secs(60).min(ttl / 10);
        let refresh_at = request_started + ttl.saturating_sub(early);
        if refresh_at <= Instant::now() {
            return Err(PrincipalDiscoveryError::InvalidResponse {
                provider_id: self.provider_id.clone(),
                message: "token response arrived after its usable lifetime".into(),
            });
        }
        Ok(CachedToken { value: token.access_token, refresh_at })
    }
}

#[async_trait]
impl BearerTokenProvider for PrivateKeyBearerProvider {
    async fn bearer_token(&self) -> Result<String, PrincipalDiscoveryError> {
        let mut cache = self.cache.lock().await;
        if let Some(token) = &cache.token {
            if Instant::now() < token.refresh_at {
                return Ok(token.value.clone());
            }
        }
        if let Some((until, failure)) = &cache.failure {
            if Instant::now() < *until {
                return Err(failure.clone());
            }
        }
        cache.token = None;
        match self.refresh().await {
            Ok(token) => {
                let value = token.value.clone();
                cache.token = Some(token);
                cache.failure = None;
                Ok(value)
            }
            Err(error) => {
                cache.failure = Some((Instant::now() + Duration::from_secs(1), error.clone()));
                Err(error)
            }
        }
    }

    async fn invalidate_bearer_token(&self, used: &str) {
        let mut cache = self.cache.lock().await;
        if cache.token.as_ref().is_some_and(|token| token.value == used) {
            cache.token = None;
        }
    }
}

fn valid_token(value: &str) -> bool {
    !value.is_empty()
        && !value.chars().any(char::is_whitespace)
        && !value.chars().any(char::is_control)
}
fn invalid(message: &str) -> PrincipalDiscoveryError {
    PrincipalDiscoveryError::InvalidConfiguration(message.into())
}

#[cfg(test)]
#[path = "../../tests/principal/auth.rs"]
mod tests;

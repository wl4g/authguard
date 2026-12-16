use async_trait::async_trait;
use openidconnect::PkceCodeChallenge;

use crate::config::{HttpMethod, OAuthProviderProperties};
use crate::model::ExternalIdentity;
use crate::provider::oauth2::{
    IProviderAdapter, OAuth2LikeCallback, OAuth2LikeProvider, ProviderTransport,
};
use crate::provider::oidc::ProviderAuthorization;
use crate::provider::ProviderError;

/// Microsoft identity-platform v2 authorization code with S256 PKCE and Graph profile proof.
pub struct OAuth2LikeEntraIdProvider<T> {
    provider: OAuth2LikeProvider<T>,
    authority: String,
    pkce_enabled: bool,
}

impl<T> OAuth2LikeEntraIdProvider<T> {
    /// Pins authorization and token exchange to one configured Microsoft authority.
    ///
    /// # Errors
    /// Rejects mixed authorities or unsupported v2 token request methods.
    pub fn new(config: OAuthProviderProperties, transport: T) -> Result<Self, ProviderError> {
        let authority = config
            .token
            .endpoint
            .strip_suffix("/oauth2/v2.0/token")
            .ok_or(ProviderError::InvalidConfiguration("Entra ID requires a v2 token endpoint"))?
            .to_string();
        let authority_url = reqwest::Url::parse(&authority)
            .map_err(|_| ProviderError::InvalidConfiguration("invalid Entra ID authority"))?;
        let tenant =
            authority_url.path_segments().and_then(|mut parts| parts.next_back()).unwrap_or("");
        if tenant.is_empty()
            || !tenant
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.'))
            || ["common", "organizations", "consumers"]
                .iter()
                .any(|name| tenant.eq_ignore_ascii_case(name))
        {
            return Err(ProviderError::InvalidConfiguration(
                "Entra ID requires a dedicated enterprise tenant",
            ));
        }
        if config.authorization.endpoint != format!("{authority}/oauth2/v2.0/authorize")
            || config.token.method != HttpMethod::Post
            || config.identity.endpoint.is_none()
        {
            return Err(ProviderError::InvalidConfiguration(
                "Entra ID requires one v2 authority and a Graph profile endpoint",
            ));
        }
        let pkce_enabled = config.pkce_enabled;
        Ok(Self {
            provider: OAuth2LikeProvider::new("entraid", config, transport)?,
            authority,
            pkce_enabled,
        })
    }
}

#[async_trait]
impl<T: ProviderTransport> IProviderAdapter for OAuth2LikeEntraIdProvider<T> {
    fn provider_id(&self) -> &'static str {
        "entraid"
    }

    fn authorization_url(
        &self,
        client_id: &str,
        redirect_uri: &str,
        state: &str,
    ) -> Result<reqwest::Url, ProviderError> {
        self.provider.authorization_url(client_id, redirect_uri, state)
    }

    fn authorize(
        &self,
        client_id: &str,
        redirect_uri: &str,
        state: &str,
    ) -> Result<ProviderAuthorization, ProviderError> {
        let mut url = self.authorization_url(client_id, redirect_uri, state)?;
        let pkce_verifier = self.pkce_enabled.then(|| {
            let (challenge, verifier) = PkceCodeChallenge::new_random_sha256();
            url.query_pairs_mut()
                .append_pair("code_challenge", challenge.as_str())
                .append_pair("code_challenge_method", "S256");
            verifier.secret().clone()
        });
        Ok(ProviderAuthorization { url, nonce: None, pkce_verifier })
    }

    async fn authenticate(
        &self,
        callback: OAuth2LikeCallback,
    ) -> Result<ExternalIdentity, ProviderError> {
        if self.pkce_enabled && callback.pkce_verifier.is_none() {
            return Err(ProviderError::InvalidCredentials("Entra ID requires PKCE"));
        }
        let mut identity = self.provider.authenticate(callback).await?;
        identity.issuer.clone_from(&self.authority);
        Ok(identity)
    }
}

#[cfg(test)]
#[path = "../../../tests/provider/oauth2/entraid.rs"]
mod tests;
